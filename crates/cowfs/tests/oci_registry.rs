//! Conformance tests for OCI-03 (PQC signature referrers), OCI-05 (sharded `cowfs` snapshot
//! artifact v1, zero byte-format conversion, generic mirror to an independent registry, offline
//! origin shutdown + lazy RO range-verified mount + corruption detection + pull/fork/mutate), and
//! OCI-08 (zero new `abi::Call` variants; `COWFS_IOC_OCI_*` ioctl round-trip) (`contract.md` §2.15; #81).

use abi::Errno;
use abi::contract::{Durability, WriterModel, cowfs_ioctl};
use abi::fs::{OpenOptions, Timespec, WriteAt};
use abi::registry::{
    CowfsOciExportReq, CowfsOciExportResp, CowfsOciImportReq, CowfsOciImportResp, CowfsOciPullReq,
    CowfsOciPullResp, CowfsOciPushReq, CowfsOciPushResp,
};
use os_oci::{
    COWFS_PACK_LAYER_MEDIA_TYPE, OCI_EMPTY_CONFIG_MEDIA_TYPE, OCI_EMPTY_JSON_BYTES,
    OCI_EMPTY_JSON_DIGEST, OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_MANIFEST_MEDIA_TYPE,
    OS_SIGNATURE_ARTIFACT_TYPE_V3, OS_SIGNATURE_ARTIFACT_TYPE_V4, OciDescriptor, OciImageIndex,
    OciImageManifest, OciTokenResponse, parse_sha256_digest,
};
use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
use cowtree::{HeadStore, PackId, WriterMode};
use os_cowfs::{
    COWFS_PACK_ID_ANNOTATION, CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice, OciClient,
    OciHttpReply, OciPushOptions, OciTransport, PackStore, VolumeId, attach_pqc_signature,
    mirror_oci_artifact, oci_sha256, open_oci_snapshot_cowfs, pull_cowfs_snapshot,
    push_cowfs_snapshot, verify_pqc_referrers, verify_volume, verify_volume_strict,
};
use os_image::{
    DualSignatureV4, SIGNING_DOMAIN_OCI_ARTIFACT_V4, SLH_DSA_SHA2_256S_SECRET_KEY_LEN, Trust,
    mldsa87_public_key_from_seed, sign_dual_v4, sign_mldsa87, slh_dsa_keygen,
    slh_dsa_public_key_from_secret,
};
use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use vfs::vblk::{StreamSink, StreamSource, VblkRegistry};
use vfs::{BoxFuture, Cred, Filesystem, now_or_never};

fn run<T>(f: impl std::future::Future<Output = T>) -> T {
    now_or_never(f).expect("sync future")
}

fn test_clock() -> os_cowfs::CowFsClock {
    Rc::new(|| Timespec {
        sec: 1_700_000_000,
        nsec: 0,
    })
}

fn root_cred() -> Cred {
    let mut c = Cred::root();
    c.umask = 0;
    c
}

#[derive(Clone)]
struct StoredManifest {
    media_type: String,
    artifact_type: Option<String>,
    subject_digest: Option<String>,
    annotations: Option<BTreeMap<String, String>>,
    bytes: Vec<u8>,
}

fn reply(status: u16, headers: Vec<(&str, String)>, body: Vec<u8>) -> OciHttpReply {
    OciHttpReply {
        status,
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        body,
    }
}

struct MockRegistry {
    inner: RefCell<MockRegistryData>,
    offline: Cell<bool>,
    corrupt_next_range: Cell<bool>,
    blob_gets: RefCell<Vec<(String, Option<String>)>>,
    max_range_len: Cell<u64>,
}

#[derive(Default)]
struct MockRegistryData {
    blobs: HashMap<String, Vec<u8>>,
    repo_blobs: HashSet<(String, String)>,
    manifests: HashMap<(String, String), StoredManifest>,
    tags: HashMap<(String, String), String>,
}

impl MockRegistry {
    fn new() -> Rc<Self> {
        Rc::new(Self {
            inner: RefCell::new(MockRegistryData::default()),
            offline: Cell::new(false),
            corrupt_next_range: Cell::new(false),
            blob_gets: RefCell::new(Vec::new()),
            max_range_len: Cell::new(0),
        })
    }

    fn client(self: &Rc<Self>, host: &str) -> OciClient<RegTransport> {
        let base = format!("http://{host}.invalid");
        OciClient::new(
            base.clone(),
            Rc::new(RegTransport {
                reg: Rc::clone(self),
                base,
            }),
        )
    }

    fn transport(self: &Rc<Self>, host: &str) -> Rc<dyn OciTransport> {
        Rc::new(RegTransport {
            reg: Rc::clone(self),
            base: format!("http://{host}.invalid"),
        })
    }
}

#[derive(Clone)]
struct RegTransport {
    reg: Rc<MockRegistry>,
    base: String,
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

impl OciTransport for RegTransport {
    fn request<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, OciHttpReply> {
        Box::pin(async move {
            if self.reg.offline.get() {
                return Err(Errno::ENOTCONN);
            }
            let path_and_q = url.strip_prefix(&self.base).unwrap_or(url);
            let (path, query) = path_and_q.split_once('?').unwrap_or((path_and_q, ""));

            if path == "/v2/token" {
                let tok = OciTokenResponse {
                    token: "mock-jwt".into(),
                    access_token: "mock-jwt".into(),
                    expires_in: 300,
                    issued_at: "2026-01-01T00:00:00Z".into(),
                };
                return Ok(reply(
                    200,
                    vec![("Content-Type", "application/json".into())],
                    serde_json::to_vec(&tok).unwrap(),
                ));
            }

            let auth = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.as_str());
            if auth != Some("Bearer mock-jwt") {
                return Ok(reply(
                    401,
                    vec![
                        ("Docker-Distribution-API-Version", "registry/2.0".into()),
                        (
                            "WWW-Authenticate",
                            format!("Bearer realm=\"{}/v2/token\",service=\"mock\"", self.base),
                        ),
                    ],
                    b"{}".to_vec(),
                ));
            }

            if path == "/v2" || path == "/v2/" {
                return Ok(reply(
                    200,
                    vec![("Docker-Distribution-API-Version", "registry/2.0".into())],
                    b"{}".to_vec(),
                ));
            }

            let rest = path.strip_prefix("/v2/").ok_or(Errno::ENOENT)?;

            // Blob upload POST /v2/<repo>/blobs/uploads/?digest=<d>
            if let Some(repo) = rest
                .strip_suffix("/blobs/uploads/")
                .or_else(|| rest.strip_suffix("/blobs/uploads"))
                && method == "POST"
            {
                let expected = parse_query_param(query, "digest").ok_or(Errno::EINVAL)?;
                let actual = oci_sha256(body).to_prefixed();
                if actual != expected {
                    return Ok(reply(400, vec![], b"digest mismatch".to_vec()));
                }
                let mut data = self.reg.inner.borrow_mut();
                data.blobs.insert(expected.clone(), body.to_vec());
                data.repo_blobs.insert((repo.to_string(), expected.clone()));
                return Ok(reply(
                    201,
                    vec![
                        ("Location", format!("/v2/{repo}/blobs/{expected}")),
                        ("Docker-Content-Digest", expected),
                    ],
                    Vec::new(),
                ));
            }

            // Blobs HEAD/GET /v2/<repo>/blobs/<digest>
            if let Some((repo, digest)) = rest.rsplit_once("/blobs/") {
                let data = self.reg.inner.borrow();
                if !data
                    .repo_blobs
                    .contains(&(repo.to_string(), digest.to_string()))
                {
                    return Ok(reply(404, vec![], b"{}".to_vec()));
                }
                let Some(blob) = data.blobs.get(digest) else {
                    return Ok(reply(404, vec![], b"{}".to_vec()));
                };
                if method == "HEAD" {
                    return Ok(reply(
                        200,
                        vec![
                            ("Content-Length", blob.len().to_string()),
                            ("Docker-Content-Digest", digest.to_string()),
                            ("Accept-Ranges", "bytes".into()),
                        ],
                        Vec::new(),
                    ));
                }
                if method == "GET" {
                    let range_hdr = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                        .map(|(_, v)| v.clone());
                    self.reg
                        .blob_gets
                        .borrow_mut()
                        .push((digest.to_string(), range_hdr.clone()));
                    if let Some(r) = range_hdr {
                        let spec = r.strip_prefix("bytes=").ok_or(Errno::EINVAL)?;
                        let (s, e) = spec.split_once('-').ok_or(Errno::EINVAL)?;
                        let start: usize = s.parse().map_err(|_| Errno::EINVAL)?;
                        let end: usize = e.parse().map_err(|_| Errno::EINVAL)?;
                        if end >= blob.len() || start > end {
                            return Ok(reply(416, vec![], Vec::new()));
                        }
                        let mut slice = blob[start..=end].to_vec();
                        let rlen = slice.len() as u64;
                        if rlen > self.reg.max_range_len.get() {
                            self.reg.max_range_len.set(rlen);
                        }
                        if self.reg.corrupt_next_range.replace(false) && !slice.is_empty() {
                            slice[0] ^= 0x5a;
                        }
                        return Ok(reply(
                            206,
                            vec![
                                ("Content-Length", slice.len().to_string()),
                                (
                                    "Content-Range",
                                    format!("bytes {start}-{end}/{}", blob.len()),
                                ),
                                ("Docker-Content-Digest", digest.to_string()),
                            ],
                            slice,
                        ));
                    }
                    return Ok(reply(
                        200,
                        vec![
                            ("Content-Length", blob.len().to_string()),
                            ("Docker-Content-Digest", digest.to_string()),
                        ],
                        blob.clone(),
                    ));
                }
            }

            // Referrers GET /v2/<repo>/referrers/<digest>?artifactType=...
            if let Some((repo, subject_digest)) = rest.rsplit_once("/referrers/")
                && method == "GET"
            {
                let filter_at = parse_query_param(query, "artifactType");
                let data = self.reg.inner.borrow();
                let mut descs: Vec<OciDescriptor> = Vec::new();
                let mut keys: Vec<_> = data
                    .manifests
                    .iter()
                    .filter(|((r, _), m)| {
                        r == repo && m.subject_digest.as_deref() == Some(subject_digest)
                    })
                    .collect();
                keys.sort_by(|a, b| a.0.1.cmp(&b.0.1));
                for ((_, d), m) in keys {
                    if let Some(ref want) = filter_at
                        && m.artifact_type.as_deref() != Some(want.as_str())
                    {
                        continue;
                    }
                    descs.push(OciDescriptor {
                        media_type: m.media_type.clone(),
                        digest: d.clone(),
                        size: m.bytes.len() as u64,
                        urls: None,
                        annotations: m.annotations.clone(),
                        artifact_type: m.artifact_type.clone(),
                        platform: None,
                        data: None,
                    });
                }
                let index = OciImageIndex {
                    schema_version: 2,
                    media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
                    artifact_type: None,
                    manifests: descs,
                    subject: None,
                    annotations: None,
                };
                let mut hdrs = vec![("Content-Type", OCI_IMAGE_INDEX_MEDIA_TYPE.into())];
                if filter_at.is_some() {
                    hdrs.push(("OCI-Filters-Applied", "artifactType".into()));
                }
                return Ok(reply(200, hdrs, serde_json::to_vec(&index).unwrap()));
            }

            // Manifests HEAD/GET/PUT /v2/<repo>/manifests/<ref>
            if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
                if method == "PUT" {
                    let digest = oci_sha256(body).to_prefixed();
                    if reference.starts_with("sha256:") && reference != digest {
                        return Ok(reply(400, vec![], b"digest mismatch".to_vec()));
                    }
                    let mt = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| "application/vnd.oci.image.manifest.v1+json".into());
                    let val: serde_json::Value =
                        os_image::parse(body).map_err(|_| Errno::EINVAL)?;
                    let (artifact_type, subject_digest, annotations) =
                        if val.get("manifests").is_some() {
                            let idx: OciImageIndex =
                                serde_json::from_value(val).map_err(|_| Errno::EINVAL)?;
                            (
                                idx.artifact_type,
                                idx.subject.map(|s| s.digest),
                                idx.annotations,
                            )
                        } else {
                            let m: OciImageManifest =
                                serde_json::from_value(val).map_err(|_| Errno::EINVAL)?;
                            (
                                m.effective_artifact_type().map(str::to_owned),
                                m.subject.map(|s| s.digest),
                                m.annotations,
                            )
                        };
                    let mut data = self.reg.inner.borrow_mut();
                    data.manifests.insert(
                        (repo.to_string(), digest.clone()),
                        StoredManifest {
                            media_type: mt,
                            artifact_type,
                            subject_digest: subject_digest.clone(),
                            annotations,
                            bytes: body.to_vec(),
                        },
                    );
                    if !reference.starts_with("sha256:") {
                        data.tags
                            .insert((repo.to_string(), reference.to_string()), digest.clone());
                    }
                    let mut hdrs = vec![
                        ("Location", format!("/v2/{repo}/manifests/{digest}")),
                        ("Docker-Content-Digest", digest),
                    ];
                    if let Some(sub) = subject_digest {
                        hdrs.push(("OCI-Subject", sub));
                    }
                    return Ok(reply(201, hdrs, Vec::new()));
                }

                let data = self.reg.inner.borrow();
                let resolved_digest = if parse_sha256_digest(reference).is_some() {
                    reference.to_string()
                } else {
                    match data.tags.get(&(repo.to_string(), reference.to_string())) {
                        Some(d) => d.clone(),
                        None => return Ok(reply(404, vec![], b"{}".to_vec())),
                    }
                };
                let Some(m) = data
                    .manifests
                    .get(&(repo.to_string(), resolved_digest.clone()))
                else {
                    return Ok(reply(404, vec![], b"{}".to_vec()));
                };
                let hdrs = vec![
                    ("Content-Type", m.media_type.clone()),
                    ("Content-Length", m.bytes.len().to_string()),
                    ("Docker-Content-Digest", resolved_digest),
                ];
                if method == "HEAD" {
                    return Ok(reply(200, hdrs, Vec::new()));
                }
                if method == "GET" {
                    return Ok(reply(200, hdrs, m.bytes.clone()));
                }
            }

            Ok(reply(404, vec![], b"{}".to_vec()))
        })
    }
}

struct TestDrbg {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 48],
    pos: usize,
}

impl TestDrbg {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buf: [0u8; 48],
            pos: 48,
        }
    }

    fn refill(&mut self) {
        let mut input = Vec::with_capacity(64);
        input.extend_from_slice(b"os-cowfs-oci-test-drbg-v4");
        input.extend_from_slice(&self.seed);
        input.extend_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        self.buf = *cowtree::sha384(&input);
        self.pos = 0;
    }
}

impl TryRng for TestDrbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        let mut off = 0;
        while off < dst.len() {
            if self.pos >= self.buf.len() {
                self.refill();
            }
            let take = (dst.len() - off).min(self.buf.len() - self.pos);
            dst[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
        }
        Ok(())
    }
}

impl TryCryptoRng for TestDrbg {}

fn slh_key_from_seed(seed: &[u8; 32]) -> [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN] {
    let mut drbg = TestDrbg::new(*seed);
    slh_dsa_keygen(&mut drbg)
}

fn sign_bytes(seed: &[u8; 32], subject_bytes: &[u8]) -> (Vec<u8>, Trust, String) {
    let mldsa_pk = mldsa87_public_key_from_seed(seed);
    let slh_sk = slh_key_from_seed(seed);
    let slh_pk = slh_dsa_public_key_from_secret(&slh_sk).unwrap();
    let sig_json = serde_json::to_vec(
        &sign_dual_v4(SIGNING_DOMAIN_OCI_ARTIFACT_V4, subject_bytes, seed, &slh_sk).unwrap(),
    )
    .unwrap();
    let mut trust = Trust::default();
    let key_id = trust.add_release_key(&mldsa_pk).unwrap();
    trust.add_release_slh_key(&slh_pk).unwrap();
    (sig_json, trust, key_id)
}

async fn read_file_from_fs<H: cowtree::HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    name: &str,
) -> vfs::Result<Vec<u8>> {
    let cred = root_cred();
    let entry = fs.lookup(&cred, &fs.root(), name).await?;
    let meta = fs.metadata(&cred, &entry.handle).await?;
    let mut ro = OpenOptions::new();
    ro.read(true);
    let open = fs.open(&cred, &entry.handle, &ro).await?;
    let mut out = vec![0u8; meta.size as usize];
    let mut off = 0usize;
    while off < out.len() {
        let n = fs.read_at(&open, &mut out[off..], off as u64).await?;
        if n == 0 {
            break;
        }
        off += n;
    }
    fs.release(&open).await?;
    out.truncate(off);
    Ok(out)
}

async fn write_new_file<H: cowtree::HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    name: &str,
    data: &[u8],
) {
    let cred = root_cred();
    let mut rw = OpenOptions::new();
    rw.read(true).write(true).create_new(true);
    let (_, open) = fs
        .create(&cred, &fs.root(), name, 0o644, &rw)
        .await
        .unwrap();
    fs.write_at(&open, data, WriteAt::Offset(0)).await.unwrap();
    fs.release(&open).await.unwrap();
}

#[test]
fn oci_03_pqc_mldsa87_referrer_sign_verify_tamper_and_revoke() {
    run(async {
        let reg = MockRegistry::new();
        let client = reg.client("origin");
        let head = Rc::new(MemoryHeadStore::new());
        let packs = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("signed-vol".into());
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        CowFs::format_volume_with_crypto(
            &*head,
            &*packs,
            vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&pub_ctx),
        )
        .await
        .unwrap();
        let fs = CowFs::open(
            Rc::clone(&head),
            Rc::clone(&packs),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(test_clock()),
        )
        .await
        .unwrap();
        write_new_file(&fs, "hello.txt", b"signed-payload-v1").await;
        fs.commit_tx_group().await.unwrap();
        fs.close_clean().await.unwrap();

        let pub_push = OciPushOptions {
            allow_public_unencrypted: true,
            ..OciPushOptions::default()
        };
        // Default push rejects PublicUnencrypted without explicit opt-in (Wave E H6).
        assert_eq!(
            push_cowfs_snapshot(
                &*head,
                &*packs,
                &vol,
                None,
                &client,
                "org/app",
                "v1",
                OciPushOptions::default(),
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );
        let pushed = push_cowfs_snapshot(
            &*head,
            &*packs,
            &vol,
            None,
            &client,
            "org/app",
            "v1",
            pub_push.clone(),
        )
        .await
        .unwrap();

        let (sub_dig, sub_mt, sub_bytes) = client.get_manifest("org/app", "v1").await.unwrap();
        assert_eq!(sub_dig, pushed.manifest_digest);

        let key = [7u8; 32];
        let (sig_json, mut trust, key_id) = sign_bytes(&key, &sub_bytes);
        attach_pqc_signature(
            &client,
            "org/app",
            &sub_dig,
            &sub_mt,
            sub_bytes.len() as u64,
            &sig_json,
        )
        .await
        .unwrap();

        // Trusted ML-DSA-87 verification succeeds.
        let (verified_digest, verified_key) =
            verify_pqc_referrers(&client, "org/app", "v1", &trust)
                .await
                .unwrap();
        assert_eq!(verified_digest, sub_dig);
        assert_eq!(verified_key, key_id);

        // Production pull without trust or explicit allow_unsigned_dev fails closed (EACCES).
        assert_eq!(
            pull_cowfs_snapshot(
                &client,
                "org/app",
                "v1",
                &*Rc::new(MemoryHeadStore::new()),
                &*Rc::new(MemoryPackStore::new()),
                &VolumeId("untrusted-pull".into()),
                None,
                (test_clock())(),
                None,
                false,
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );

        // Untrusted key set fails closed.
        let other_key = [9u8; 32];
        let (_, other_trust, _) = sign_bytes(&other_key, &sub_bytes);
        assert!(
            verify_pqc_referrers(&client, "org/app", "v1", &other_trust)
                .await
                .is_err()
        );

        // Revoked key fails closed.
        trust.revoked.insert(key_id.clone());
        assert!(
            verify_pqc_referrers(&client, "org/app", "v1", &trust)
                .await
                .is_err()
        );

        // Tampered signature fails closed.
        let reg_tampered = MockRegistry::new();
        let client_t = reg_tampered.client("tamper");
        push_cowfs_snapshot(
            &*head,
            &*packs,
            &vol,
            None,
            &client_t,
            "org/app",
            "v1",
            pub_push,
        )
        .await
        .unwrap();
        let (bad_sig, clean_trust, _) = sign_bytes(&key, b"different-manifest-bytes");
        attach_pqc_signature(
            &client_t,
            "org/app",
            &sub_dig,
            &sub_mt,
            sub_bytes.len() as u64,
            &bad_sig,
        )
        .await
        .unwrap();
        assert!(
            verify_pqc_referrers(&client_t, "org/app", "v1", &clean_trust)
                .await
                .is_err()
        );
    });
}

#[test]
fn oci_05_sharded_cowfs_snapshot_mirror_offline_lazy_mount_corruption_and_fork() {
    run(async {
        let head = Rc::new(MemoryHeadStore::new());
        let packs = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("multi-pack-vol".into());
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        CowFs::format_volume_with_crypto(
            &*head,
            &*packs,
            vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&pub_ctx),
        )
        .await
        .unwrap();
        let fs = CowFs::open(
            Rc::clone(&head),
            Rc::clone(&packs),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(test_clock()),
        )
        .await
        .unwrap();
        let cred = root_cred();

        // Create 5 files across 5 separate tx-group commits so we produce >= 5 distinct COWP packs!
        let mut expected_files: Vec<(String, Vec<u8>)> = Vec::new();
        for idx in 0..5u8 {
            let name = format!("shard_file_{idx}.bin");
            let mut payload = vec![0u8; 32 * 1024];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = ((i * 13 + usize::from(idx) * 41) & 0xff) as u8;
            }
            write_new_file(&fs, &name, &payload).await;
            fs.commit_tx_group().await.unwrap();
            expected_files.push((name, payload));
        }
        let local_packs = packs.list_packs().await.unwrap();
        assert!(
            local_packs.len() >= 5,
            "expected >= 5 distinct COWP packs, got {}",
            local_packs.len()
        );
        fs.close_clean().await.unwrap();

        // Push to Origin Registry A with max_layers_per_shard = 2 -> sharded OCI Image Index!
        let reg_a = MockRegistry::new();
        let client_a = reg_a.client("origin-a");
        let pushed = push_cowfs_snapshot(
            &*head,
            &*packs,
            &vol,
            None,
            &client_a,
            "team/snap",
            "v1",
            OciPushOptions {
                max_layers_per_shard: 2,
                allow_public_unencrypted: true,
                ..OciPushOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(pushed.media_type, OCI_IMAGE_INDEX_MEDIA_TYPE);
        assert!(
            pushed.shards >= 3,
            "expected >= 3 shards, got {}",
            pushed.shards
        );

        // Verify ZERO byte-format conversion: pack blobs stored in Registry A equal exact raw COWP
        // v2 packs addressed by their real OCI SHA-256 digest (distinct from 96-hex CasDigest)!
        let sample_pid: &PackId = &local_packs[0];
        assert_eq!(sample_pid.0.len(), 96);
        let local_pack_len = packs.stat_pack(sample_pid).await.unwrap().unwrap();
        let local_pack_bytes = packs
            .read_pack_range(sample_pid, 0, local_pack_len as u32)
            .await
            .unwrap();
        let sample_oci_digest = oci_sha256(&local_pack_bytes).to_prefixed();
        let remote_pack_bytes = client_a
            .get_blob("team/snap", &sample_oci_digest)
            .await
            .unwrap();
        assert_eq!(
            remote_pack_bytes, local_pack_bytes,
            "COWP packs must be stored verbatim"
        );

        // Sign the sharded OCI Image Index on Origin A.
        let (idx_dig, idx_mt, idx_bytes) = client_a.get_manifest("team/snap", "v1").await.unwrap();
        let key = [42u8; 32];
        let (sig_json, trust, key_id) = sign_bytes(&key, &idx_bytes);
        attach_pqc_signature(
            &client_a,
            "team/snap",
            &idx_dig,
            &idx_mt,
            idx_bytes.len() as u64,
            &sig_json,
        )
        .await
        .unwrap();

        // Generically mirror Origin A -> Independent Registry B (with referrers).
        let reg_b = MockRegistry::new();
        let client_b = reg_b.client("mirror-b");
        let mirrored_digest = mirror_oci_artifact(
            &client_a,
            "team/snap",
            "v1",
            &client_b,
            "mirror/snap",
            "mirrored",
            true,
        )
        .await
        .unwrap();
        assert_eq!(mirrored_digest, idx_dig);

        // SHUT DOWN Origin Registry A completely! Any call to A now fails with ENOTCONN.
        reg_a.offline.set(true);
        assert_eq!(
            client_a.get_manifest("team/snap", "v1").await.unwrap_err(),
            Errno::ENOTCONN
        );

        // Verify ML-DSA-87 referrer signature directly on Mirror B while Origin A is offline!
        let (ver_dig, ver_key) =
            verify_pqc_referrers(&client_b, "mirror/snap", "mirrored", &trust)
                .await
                .unwrap();
        assert_eq!(ver_dig, idx_dig);
        assert_eq!(ver_key, key_id);

        // Reset Mirror B blob-get telemetry and open lazy RO mount from Mirror B ONLY.
        reg_b.blob_gets.borrow_mut().clear();
        let mut pack_digest_set: HashSet<String> = HashSet::new();
        for p in &local_packs {
            let plen = packs.stat_pack(p).await.unwrap().unwrap();
            let raw = packs.read_pack_range(p, 0, plen as u32).await.unwrap();
            pack_digest_set.insert(oci_sha256(&raw).to_prefixed());
        }

        let pub_pull_opts = os_cowfs::oci_snapshot::OciPullOptions {
            allow_public_unencrypted: true,
            ..Default::default()
        };
        let mounted = os_cowfs::oci_snapshot::open_oci_snapshot_cowfs_with_options(
            reg_b.client("mirror-b"),
            "mirror/snap",
            "mirrored",
            CowFsConfig::local_native(test_clock()),
            Some(&trust),
            false,
            pub_pull_opts.clone(),
        )
        .await
        .expect("lazy mount from independent mirror succeeds while origin is offline");
        assert_eq!(
            mounted.head_store_rc().verified_key(),
            Some(key_id.as_str())
        );

        // ZERO COWP data packs downloaded at mount time!
        let pack_fetches_at_mount = reg_b
            .blob_gets
            .borrow()
            .iter()
            .filter(|(d, _)| pack_digest_set.contains(d))
            .count();
        assert_eq!(
            pack_fetches_at_mount, 0,
            "0 COWP packs may be fetched at mount"
        );

        // Immutable RO enforcement.
        assert_eq!(mounted.capabilities().writer_model, WriterModel::Immutable);
        assert_eq!(
            mounted
                .mkdir(&cred, &mounted.root(), "nope", 0o755)
                .await
                .unwrap_err(),
            Errno::EROFS
        );

        // Read files across multiple shards via bounded Range reads!
        for (name, expected) in &expected_files[..4] {
            let got = read_file_from_fs(&mounted, name).await.unwrap();
            assert_eq!(&got, expected, "mismatch reading {name}");
        }
        let range_fetches: Vec<_> = reg_b
            .blob_gets
            .borrow()
            .iter()
            .filter(|(d, r)| pack_digest_set.contains(d) && r.is_some())
            .cloned()
            .collect();
        assert!(
            !range_fetches.is_empty(),
            "expected lazy Range fetches for COWP packs"
        );
        assert!(
            reg_b.max_range_len.get() <= 1024 * 1024,
            "every Range fetch must be <= 1 MiB"
        );

        // Corruption detection: flip 1 bit in Mirror B's next Range response for uncached file #4 -> EIO!
        reg_b.corrupt_next_range.set(true);
        assert_eq!(
            read_file_from_fs(&mounted, &expected_files[4].0)
                .await
                .unwrap_err(),
            Errno::EIO
        );
        // Clean retry succeeds!
        assert_eq!(
            read_file_from_fs(&mounted, &expected_files[4].0)
                .await
                .unwrap(),
            expected_files[4].1
        );

        // cowfsck passes on the lazily mounted mirror snapshot.
        let hs = mounted.head_store_rc();
        let ps = mounted.pack_store_rc();
        let fsck = verify_volume(&*hs, &*ps, mounted.volume_id())
            .await
            .unwrap();
        assert!(fsck.ok, "fsck errors: {:?}", fsck.errors);

        // Pull into a fresh local cowfs store with ML-DSA-87 trust verification -> O(1) fork -> mutate!
        let local_head = Rc::new(MemoryHeadStore::new());
        let local_packs_store = Rc::new(MemoryPackStore::new());
        let pulled_vol = VolumeId("pulled-local".into());
        let pull_resp = os_cowfs::oci_snapshot::pull_cowfs_snapshot_with_options(
            &client_b,
            "mirror/snap",
            "mirrored",
            &*local_head,
            &*local_packs_store,
            &pulled_vol,
            Some("base"),
            (test_clock())(),
            Some(&trust),
            false,
            pub_pull_opts,
        )
        .await
        .expect("verified pull from mirror succeeds");
        assert_eq!(pull_resp.verified_key.as_deref(), Some(key_id.as_str()));
        assert!(
            verify_volume_strict(&*local_head, &*local_packs_store, &pulled_vol)
                .await
                .unwrap()
                .ok
        );

        // O(1) fork and mutate!
        let pulled_fs = CowFs::open(
            Rc::clone(&local_head),
            Rc::clone(&local_packs_store),
            pulled_vol.clone(),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(test_clock()),
        )
        .await
        .unwrap();
        let forked_vol = VolumeId("forked-rw".into());
        pulled_fs
            .fork_volume(Some("base"), forked_vol.clone(), false)
            .await
            .unwrap();
        pulled_fs.close_clean().await.unwrap();

        let fork_fs = CowFs::open(
            Rc::clone(&local_head),
            Rc::clone(&local_packs_store),
            forked_vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(test_clock()),
        )
        .await
        .unwrap();
        write_new_file(&fork_fs, "mutated.txt", b"forked-change").await;
        fork_fs.commit_tx_group().await.unwrap();
        assert_eq!(
            read_file_from_fs(&fork_fs, "mutated.txt").await.unwrap(),
            b"forked-change"
        );
        assert_eq!(
            read_file_from_fs(&fork_fs, &expected_files[0].0)
                .await
                .unwrap(),
            expected_files[0].1
        );
        fork_fs.close_clean().await.unwrap();
        assert!(
            verify_volume_strict(&*local_head, &*local_packs_store, &forked_vol)
                .await
                .unwrap()
                .ok
        );

        // Also check the shard manifest layer media type uses COWFS_PACK_LAYER_MEDIA_TYPE.
        let index: OciImageIndex = os_image::parse(&idx_bytes).unwrap();
        let (_sd, _smt, shard0_bytes) = client_b
            .get_manifest("mirror/snap", &index.manifests[0].digest)
            .await
            .unwrap();
        let shard0: OciImageManifest = os_image::parse(&shard0_bytes).unwrap();
        assert!(
            shard0
                .layers
                .iter()
                .any(|l| l.media_type == COWFS_PACK_LAYER_MEDIA_TYPE)
        );
    });
}

struct VecStream(Vec<u8>, usize);
impl StreamSink for VecStream {
    fn write_chunk<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        })
    }
}
impl StreamSource for VecStream {
    fn read_chunk<'a>(&'a mut self, bytes: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let rem = self.0.len().saturating_sub(self.1);
            let n = rem.min(bytes.len());
            bytes[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
            self.1 += n;
            Ok(n)
        })
    }
}

#[test]
fn oci_08_volume_device_ioctls_work_without_new_syscalls_and_reject_unknown_fields() {
    run(async {
        // Verify strict deny_unknown_fields on all 4 ioctl request structs.
        assert!(
            serde_json::from_str::<CowfsOciPushReq>(r#"{"reference":"a/b:v1","extra":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<CowfsOciPullReq>(r#"{"reference":"a/b:v1","extra":1}"#).is_err()
        );
        assert!(serde_json::from_str::<CowfsOciImportReq>(r#"{"stream_fd":0,"extra":1}"#).is_err());
        assert!(serde_json::from_str::<CowfsOciExportReq>(r#"{"stream_fd":1,"extra":1}"#).is_err());

        // Exercise COWFS_IOC_OCI_EXPORT -> COWFS_IOC_OCI_IMPORT -> COWFS_IOC_OCI_PUSH -> COWFS_IOC_OCI_PULL
        // via VolumeDevice (exact ioctl path used by in-OS `cowfs` CLI!).
        let head = Rc::new(MemoryHeadStore::new());
        let packs = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("ioctl-src".into());
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        CowFs::format_volume_with_crypto(
            &*head,
            &*packs,
            vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&pub_ctx),
        )
        .await
        .unwrap();
        let fs = Rc::new(
            CowFs::open(
                Rc::clone(&head),
                Rc::clone(&packs),
                vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(test_clock()),
            )
            .await
            .unwrap(),
        );
        write_new_file(&fs, "note.txt", b"via-ioctl").await;
        fs.commit_tx_group().await.unwrap();

        let dev = CowFsVolumeDevice::from_mounted(Rc::clone(&fs));
        assert!(vfs::vblk::is_cowfs_or_blk_ioctl(
            cowfs_ioctl::COWFS_IOC_OCI_PUSH
        ));
        assert!(vfs::vblk::is_cowfs_or_blk_ioctl(
            cowfs_ioctl::COWFS_IOC_OCI_PULL
        ));
        assert!(vfs::vblk::is_cowfs_or_blk_ioctl(
            cowfs_ioctl::COWFS_IOC_OCI_IMPORT
        ));
        assert!(vfs::vblk::is_cowfs_or_blk_ioctl(
            cowfs_ioctl::COWFS_IOC_OCI_EXPORT
        ));

        // 1. Export tar+gzip via VolumeDevice::cowfs_oci_export
        let mut sink = VecStream(Vec::new(), 0);
        let exp_req = CowfsOciExportReq {
            stream_fd: 1,
            snapshot: None,
            uncompressed: false,
        };
        let exp_resp: CowfsOciExportResp =
            vfs::vblk::VolumeDevice::cowfs_oci_export(&dev, &exp_req, &mut sink)
                .await
                .unwrap();
        assert!(!sink.0.is_empty());

        // 2. Import into a fresh volume via VolumeDevice::cowfs_oci_import
        let imp_hs = Rc::new(MemoryHeadStore::new());
        let imp_dev = CowFsVolumeDevice::unmounted(
            VolumeId("ioctl-imp".into()),
            Rc::clone(&imp_hs),
            Rc::new(MemoryPackStore::new()),
            WriterModel::Local,
            Durability::TreeCommit,
            test_clock(),
        );
        // R6-H16: dry-run computes exact deterministic root without creating volume; invalid
        // expected_root_sha384 fails EINVAL; wrong root fails ESTALE leaving volume untouched;
        // exact root promotes cleanly.
        let tar_bytes = sink.0.clone();
        let bad_hex_req = CowfsOciImportReq {
            stream_fd: 0,
            snapshot_name: None,
            target_volume: None,
            strip_setuid: false,
            expected_diff_id: None,
            expected_root_sha384: Some("00".repeat(48)),
            stage_timestamp_secs: Some(1_700_000_000),
            dry_run: false,
        };
        let mut s_bad_hex = VecStream(tar_bytes.clone(), 0);
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_import(&imp_dev, &bad_hex_req, &mut s_bad_hex)
                .await
                .unwrap_err(),
            abi::Errno::EINVAL
        );
        let dry_req = CowfsOciImportReq {
            stream_fd: 0,
            snapshot_name: Some("ignored".into()),
            target_volume: None,
            strip_setuid: false,
            expected_diff_id: Some(exp_resp.diff_id.clone()),
            expected_root_sha384: None,
            stage_timestamp_secs: Some(1_700_000_000),
            dry_run: true,
        };
        let mut s_dry = VecStream(tar_bytes.clone(), 0);
        let dry_resp: CowfsOciImportResp =
            vfs::vblk::VolumeDevice::cowfs_oci_import(&imp_dev, &dry_req, &mut s_dry)
                .await
                .unwrap();
        assert_eq!(
            imp_hs.read_head(&VolumeId("ioctl-imp".into())).await.unwrap_err(),
            abi::Errno::ENOENT
        );
        let wrong_req = CowfsOciImportReq {
            stream_fd: 0,
            snapshot_name: Some("imported".into()),
            target_volume: None,
            strip_setuid: false,
            expected_diff_id: Some(exp_resp.diff_id.clone()),
            expected_root_sha384: Some("aa".repeat(48)),
            stage_timestamp_secs: Some(1_700_000_000),
            dry_run: false,
        };
        let mut s_wrong = VecStream(tar_bytes.clone(), 0);
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_import(&imp_dev, &wrong_req, &mut s_wrong)
                .await
                .unwrap_err(),
            abi::Errno::ESTALE
        );
        assert_eq!(
            imp_hs.read_head(&VolumeId("ioctl-imp".into())).await.unwrap_err(),
            abi::Errno::ENOENT
        );
        let imp_req = CowfsOciImportReq {
            stream_fd: 0,
            snapshot_name: Some("imported".into()),
            target_volume: None,
            strip_setuid: false,
            expected_diff_id: Some(exp_resp.diff_id.clone()),
            expected_root_sha384: Some(dry_resp.root.clone()),
            stage_timestamp_secs: Some(1_700_000_000),
            dry_run: false,
        };
        let mut src_stream = VecStream(tar_bytes, 0);
        let imp_resp: CowfsOciImportResp =
            vfs::vblk::VolumeDevice::cowfs_oci_import(&imp_dev, &imp_req, &mut src_stream)
                .await
                .unwrap();
        assert_eq!(imp_resp.root, dry_resp.root);
        assert_eq!(imp_resp.diff_id, exp_resp.diff_id);
        assert_eq!(imp_resp.snapshot.as_deref(), Some("imported"));

        // 3. Push via VolumeDevice::cowfs_oci_push and pull via VolumeDevice::cowfs_oci_pull
        let reg = MockRegistry::new();
        // Default ioctl push without explicit allow_public_unencrypted fails closed (Wave E H6).
        let push_denied = CowfsOciPushReq {
            reference: "ioctl/test:v1".into(),
            volume: None,
            snapshot: None,
            tar: false,
            max_layers_per_shard: None,
            allow_public_unencrypted: false,
            expected_root_sha384: None,
            tenant: None,
            attach_signature: None,
        };
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_push(&dev, &push_denied, reg.transport("reg"))
                .await
                .unwrap_err(),
            Errno::EACCES
        );
        // R2-H10 (#134): mismatched `volume` fails with EINVAL; stale `expected_root_sha384` fails ESTALE.
        let wrong_vol_req = CowfsOciPushReq {
            reference: "ioctl/test:v1".into(),
            volume: Some("wrong-volume-id".into()),
            snapshot: None,
            tar: false,
            max_layers_per_shard: None,
            allow_public_unencrypted: true,
            expected_root_sha384: None,
            tenant: None,
            attach_signature: None,
        };
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_push(&dev, &wrong_vol_req, reg.transport("reg"))
                .await
                .unwrap_err(),
            Errno::EINVAL
        );
        let stale_root_req = CowfsOciPushReq {
            reference: "ioctl/test:v1".into(),
            volume: None,
            snapshot: None,
            tar: false,
            max_layers_per_shard: None,
            allow_public_unencrypted: true,
            expected_root_sha384: Some("ff".repeat(48)),
            tenant: None,
            attach_signature: None,
        };
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_push(&dev, &stale_root_req, reg.transport("reg"))
                .await
                .unwrap_err(),
            Errno::ESTALE
        );
        let push_req = CowfsOciPushReq {
            reference: "ioctl/test:v1".into(),
            volume: None,
            snapshot: None,
            tar: false,
            max_layers_per_shard: None,
            allow_public_unencrypted: true,
            expected_root_sha384: None,
            tenant: None,
            attach_signature: None,
        };
        let push_resp: CowfsOciPushResp =
            vfs::vblk::VolumeDevice::cowfs_oci_push(&dev, &push_req, reg.transport("reg"))
                .await
                .unwrap();
        assert_eq!(push_resp.repo, "ioctl/test");
        assert!(push_resp.volume.as_deref().is_some_and(|v| !v.is_empty()));
        assert!(push_resp.root_sha384.as_deref().is_some_and(|r| r.len() == 96));
        assert!(push_resp.manifest_bytes_b64.is_some());
        assert!(push_resp.manifest_size.is_some_and(|sz| sz > 0));

        let pull_head = Rc::new(MemoryHeadStore::new());
        let pull_packs = Rc::new(MemoryPackStore::new());
        let pull_dev = CowFsVolumeDevice::unmounted(
            VolumeId("ioctl-pulled".into()),
            Rc::clone(&pull_head),
            Rc::clone(&pull_packs),
            WriterModel::Local,
            Durability::TreeCommit,
            test_clock(),
        );
        // Unsigned pull without allow_unsigned_dev fails closed with EACCES.
        let denied_req = CowfsOciPullReq {
            reference: "ioctl/test:v1".into(),
            snapshot_name: Some("pulled".into()),
            target_volume: None,
            trust_json: None,
            allow_unsigned_dev: false,
            allow_public_unencrypted: true,
            initial_epoch: None,
        };
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_pull(&pull_dev, &denied_req, reg.transport("reg"))
                .await
                .unwrap_err(),
            Errno::EACCES
        );
        // Plaintext pull without explicit allow_public_unencrypted fails closed with EACCES (H6).
        let denied_plain_req = CowfsOciPullReq {
            reference: "ioctl/test:v1".into(),
            snapshot_name: Some("pulled".into()),
            target_volume: None,
            trust_json: None,
            allow_unsigned_dev: true,
            allow_public_unencrypted: false,
            initial_epoch: None,
        };
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_pull(
                &pull_dev,
                &denied_plain_req,
                reg.transport("reg"),
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );

        let pull_req = CowfsOciPullReq {
            reference: "ioctl/test:v1".into(),
            snapshot_name: Some("pulled".into()),
            target_volume: None,
            trust_json: None,
            allow_unsigned_dev: true,
            allow_public_unencrypted: true,
            initial_epoch: None,
        };
        let pull_resp: CowfsOciPullResp =
            vfs::vblk::VolumeDevice::cowfs_oci_pull(&pull_dev, &pull_req, reg.transport("reg"))
                .await
                .unwrap();
        assert_eq!(pull_resp.manifest_digest, push_resp.manifest_digest);
        let pulled_fs = CowFs::open(
            pull_head,
            pull_packs,
            VolumeId("ioctl-pulled".into()),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(test_clock()),
        )
        .await
        .unwrap();
        assert_eq!(
            read_file_from_fs(&pulled_fs, "note.txt").await.unwrap(),
            b"via-ioctl"
        );

        // Ensure VblkRegistry::dispatch_volume_ioctl rejects unprivileged pull/import with EPERM!
        let mut non_root = Cred::root();
        non_root.identity.id = 1000;
        let err = VblkRegistry::dispatch_volume_ioctl(
            &pull_dev,
            Some("vd0"),
            None,
            &non_root,
            true,
            false,
            cowfs_ioctl::COWFS_IOC_OCI_PULL,
            &serde_json::to_vec(&pull_req).unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, Errno::EPERM);
    });
}

#[test]
fn oci_snapshot_cas_pack_id_to_oci_sha256_mapping_and_tamper_rejection() {
    run(async {
        let head = Rc::new(MemoryHeadStore::new());
        let packs = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("vol-cas-oci-map".into());
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        CowFs::format_volume_with_crypto(
            &*head,
            &*packs,
            vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&pub_ctx),
        )
        .await
        .unwrap();
        let fs = CowFs::open(
            Rc::clone(&head),
            Rc::clone(&packs),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(test_clock()),
        )
        .await
        .unwrap();
        let big = vec![0x5cu8; 96 * 1024];
        write_new_file(&fs, "blob.bin", &big).await;
        fs.commit_tx_group().await.unwrap();
        fs.close_clean().await.unwrap();

        let reg = MockRegistry::new();
        let client = reg.client("map-test");
        let pushed = push_cowfs_snapshot(
            &*head,
            &*packs,
            &vol,
            None,
            &client,
            "org/map",
            "v2",
            OciPushOptions {
                allow_public_unencrypted: true,
                ..OciPushOptions::default()
            },
        )
        .await
        .unwrap();

        // Inspect manifest: every COWP pack layer must carry real OciSha256 + 96-hex CasDigest annotation.
        let (_mdig, _mt, mbytes) = client.get_manifest("org/map", "v2").await.unwrap();
        let mut manifest: OciImageManifest = serde_json::from_slice(&mbytes).unwrap();
        let pack_layers: Vec<_> = manifest
            .layers
            .iter()
            .filter(|l| l.media_type == COWFS_PACK_LAYER_MEDIA_TYPE)
            .collect();
        assert!(!pack_layers.is_empty());
        for layer in &pack_layers {
            assert!(parse_sha256_digest(&layer.digest).is_some());
            let pid = layer
                .annotations
                .as_ref()
                .and_then(|a| a.get(COWFS_PACK_ID_ANNOTATION))
                .expect("COWP layer must carry org.os.cowfs.pack_id");
            assert_eq!(pid.len(), 96);
            assert_ne!(layer.digest, format!("sha256:{pid}"));
        }

        // Valid pull verifies both OciSha256 and CasDigest (SHA-384).
        let dst_head = Rc::new(MemoryHeadStore::new());
        let dst_packs = Rc::new(MemoryPackStore::new());
        let pub_pull_opts = os_cowfs::oci_snapshot::OciPullOptions {
            allow_public_unencrypted: true,
            ..Default::default()
        };
        let pulled = os_cowfs::oci_snapshot::pull_cowfs_snapshot_with_options(
            &client,
            "org/map",
            &pushed.manifest_digest,
            &*dst_head,
            &*dst_packs,
            &VolumeId("vol-pulled-ok".into()),
            None,
            test_clock()(),
            None,
            true,
            pub_pull_opts.clone(),
        )
        .await
        .unwrap();
        assert_eq!(pulled.packs_pulled, pack_layers.len() as u64);

        // Tamper 1: missing `org.os.cowfs.pack_id` annotation -> EIO.
        let mut missing_ann = manifest.clone();
        for layer in &mut missing_ann.layers {
            if layer.media_type == COWFS_PACK_LAYER_MEDIA_TYPE {
                layer.annotations = None;
            }
        }
        let missing_bytes = serde_json::to_vec(&missing_ann).unwrap();
        client
            .put_manifest(
                "org/map",
                "missing-ann",
                "application/vnd.oci.image.manifest.v1+json",
                &missing_bytes,
            )
            .await
            .unwrap();
        let err = os_cowfs::oci_snapshot::pull_cowfs_snapshot_with_options(
            &client,
            "org/map",
            "missing-ann",
            &*Rc::new(MemoryHeadStore::new()),
            &*Rc::new(MemoryPackStore::new()),
            &VolumeId("vol-missing-ann".into()),
            None,
            test_clock()(),
            None,
            true,
            pub_pull_opts.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, Errno::EIO);

        // Tamper 2: point a valid pack_id to a DIFFERENT valid OCI blob (mismatched CasDigest vs OciSha256) -> EIO!
        let decoy = b"valid-oci-blob-but-wrong-cowp-sha384".to_vec();
        let decoy_digest = oci_sha256(&decoy).to_prefixed();
        client
            .put_blob_monolithic("org/map", &decoy_digest, &decoy)
            .await
            .unwrap();
        for layer in &mut manifest.layers {
            if layer.media_type == COWFS_PACK_LAYER_MEDIA_TYPE {
                layer.digest = decoy_digest.clone();
                layer.size = decoy.len() as u64;
            }
        }
        let bad_bytes = serde_json::to_vec(&manifest).unwrap();
        client
            .put_manifest(
                "org/map",
                "mismatch-cas",
                "application/vnd.oci.image.manifest.v1+json",
                &bad_bytes,
            )
            .await
            .unwrap();
        let err2 = os_cowfs::oci_snapshot::pull_cowfs_snapshot_with_options(
            &client,
            "org/map",
            "mismatch-cas",
            &*Rc::new(MemoryHeadStore::new()),
            &*Rc::new(MemoryPackStore::new()),
            &VolumeId("vol-mismatch".into()),
            None,
            test_clock()(),
            None,
            true,
            pub_pull_opts,
        )
        .await
        .unwrap_err();
        assert_eq!(err2, Errno::EIO);
    });
}

#[test]
fn oci_06_lazy_mount_and_pull_enforce_trust_revocation_and_explicit_dev_flag() {
    run(async {
        let head = Rc::new(MemoryHeadStore::new());
        let packs = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("trust-mount-vol".into());
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        CowFs::format_volume_with_crypto(
            &*head,
            &*packs,
            vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&pub_ctx),
        )
        .await
        .unwrap();
        let fs = CowFs::open(
            Rc::clone(&head),
            Rc::clone(&packs),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(test_clock()),
        )
        .await
        .unwrap();
        write_new_file(&fs, "hello.txt", b"signed-lazy-mount").await;
        fs.commit_tx_group().await.unwrap();
        fs.close_clean().await.unwrap();

        let reg = MockRegistry::new();
        let client = reg.client("origin");
        let pushed = push_cowfs_snapshot(
            &*head,
            &*packs,
            &vol,
            None,
            &client,
            "org/sysroot",
            "v1",
            OciPushOptions {
                allow_public_unencrypted: true,
                ..OciPushOptions::default()
            },
        )
        .await
        .unwrap();
        let (sub_dig, sub_mt, sub_bytes) = client.get_manifest("org/sysroot", "v1").await.unwrap();
        assert_eq!(sub_dig, pushed.manifest_digest);

        let key = [0x33u8; 32];
        let (sig_json, mut trust, key_id) = sign_bytes(&key, &sub_bytes);

        // 1. Unsigned snapshot (no referrer attached) MUST fail closed in prod mode
        //    both when a trust anchor is supplied AND when trust is None with allow_unsigned_dev=false.
        assert_eq!(
            open_oci_snapshot_cowfs(
                reg.client("origin"),
                "org/sysroot",
                "v1",
                CowFsConfig::local_native(test_clock()),
                Some(&trust),
                false,
            )
            .await
            .err(),
            Some(Errno::EACCES)
        );
        assert_eq!(
            open_oci_snapshot_cowfs(
                reg.client("origin"),
                "org/sysroot",
                "v1",
                CowFsConfig::local_native(test_clock()),
                None,
                false,
            )
            .await
            .err(),
            Some(Errno::EACCES)
        );
        assert_eq!(
            pull_cowfs_snapshot(
                &client,
                "org/sysroot",
                "v1",
                &*Rc::new(MemoryHeadStore::new()),
                &*Rc::new(MemoryPackStore::new()),
                &VolumeId("unsigned-prod".into()),
                None,
                (test_clock())(),
                Some(&trust),
                false,
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );

        // 2. Explicit dev flag (trust=None, allow_unsigned_dev=true) still permits unsigned mount & pull
        //    when the caller also explicitly opts in to `allow_public_unencrypted: true`.
        let pub_pull_opts = os_cowfs::oci_snapshot::OciPullOptions {
            allow_public_unencrypted: true,
            ..Default::default()
        };
        let dev_mounted = os_cowfs::oci_snapshot::open_oci_snapshot_cowfs_with_options(
            reg.client("origin"),
            "org/sysroot",
            "v1",
            CowFsConfig::local_native(test_clock()),
            None,
            true,
            pub_pull_opts.clone(),
        )
        .await
        .expect("explicit dev flag allows unsigned lazy mount");
        assert_eq!(dev_mounted.head_store_rc().verified_key(), None);
        assert_eq!(
            read_file_from_fs(&dev_mounted, "hello.txt").await.unwrap(),
            b"signed-lazy-mount"
        );
        let dev_pull = os_cowfs::oci_snapshot::pull_cowfs_snapshot_with_options(
            &client,
            "org/sysroot",
            "v1",
            &*Rc::new(MemoryHeadStore::new()),
            &*Rc::new(MemoryPackStore::new()),
            &VolumeId("unsigned-dev".into()),
            None,
            (test_clock())(),
            None,
            true,
            pub_pull_opts.clone(),
        )
        .await
        .expect("explicit dev flag allows unsigned pull");
        assert_eq!(dev_pull.verified_key, None);

        // 3. Attach ML-DSA-87 referrer signature -> verified lazy mount succeeds with explicit opt-in.
        attach_pqc_signature(
            &client,
            "org/sysroot",
            &sub_dig,
            &sub_mt,
            sub_bytes.len() as u64,
            &sig_json,
        )
        .await
        .unwrap();
        let prod_mounted = os_cowfs::oci_snapshot::open_oci_snapshot_cowfs_with_options(
            reg.client("origin"),
            "org/sysroot",
            "v1",
            CowFsConfig::local_native(test_clock()),
            Some(&trust),
            false,
            pub_pull_opts.clone(),
        )
        .await
        .expect("signed lazy mount succeeds with matching trust");
        assert_eq!(
            prod_mounted.head_store_rc().verified_key(),
            Some(key_id.as_str())
        );
        assert_eq!(
            read_file_from_fs(&prod_mounted, "hello.txt").await.unwrap(),
            b"signed-lazy-mount"
        );

        // 4. Untrusted anchor rejects even if allow_unsigned_dev=true (trust anchor always enforced).
        let (_, other_trust, _) = sign_bytes(&[0x99u8; 32], &sub_bytes);
        assert_eq!(
            os_cowfs::oci_snapshot::open_oci_snapshot_cowfs_with_options(
                reg.client("origin"),
                "org/sysroot",
                "v1",
                CowFsConfig::local_native(test_clock()),
                Some(&other_trust),
                true,
                pub_pull_opts.clone(),
            )
            .await
            .err(),
            Some(Errno::EACCES)
        );

        // 5. Revoking the signing key immediately rejects both lazy mount and pull.
        trust.revoked.insert(key_id);
        assert_eq!(
            os_cowfs::oci_snapshot::open_oci_snapshot_cowfs_with_options(
                reg.client("origin"),
                "org/sysroot",
                "v1",
                CowFsConfig::local_native(test_clock()),
                Some(&trust),
                false,
                pub_pull_opts.clone(),
            )
            .await
            .err(),
            Some(Errno::EACCES)
        );
        assert_eq!(
            os_cowfs::oci_snapshot::pull_cowfs_snapshot_with_options(
                &client,
                "org/sysroot",
                "v1",
                &*Rc::new(MemoryHeadStore::new()),
                &*Rc::new(MemoryPackStore::new()),
                &VolumeId("revoked-pull".into()),
                None,
                (test_clock())(),
                Some(&trust),
                false,
                pub_pull_opts,
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );
    });
}

#[test]
fn wave_e_h6_ioctl_tar_push_blocks_encrypted_and_requires_public_opt_in() {
    run(async {
        let lin = cowtree::generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, 1, dek).unwrap();
        let enc_ctx =
            cowtree::VolumeCryptoContext::encrypted_rw(lin, 1, std::sync::Arc::new(kr)).unwrap();

        let enc_head = Rc::new(MemoryHeadStore::new());
        let enc_packs = Rc::new(MemoryPackStore::new());
        let enc_vol = VolumeId("enc-tar-block".into());
        CowFs::format_volume_with_crypto(
            &*enc_head,
            &*enc_packs,
            enc_vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&enc_ctx),
        )
        .await
        .unwrap();
        let enc_fs = Rc::new(
            CowFs::open(
                Rc::clone(&enc_head),
                Rc::clone(&enc_packs),
                enc_vol.clone(),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(test_clock()).with_crypto(enc_ctx.clone()),
            )
            .await
            .unwrap(),
        );
        write_new_file(&enc_fs, "secret.txt", b"top-secret-plaintext").await;
        enc_fs.commit_tx_group().await.unwrap();
        enc_fs.create_snapshot("s1").await.unwrap();

        let enc_dev = CowFsVolumeDevice::from_mounted(Rc::clone(&enc_fs));
        let reg = MockRegistry::new();
        // Unlocked encrypted mount MUST reject tar push with EACCES whether allow_public_unencrypted is false or true!
        for allow_pub in [false, true] {
            for snap in [None, Some("s1".to_string())] {
                let req = CowfsOciPushReq {
                    reference: "leak/enc:v1".into(),
                    volume: None,
                    snapshot: snap,
                    tar: true,
                    max_layers_per_shard: None,
                    allow_public_unencrypted: allow_pub,
                    expected_root_sha384: None,
                    tenant: None,
                    attach_signature: None,
                };
                assert_eq!(
                    vfs::vblk::VolumeDevice::cowfs_oci_push(&enc_dev, &req, reg.transport("reg"))
                        .await
                        .unwrap_err(),
                    Errno::EACCES,
                    "tar push on encrypted mount must fail closed (allow_pub={allow_pub})"
                );
            }
        }
        // Unmounted encrypted volume device MUST also reject tar push with EACCES.
        let unmounted_enc = CowFsVolumeDevice::unmounted(
            enc_vol,
            enc_head,
            enc_packs,
            WriterModel::Local,
            Durability::TreeCommit,
            test_clock(),
        );
        let unm_req = CowfsOciPushReq {
            reference: "leak/enc-unm:v1".into(),
            volume: None,
            snapshot: None,
            tar: true,
            max_layers_per_shard: None,
            allow_public_unencrypted: true,
            expected_root_sha384: None,
            tenant: None,
            attach_signature: None,
        };
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_push(&unmounted_enc, &unm_req, reg.transport("reg"))
                .await
                .unwrap_err(),
            Errno::EACCES
        );
        assert!(
            reg.inner.borrow().blobs.is_empty() && reg.inner.borrow().manifests.is_empty(),
            "zero blobs or manifests may be uploaded when tar push is rejected"
        );

        // PublicUnencrypted mount requires explicit `allow_public_unencrypted: true` for tar push.
        let pub_head = Rc::new(MemoryHeadStore::new());
        let pub_packs = Rc::new(MemoryPackStore::new());
        let pub_vol = VolumeId("pub-tar-ok".into());
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        CowFs::format_volume_with_crypto(
            &*pub_head,
            &*pub_packs,
            pub_vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&pub_ctx),
        )
        .await
        .unwrap();
        let pub_fs = Rc::new(
            CowFs::open(
                Rc::clone(&pub_head),
                Rc::clone(&pub_packs),
                pub_vol,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(test_clock()),
            )
            .await
            .unwrap(),
        );
        write_new_file(&pub_fs, "readme.txt", b"public-layer").await;
        pub_fs.commit_tx_group().await.unwrap();
        let pub_dev = CowFsVolumeDevice::from_mounted(Rc::clone(&pub_fs));

        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_push(
                &pub_dev,
                &CowfsOciPushReq {
                    reference: "pub/tar:v1".into(),
                    volume: None,
                    snapshot: None,
                    tar: true,
                    max_layers_per_shard: None,
                    allow_public_unencrypted: false,
                    expected_root_sha384: None,
                    tenant: None,
                    attach_signature: None,
                },
                reg.transport("reg"),
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );
        let ok_resp = vfs::vblk::VolumeDevice::cowfs_oci_push(
            &pub_dev,
            &CowfsOciPushReq {
                reference: "pub/tar:v1".into(),
                volume: None,
                snapshot: None,
                tar: true,
                max_layers_per_shard: None,
                allow_public_unencrypted: true,
                expected_root_sha384: None,
                tenant: None,
                attach_signature: None,
            },
            reg.transport("reg"),
        )
        .await
        .unwrap();
        assert_eq!(ok_resp.repo, "pub/tar");

        // Unannotated plaintext volume (encryption: None) also fails closed on tar push.
        let leg_head = Rc::new(MemoryHeadStore::new());
        let leg_packs = Rc::new(MemoryPackStore::new());
        let leg_vol = VolumeId("legacy-plain-tar".into());
        CowFs::format_volume(&*leg_head, &*leg_packs, leg_vol.clone(), 0, 0, 0o755, (test_clock())())
            .await
            .unwrap();
        let leg_dev = CowFsVolumeDevice::unmounted(
            leg_vol,
            leg_head,
            leg_packs,
            WriterModel::Local,
            Durability::TreeCommit,
            test_clock(),
        );
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_push(
                &leg_dev,
                &CowfsOciPushReq {
                    reference: "pub/legacy:v1".into(),
                    volume: None,
                    snapshot: None,
                    tar: true,
                    max_layers_per_shard: None,
                    allow_public_unencrypted: true,
                    expected_root_sha384: None,
                    tenant: None,
                    attach_signature: None,
                },
                reg.transport("reg"),
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );
    });
}

#[test]
fn wave_e_h8_ioctl_pull_forwards_initial_epoch_and_adopts_lineage() {
    use cowtree::{
        BlockLoc, CommitRequest, Digest, ForkRequest, GcLockGuard, GcRoot, HeadStore,
        KeyEpochUpdate, PackId, PackMeta, ReceiveCommitRequest, RoPinGuard, SnapshotRecord,
        StoredDekWrap, VolumeEncryptionMeta, VolumeHead, WriterLease, WriterLockGuard,
    };
    use std::collections::HashSet;
    use vfs::BoxFuture;

    struct DummyGuard;
    impl WriterLockGuard for DummyGuard {}

    struct RemoteAdoptHeadStore {
        inner: MemoryHeadStore,
        adopted_meta: RefCell<Option<VolumeEncryptionMeta>>,
        ops: RefCell<Vec<&'static str>>,
    }

    impl RemoteAdoptHeadStore {
        fn new() -> Self {
            Self {
                inner: MemoryHeadStore::new(),
                adopted_meta: RefCell::new(None),
                ops: RefCell::new(Vec::new()),
            }
        }
    }

    impl HeadStore for RemoteAdoptHeadStore {
        fn adopt_receive_initial_epoch<'a>(
            &'a self,
            _volume: &'a VolumeId,
            update: &'a KeyEpochUpdate,
        ) -> BoxFuture<'a, VolumeEncryptionMeta> {
            Box::pin(async move {
                self.ops.borrow_mut().push("adopt_receive_initial_epoch");
                update.validate()?;
                let meta =
                    VolumeEncryptionMeta::encrypted(update.origin_lineage_id, update.new_key_epoch)?;
                *self.adopted_meta.borrow_mut() = Some(meta.clone());
                Ok(meta)
            })
        }
        fn reserve_receive<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Option<WriterLease>> {
            Box::pin(async move {
                self.ops.borrow_mut().push("reserve_receive");
                let enc = self.adopted_meta.borrow().clone().unwrap_or_else(|| {
                    VolumeEncryptionMeta::encrypted(cowtree::generate_lineage_id().unwrap(), 1)
                        .unwrap()
                });
                let head = VolumeHead {
                    format_version: cowtree::COWFS_FORMAT_VERSION,
                    volume: volume.clone(),
                    incarnation: 1,
                    fence: 1,
                    epoch: 0,
                    root: Digest::ZERO,
                    parent_volume: None,
                    ephemeral_if_unmodified: false,
                    modified: false,
                    updated_at: abi::fs::Timespec { sec: 0, nsec: 0 },
                    encryption: Some(enc),
                };
                Ok(Some(WriterLease {
                    volume: volume.clone(),
                    incarnation: 1,
                    fence: 1,
                    epoch: 0,
                    head,
                    forked_from: None,
                    expires_at: None,
                    guard: Rc::new(DummyGuard),
                }))
            })
        }
        fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
            self.inner.format_version()
        }
        fn create_volume<'a>(
            &'a self,
            head: &'a VolumeHead,
            initial_nodes: &'a [(Digest, Vec<u8>)],
        ) -> BoxFuture<'a, VolumeHead> {
            self.inner.create_volume(head, initial_nodes)
        }
        fn grace_window_secs(&self) -> u64 {
            self.inner.grace_window_secs()
        }
        fn read_head<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
            self.inner.read_head(volume)
        }
        fn stage_objects<'a>(
            &'a self,
            nodes: &'a [(Digest, Vec<u8>)],
            packs: &'a [PackMeta],
            blocks: &'a [(Digest, BlockLoc)],
            now: abi::fs::Timespec,
        ) -> BoxFuture<'a, ()> {
            self.ops.borrow_mut().push("stage_objects");
            self.inner.stage_objects(nodes, packs, blocks, now)
        }
        fn commit_received_root<'a>(
            &'a self,
            req: &'a ReceiveCommitRequest,
        ) -> BoxFuture<'a, VolumeHead> {
            Box::pin(async move {
                self.ops.borrow_mut().push("commit_received_root");
                let mut local_req = req.clone();
                local_req.expected_lease = None;
                self.inner.commit_received_root(&local_req).await
            })
        }
        fn pin_ro_root<'a>(
            &'a self,
            volume: &'a VolumeId,
            snapshot: Option<&'a str>,
        ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
            self.inner.pin_ro_root(volume, snapshot)
        }
        fn unpin_ro_root<'a>(&'a self, pin: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
            self.inner.unpin_ro_root(pin)
        }
        fn acquire_writer<'a>(
            &'a self,
            volume: &'a VolumeId,
            mode: WriterMode,
        ) -> BoxFuture<'a, WriterLease> {
            self.inner.acquire_writer(volume, mode)
        }
        fn renew_writer<'a>(&'a self, lease: &'a mut WriterLease) -> BoxFuture<'a, ()> {
            self.inner.renew_writer(lease)
        }
        fn release_writer<'a>(&'a self, _lease: WriterLease) -> BoxFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn get_node<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
            self.inner.get_node(digest)
        }
        fn lookup_block<'a>(&'a self, digest: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
            self.inner.lookup_block(digest)
        }
        fn commit_head<'a>(&'a self, req: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
            self.inner.commit_head(req)
        }
        fn create_snapshot<'a>(
            &'a self,
            volume: &'a VolumeId,
            name: &'a str,
            head: &'a VolumeHead,
            now: abi::fs::Timespec,
        ) -> BoxFuture<'a, SnapshotRecord> {
            self.inner.create_snapshot(volume, name, head, now)
        }
        fn get_snapshot<'a>(
            &'a self,
            volume: &'a VolumeId,
            name: &'a str,
        ) -> BoxFuture<'a, SnapshotRecord> {
            self.inner.get_snapshot(volume, name)
        }
        fn list_snapshots<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
            self.inner.list_snapshots(volume)
        }
        fn delete_snapshot<'a>(&'a self, volume: &'a VolumeId, name: &'a str) -> BoxFuture<'a, ()> {
            self.inner.delete_snapshot(volume, name)
        }
        fn fork_volume<'a>(&'a self, req: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
            self.inner.fork_volume(req)
        }
        fn delete_volume<'a>(&'a self, volume: &'a VolumeId) -> BoxFuture<'a, ()> {
            self.inner.delete_volume(volume)
        }
        fn delete_volume_with_lease<'a>(
            &'a self,
            lease: WriterLease,
            only_if_unmodified_ephemeral: bool,
        ) -> BoxFuture<'a, bool> {
            self.inner
                .delete_volume_with_lease(lease, only_if_unmodified_ephemeral)
        }
        fn reformat_volume_with_lease<'a>(
            &'a self,
            lease: WriterLease,
            new_head: &'a VolumeHead,
            initial_nodes: &'a [(Digest, Vec<u8>)],
        ) -> BoxFuture<'a, VolumeHead> {
            self.inner
                .reformat_volume_with_lease(lease, new_head, initial_nodes)
        }
        fn acquire_gc_lock(&self, exclusive: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
            self.inner.acquire_gc_lock(exclusive)
        }
        fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
            self.inner.list_all_roots()
        }
        fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
            self.inner.list_indexed_packs()
        }
        fn prune_abandoned_ephemeral_forks(
            &self,
            now: abi::fs::Timespec,
            grace_window_secs: u64,
        ) -> BoxFuture<'_, usize> {
            self.inner
                .prune_abandoned_ephemeral_forks(now, grace_window_secs)
        }
        fn sweep_metadata<'a>(
            &'a self,
            keep_nodes: &'a HashSet<Digest>,
            keep_packs: &'a HashSet<PackId>,
            now: abi::fs::Timespec,
            grace_window_secs: u64,
        ) -> BoxFuture<'a, Vec<PackId>> {
            self.inner
                .sweep_metadata(keep_nodes, keep_packs, now, grace_window_secs)
        }
    }

    run(async {
        let lin = cowtree::generate_lineage_id().unwrap();
        let dek = cowtree::VolumeDek::generate().unwrap();
        let mut kr = cowtree::LineageKeyring::new();
        kr.insert(lin, 2, dek.clone()).unwrap();
        let sealed_kr = kr.seal_keyring(lin, 2, &dek).unwrap();
        let enc_ctx =
            cowtree::VolumeCryptoContext::encrypted_rw(lin, 2, std::sync::Arc::new(kr)).unwrap();

        let src_head = Rc::new(MemoryHeadStore::new());
        let src_packs = Rc::new(MemoryPackStore::new());
        let src_vol = VolumeId("enc-src-h8".into());
        CowFs::format_volume_with_crypto(
            &*src_head,
            &*src_packs,
            src_vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&enc_ctx),
        )
        .await
        .unwrap();
        let src_fs = Rc::new(
            CowFs::open(
                Rc::clone(&src_head),
                Rc::clone(&src_packs),
                src_vol,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(test_clock()).with_crypto(enc_ctx.clone()),
            )
            .await
            .unwrap(),
        );
        write_new_file(&src_fs, "restored.txt", b"encrypted-ioctl-restore").await;
        src_fs.commit_tx_group().await.unwrap();
        let src_dev = CowFsVolumeDevice::from_mounted(Rc::clone(&src_fs));
        let reg = MockRegistry::new();
        let pushed = vfs::vblk::VolumeDevice::cowfs_oci_push(
            &src_dev,
            &CowfsOciPushReq {
                reference: "org/h8:v2".into(),
                volume: None,
                snapshot: None,
                tar: false,
                max_layers_per_shard: None,
                allow_public_unencrypted: false,
                expected_root_sha384: None,
                tenant: None,
                attach_signature: None,
            },
            reg.transport("reg"),
        )
        .await
        .unwrap();

        let mk_upd = |u_lin: cowtree::LineageId, u_ep: u32| KeyEpochUpdate {
            origin_lineage_id: u_lin,
            new_key_epoch: u_ep,
            wraps: vec![StoredDekWrap {
                recipient_kid_hex: "a".repeat(96),
                granter_kid_hex: "b".repeat(96),
                origin_lineage_id: u_lin,
                key_epoch: u_ep,
                wrap_json: r#"{"v":2}"#.into(),
            }],
            sealed_keyring: sealed_kr.clone(),
        };

        // 1. Pull ioctl without `initial_epoch` onto an empty remote destination with unrelated
        //    random lineage fails closed with EACCES before `stage_objects`!
        let hs_missing = Rc::new(RemoteAdoptHeadStore::new());
        let dev_missing = CowFsVolumeDevice::unmounted(
            VolumeId("dst-missing".into()),
            Rc::clone(&hs_missing),
            Rc::new(MemoryPackStore::new()),
            WriterModel::Fenced,
            Durability::FencedCommit,
            test_clock(),
        );
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_pull(
                &dev_missing,
                &CowfsOciPullReq {
                    reference: "org/h8:v2".into(),
                    snapshot_name: None,
                    target_volume: None,
                    trust_json: None,
                    allow_unsigned_dev: true,
                    allow_public_unencrypted: false,
                    initial_epoch: None,
                },
                reg.transport("reg"),
            )
            .await
            .unwrap_err(),
            Errno::EACCES
        );
        assert!(!hs_missing.ops.borrow().contains(&"stage_objects"));

        // 2. Pull ioctl with mismatched `initial_epoch` fails closed with EINVAL before adoption!
        let hs_bad = Rc::new(RemoteAdoptHeadStore::new());
        let dev_bad = CowFsVolumeDevice::unmounted(
            VolumeId("dst-bad".into()),
            Rc::clone(&hs_bad),
            Rc::new(MemoryPackStore::new()),
            WriterModel::Fenced,
            Durability::FencedCommit,
            test_clock(),
        );
        assert_eq!(
            vfs::vblk::VolumeDevice::cowfs_oci_pull(
                &dev_bad,
                &CowfsOciPullReq {
                    reference: "org/h8:v2".into(),
                    snapshot_name: None,
                    target_volume: None,
                    trust_json: None,
                    allow_unsigned_dev: true,
                    allow_public_unencrypted: false,
                    initial_epoch: Some(mk_upd(cowtree::generate_lineage_id().unwrap(), 2)),
                },
                reg.transport("reg"),
            )
            .await
            .unwrap_err(),
            Errno::EINVAL
        );
        assert!(!hs_bad.ops.borrow().contains(&"adopt_receive_initial_epoch"));

        // 3. Pull ioctl with matching `initial_epoch` calls `adopt_receive_initial_epoch` strictly
        //    BEFORE `reserve_receive` and `stage_objects`, restoring the encrypted snapshot cleanly!
        let hs_ok = Rc::new(RemoteAdoptHeadStore::new());
        let ps_ok = Rc::new(MemoryPackStore::new());
        let dst_vol = VolumeId("dst-h8-ok".into());
        let dev_ok = CowFsVolumeDevice::unmounted(
            dst_vol.clone(),
            Rc::clone(&hs_ok),
            Rc::clone(&ps_ok),
            WriterModel::Fenced,
            Durability::FencedCommit,
            test_clock(),
        );
        let ok_req = CowfsOciPullReq {
            reference: "org/h8:v2".into(),
            snapshot_name: Some("restored".into()),
            target_volume: None,
            trust_json: None,
            allow_unsigned_dev: true,
            allow_public_unencrypted: false,
            initial_epoch: Some(mk_upd(lin, 2)),
        };
        let ok_req_json = serde_json::to_vec(&ok_req).unwrap();
        let decoded_req: CowfsOciPullReq = serde_json::from_slice(&ok_req_json).unwrap();
        let pull_resp: CowfsOciPullResp = vfs::vblk::VolumeDevice::cowfs_oci_pull(
            &dev_ok,
            &decoded_req,
            reg.transport("reg"),
        )
        .await
        .unwrap();
        assert_eq!(pull_resp.manifest_digest, pushed.manifest_digest);
        {
            // Scoped so the `RefCell` borrow is released before the next `.await`.
            let ops = hs_ok.ops.borrow();
            let adopt_idx = ops.iter().position(|&o| o == "adopt_receive_initial_epoch").unwrap();
            let reserve_idx = ops.iter().position(|&o| o == "reserve_receive").unwrap();
            let stage_idx = ops.iter().position(|&o| o == "stage_objects").unwrap();
            let commit_idx = ops.iter().position(|&o| o == "commit_received_root").unwrap();
            assert!(
                adopt_idx < reserve_idx && reserve_idx < stage_idx && stage_idx < commit_idx,
                "unexpected op order: {ops:?}"
            );
        }
        let restored_fs = CowFs::open(
            hs_ok,
            ps_ok,
            dst_vol,
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(test_clock()).with_crypto(enc_ctx),
        )
        .await
        .unwrap();
        assert_eq!(
            read_file_from_fs(&restored_fs, "restored.txt").await.unwrap(),
            b"encrypted-ioctl-restore"
        );
    });
}

#[test]
fn oci_v4_rejects_single_sig_v3_and_corrupted_half_signatures() {
    run(async {
        let head = Rc::new(MemoryHeadStore::new());
        let packs = Rc::new(MemoryPackStore::new());
        let vol = VolumeId("v4-sig-vol".into());
        let pub_ctx = cowtree::VolumeCryptoContext::public_unencrypted();
        CowFs::format_volume_with_crypto(
            &*head,
            &*packs,
            vol.clone(),
            0,
            0,
            0o755,
            (test_clock())(),
            None,
            Some(&pub_ctx),
        )
        .await
        .unwrap();
        let fs = CowFs::open(
            Rc::clone(&head),
            Rc::clone(&packs),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(test_clock()).with_crypto(pub_ctx),
        )
        .await
        .unwrap();
        let cred = root_cred();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        let (_, fh) = fs.create(&cred, &fs.root(), "hello.txt", 0o644, &opts).await.unwrap();
        fs.write_at(&fh, b"dual-sig-v4", WriteAt::Offset(0)).await.unwrap();
        fs.release(&fh).await.unwrap();
        fs.close_clean().await.unwrap();

        let reg = MockRegistry::new();
        let client = reg.client("v4-client");
        let pub_push = OciPushOptions {
            allow_public_unencrypted: true,
            ..Default::default()
        };
        push_cowfs_snapshot(&*head, &*packs, &vol, None, &client, "org/v4", "latest", pub_push)
            .await
            .unwrap();
        let (sub_dig, sub_mt, sub_bytes) = client.get_manifest("org/v4", "latest").await.unwrap();

        let seed = [0x33u8; 32];
        let (valid_dual_json, trust, _mldsa_kid) = sign_bytes(&seed, &sub_bytes);
        let valid_dual: DualSignatureV4 = DualSignatureV4::parse(&valid_dual_json).unwrap();

        // 1. Single-sig os.signature payload rejected by attach_pqc_signature.
        let single_sig = serde_json::to_vec(
            &sign_mldsa87(SIGNING_DOMAIN_OCI_ARTIFACT_V4, &sub_bytes, &seed).unwrap(),
        )
        .unwrap();
        assert_eq!(
            attach_pqc_signature(
                &client,
                "org/v4",
                &sub_dig,
                &sub_mt,
                sub_bytes.len() as u64,
                &single_sig,
            )
            .await
            .unwrap_err(),
            Errno::EINVAL
        );

        // 2. Legacy v3 referrer (application/vnd.os.signature.v3+json) manually uploaded is strictly rejected.
        client
            .put_blob_monolithic("org/v4", OCI_EMPTY_JSON_DIGEST, OCI_EMPTY_JSON_BYTES)
            .await
            .unwrap();
        let single_dig = oci_sha256(&single_sig).to_prefixed();
        client
            .put_blob_monolithic("org/v4", &single_dig, &single_sig)
            .await
            .unwrap();
        let v3_manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(OS_SIGNATURE_ARTIFACT_TYPE_V3.into()),
            config: OciDescriptor {
                media_type: OCI_EMPTY_CONFIG_MEDIA_TYPE.into(),
                digest: OCI_EMPTY_JSON_DIGEST.into(),
                size: OCI_EMPTY_JSON_BYTES.len() as u64,
                urls: None,
                annotations: None,
                artifact_type: None,
                platform: None,
                data: None,
            },
            layers: vec![OciDescriptor {
                media_type: OS_SIGNATURE_ARTIFACT_TYPE_V3.into(),
                digest: single_dig.clone(),
                size: single_sig.len() as u64,
                urls: None,
                annotations: None,
                artifact_type: None,
                platform: None,
                data: None,
            }],
            subject: Some(OciDescriptor {
                media_type: sub_mt.clone(),
                digest: sub_dig.clone(),
                size: sub_bytes.len() as u64,
                urls: None,
                annotations: None,
                artifact_type: None,
                platform: None,
                data: None,
            }),
            annotations: None,
        };
        let v3_bytes = serde_json::to_vec(&v3_manifest).unwrap();
        let v3_dig = oci_sha256(&v3_bytes).to_prefixed();
        client
            .put_manifest("org/v4", &v3_dig, OCI_IMAGE_MANIFEST_MEDIA_TYPE, &v3_bytes)
            .await
            .unwrap();
        assert_eq!(
            verify_pqc_referrers(&client, "org/v4", "latest", &trust)
                .await
                .unwrap_err(),
            Errno::EACCES
        );

        // 3. v4 referrer wrapping a single-sig blob is strictly rejected.
        let mut fake_v4 = v3_manifest;
        fake_v4.artifact_type = Some(OS_SIGNATURE_ARTIFACT_TYPE_V4.into());
        fake_v4.layers[0].media_type = OS_SIGNATURE_ARTIFACT_TYPE_V4.into();
        let fake_v4_bytes = serde_json::to_vec(&fake_v4).unwrap();
        let fake_v4_dig = oci_sha256(&fake_v4_bytes).to_prefixed();
        client
            .put_manifest(
                "org/v4",
                &fake_v4_dig,
                OCI_IMAGE_MANIFEST_MEDIA_TYPE,
                &fake_v4_bytes,
            )
            .await
            .unwrap();
        assert_eq!(
            verify_pqc_referrers(&client, "org/v4", "latest", &trust)
                .await
                .unwrap_err(),
            Errno::EACCES
        );

        // 4. Corrupted SLH-DSA half (valid ML-DSA-87!) fails closed.
        let mut bad_slh = valid_dual.clone();
        let mut slh_raw = os_image::b64url_decode_strict(&bad_slh.slh.signature).unwrap();
        slh_raw[0] ^= 0xff;
        bad_slh.slh.signature = os_image::b64url_encode(&slh_raw);
        let bad_slh_json = serde_json::to_vec(&bad_slh).unwrap();
        attach_pqc_signature(
            &client,
            "org/v4",
            &sub_dig,
            &sub_mt,
            sub_bytes.len() as u64,
            &bad_slh_json,
        )
        .await
        .unwrap();
        assert_eq!(
            verify_pqc_referrers(&client, "org/v4", "latest", &trust)
                .await
                .unwrap_err(),
            Errno::EACCES
        );

        // 5. Corrupted ML-DSA-87 half (valid SLH-DSA!) fails closed.
        let mut bad_ml = valid_dual.clone();
        let mut ml_raw = os_image::b64url_decode_strict(&bad_ml.mldsa.signature).unwrap();
        ml_raw[0] ^= 0xff;
        bad_ml.mldsa.signature = os_image::b64url_encode(&ml_raw);
        let bad_ml_json = serde_json::to_vec(&bad_ml).unwrap();
        attach_pqc_signature(
            &client,
            "org/v4",
            &sub_dig,
            &sub_mt,
            sub_bytes.len() as u64,
            &bad_ml_json,
        )
        .await
        .unwrap();
        assert_eq!(
            verify_pqc_referrers(&client, "org/v4", "latest", &trust)
                .await
                .unwrap_err(),
            Errno::EACCES
        );

        // 6. Valid dual-sig v4 referrer verifies, and missing/revoked SLH key fails closed.
        attach_pqc_signature(
            &client,
            "org/v4",
            &sub_dig,
            &sub_mt,
            sub_bytes.len() as u64,
            &valid_dual_json,
        )
        .await
        .unwrap();
        let (vd, ml_kid, slh_kid) =
            os_cowfs::oci_client::verify_pqc_referrers_dual(&client, "org/v4", "latest", &trust)
                .await
                .unwrap();
        assert_eq!(vd, sub_dig);
        assert_eq!(ml_kid, valid_dual.mldsa.key);
        assert_eq!(slh_kid, valid_dual.slh.key);

        let mut no_slh_trust = trust.clone();
        no_slh_trust.release_slh_keys.clear();
        assert_eq!(
            verify_pqc_referrers(&client, "org/v4", "latest", &no_slh_trust)
                .await
                .unwrap_err(),
            Errno::EACCES
        );

        let mut revoked_slh_trust = trust.clone();
        revoked_slh_trust.revoked.insert(slh_kid);
        assert_eq!(
            verify_pqc_referrers(&client, "org/v4", "latest", &revoked_slh_trust)
                .await
                .unwrap_err(),
            Errno::EACCES
        );
    });
}
