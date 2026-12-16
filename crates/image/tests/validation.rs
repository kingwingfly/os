use os_image::*;
#[cfg(feature = "signing")]
use sha2::{Digest, Sha384};
#[cfg(feature = "signing")]
use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::collections::BTreeMap;

/// Deterministic SHA-384 counter DRBG for repeatable test-only SLH-DSA key generation through the
/// exact public `SigningKey::new(&mut rng) -> to_bytes() -> try_from(&[u8; 128])` path.
#[cfg(feature = "signing")]
struct TestDrbg {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 48],
    pos: usize,
}

#[cfg(feature = "signing")]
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
        let mut h = Sha384::new();
        h.update(b"os-image-test-drbg-v1");
        h.update(self.seed);
        h.update(self.counter.to_be_bytes());
        self.counter += 1;
        self.buf.copy_from_slice(&h.finalize());
        self.pos = 0;
    }
}

#[cfg(feature = "signing")]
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

#[cfg(feature = "signing")]
impl TryCryptoRng for TestDrbg {}

#[cfg(feature = "signing")]
fn test_slh_key(tag: u8) -> [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN] {
    let mut rng = TestDrbg::new([tag; 32]);
    slh_dsa_keygen(&mut rng)
}

fn entry(path: &str, node: Node) -> Entry {
    Entry {
        path: path.into(),
        uid: 0,
        gid: 0,
        mode: 0o755,
        node,
    }
}
fn dir(path: &str) -> Entry {
    entry(path, Node::Directory)
}
fn file_bytes(path: &str, bytes: &[u8]) -> Entry {
    entry(
        path,
        Node::File {
            sha384: digest(bytes),
            size: bytes.len() as u64,
            chunk_size: CHUNK_SIZE_DEFAULT,
            chunks: chunk_digests(bytes, CHUNK_SIZE_DEFAULT).unwrap(),
        },
    )
}
fn file(path: &str) -> Entry {
    file_bytes(path, b"test")
}
fn link(path: &str, target: &str) -> Entry {
    entry(
        path,
        Node::Symlink {
            target: target.into(),
        },
    )
}
fn image(kind: Kind, mut entries: Vec<Entry>) -> Image {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Image {
        format: "os.image".into(),
        version: IMAGE_VERSION,
        kind,
        name: "test".into(),
        revision: "1".into(),
        abi: ABI,
        features: vec![],
        level: LEVEL,
        provenance: BTreeMap::new(),
        entries,
    }
}
fn base() -> Image {
    image(
        Kind::Base,
        vec![
            dir("/"),
            dir("/usr"),
            dir("/usr/bin"),
            file("/usr/bin/echo"),
            link("/bin", "usr/bin"),
            dir("/etc"),
            dir("/opt"),
        ],
    )
}
fn initramfs() -> Image {
    image(
        Kind::Initramfs,
        vec![
            dir("/"),
            dir("/bin"),
            dir("/dev"),
            dir("/proc"),
            dir("/run"),
            dir("/sysroot"),
            dir("/tmp"),
            dir("/usr"),
            file_bytes("/init", b"\0asm\x01\0\0\0init"),
            file_bytes("/bin/utilities", b"\0asm\x01\0\0\0util"),
            file_bytes("/bin/dash", b"\0asm\x01\0\0\0dash"),
            link("/bin/mount", "utilities"),
            link("/bin/switch_root", "utilities"),
            link("/bin/cowfsck", "utilities"),
            link("/bin/sh", "dash"),
        ],
    )
}
fn root_template() -> Image {
    image(
        Kind::RootTemplate,
        vec![
            dir("/"),
            dir("/etc"),
            dir("/var"),
            dir("/root"),
            dir("/home"),
            file_bytes("/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n"),
            file_bytes("/etc/group", b"root:x:0:\nwheel:x:10:root\n"),
        ],
    )
}
fn boot_image() -> Image {
    image(
        Kind::Boot,
        vec![
            dir("/"),
            file_bytes("/index.html", b"<!doctype html>"),
            file_bytes("/client-kernel.js", b"// kernel"),
            file_bytes("/client_kernel_bg.wasm", b"\0asm\x01\0\0\0"),
            file_bytes("/pqc-verify.js", b"// pqc-verify"),
            file_bytes("/pqc_verify_bg.wasm", b"\0asm\x01\0\0\0pqc"),
        ],
    )
}
fn release_v4() -> Release {
    Release {
        format: "os.release".into(),
        version: RELEASE_VERSION,
        name: "test".into(),
        loader: LoaderMeta {
            entry: "/index.html".into(),
            client_kernel_js: "/client-kernel.js".into(),
            client_kernel_wasm: "/client_kernel_bg.wasm".into(),
            client_kernel_sha384: digest(b"\0asm\x01\0\0\0"),
            pqc_verify_js: "/pqc-verify.js".into(),
            pqc_verify_wasm: "/pqc_verify_bg.wasm".into(),
            pqc_verify_sha384: digest(b"\0asm\x01\0\0\0pqc"),
            host_adapter: Range {
                min: HOST_ADAPTER,
                max: HOST_ADAPTER,
            },
        },
        kernel_descriptor_sha384: digest(b"kernel-descriptor"),
        initramfs_descriptor_sha384: digest(b"initramfs-descriptor"),
        boot: digest(b"boot"),
        initramfs: digest(b"initramfs"),
        root_template: digest(b"root-template"),
        base: digest(b"base"),
        sysext: vec![],
        confext: vec![],
        protocol: Range {
            min: PROTOCOL,
            max: PROTOCOL,
        },
        schema: Range {
            min: SCHEMA,
            max: SCHEMA,
        },
        release_seq: None,
        provenance: BTreeMap::new(),
    }
}

#[cfg(feature = "signing")]
fn signed_dual(
    bytes: &[u8],
    domain: &str,
    mldsa_seed: &[u8; ML_DSA_87_SEED_LEN],
    slh_sk: &[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
) -> Vec<u8> {
    serde_json::to_vec(&sign_dual_v4(domain, bytes, mldsa_seed, slh_sk).unwrap()).unwrap()
}

#[test]
fn private_composition_preserves_validation_without_a_system_base() {
    let extension = image(
        Kind::Sysext,
        vec![dir("/"), dir("/opt"), file("/opt/probe")],
    );
    let config = image(
        Kind::Confext,
        vec![dir("/"), dir("/etc"), file("/etc/probe")],
    );
    let view = Composition::private(&[extension.clone(), config]).unwrap();
    assert!(view.entries.contains_key("/opt/probe"));
    assert!(view.entries.contains_key("/etc/probe"));
    assert!(Composition::private(&[]).is_err());
    assert!(Composition::private(&[base()]).is_err());
    assert!(Composition::private(&[extension.clone(), extension.clone()]).is_err());
    let mut privileged = extension.clone();
    privileged.entries.last_mut().unwrap().mode = 0o4755;
    assert!(Composition::private(&[privileged]).is_err());
    let escaping = image(
        Kind::Sysext,
        vec![dir("/"), dir("/opt"), link("/opt/link", "../../outside")],
    );
    assert!(Composition::private(&[escaping]).is_err());
    assert!(Composition::private(&vec![extension; 17]).is_err());
}

#[test]
fn duplicate_keys_are_rejected_at_all_depths_before_typed_parsing() {
    for bytes in [
        br#"{"a":1,"a":2}"#.as_slice(),
        br#"{"a":[{"x":1,"\u0078":2}]}"#,
        br#"{"a":null} trailing"#,
    ] {
        assert!(parse::<serde_json::Value>(bytes).is_err());
    }
    assert!(parse::<serde_json::Value>(&vec![b' '; MANIFEST_MAX + 1]).is_err());
    assert!(parse::<serde_json::Value>(&[vec![b'['; 130], vec![b']'; 130]].concat()).is_err());
}

#[test]
fn metadata_versions_and_chunk_digests_fail_closed() {
    let mut v = serde_json::to_value(base()).unwrap();
    for (field, value) in [
        ("acl", serde_json::json!([])),
        ("version", serde_json::json!(1)),
        ("version", serde_json::json!(2)),
        ("version", serde_json::json!(IMAGE_VERSION_V3)),
        ("version", serde_json::json!(5)),
        ("features", serde_json::json!(["unknown"])),
    ] {
        let mut v = v.clone();
        v[field] = value;
        assert!(Image::parse(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    // Explicit v3 rejection error message.
    let mut v3_img = serde_json::to_value(base()).unwrap();
    v3_img["version"] = serde_json::json!(IMAGE_VERSION_V3);
    let v3_err = Image::parse(&serde_json::to_vec(&v3_img).unwrap()).unwrap_err();
    assert!(v3_err.0.contains("v3"), "unexpected error: {v3_err}");
    v["entries"][0]["xattrs"] = serde_json::json!({"security.capability":"x"});
    assert!(Image::parse(&serde_json::to_vec(&v).unwrap()).is_err());

    // Multi-chunk SHA-384 digest validation + edge cases.
    let payload = vec![0x5au8; CHUNK_SIZE_MIN as usize * 2 + 123];
    let multi = Entry {
        path: "/usr/large.bin".into(),
        uid: 0,
        gid: 0,
        mode: 0o644,
        node: Node::File {
            sha384: digest(&payload),
            size: payload.len() as u64,
            chunk_size: CHUNK_SIZE_MIN,
            chunks: chunk_digests(&payload, CHUNK_SIZE_MIN).unwrap(),
        },
    };
    let empty = file_bytes("/usr/empty", b"");
    assert!(
        image(
            Kind::Base,
            vec![dir("/"), dir("/usr"), empty, multi.clone()]
        )
        .validate()
        .is_ok()
    );

    // Non-power-of-two or out-of-range chunk_size rejected.
    for bad_cs in [0, 32 * 1024, 96 * 1024, 2 * 1024 * 1024] {
        let bad = Entry {
            node: Node::File {
                sha384: digest(b"x"),
                size: 1,
                chunk_size: bad_cs,
                chunks: vec![digest(b"x")],
            },
            ..file("/usr/bad")
        };
        assert!(
            image(Kind::Base, vec![dir("/"), dir("/usr"), bad])
                .validate()
                .is_err()
        );
    }
    // Wrong chunk count or single-chunk mismatch rejected.
    let mut wrong_count = multi.clone();
    if let Node::File { chunks, .. } = &mut wrong_count.node {
        chunks.pop();
    }
    assert!(
        image(Kind::Base, vec![dir("/"), dir("/usr"), wrong_count])
            .validate()
            .is_err()
    );
    let wrong_single = Entry {
        node: Node::File {
            sha384: digest(b"a"),
            size: 1,
            chunk_size: CHUNK_SIZE_DEFAULT,
            chunks: vec![digest(b"b")],
        },
        ..file("/usr/bad")
    };
    assert!(
        image(Kind::Base, vec![dir("/"), dir("/usr"), wrong_single])
            .validate()
            .is_err()
    );
    // 64-hex (legacy SHA-256) digest MUST be rejected in v3.
    let legacy_sha256 = Entry {
        node: Node::File {
            sha384: "a".repeat(64),
            size: 1,
            chunk_size: CHUNK_SIZE_DEFAULT,
            chunks: vec!["a".repeat(64)],
        },
        ..file("/usr/legacy")
    };
    assert!(
        image(Kind::Base, vec![dir("/"), dir("/usr"), legacy_sha256])
            .validate()
            .is_err()
    );

    let mut b = base();
    b.entries[0].mode = 0o4755;
    assert!(b.validate().is_err());
    b = base();
    b.entries.reverse();
    assert!(b.validate().is_err());
    b = base();
    b.entries.push(b.entries.last().unwrap().clone());
    assert!(b.validate().is_err());
}

#[test]
fn paths_are_normalized_and_unicode_is_preserved() {
    for path in [
        "usr/a",
        "/usr/../etc",
        "/usr//a",
        "/usr/./a",
        "/usr/a/",
        "/usr/a\0b",
    ] {
        assert!(!valid_path(path));
    }
    let b = image(Kind::Base, vec![dir("/"), dir("/usr"), file("/usr/你好")]);
    assert!(Composition::new(&b, &[]).is_ok());
    assert_eq!(Image::parse(&serde_json::to_vec(&b).unwrap()).unwrap(), b);
}

#[test]
fn collision_and_directory_metadata_are_checked_across_layers() {
    let good = image(
        Kind::Sysext,
        vec![dir("/usr"), dir("/usr/bin"), file("/usr/bin/new")],
    );
    assert!(Composition::new(&base(), std::slice::from_ref(&good)).is_ok());
    let conflict = image(Kind::Sysext, vec![file("/usr/bin/echo")]);
    assert!(Composition::new(&base(), &[conflict]).is_err());
    let mut bad = good;
    bad.entries[0].gid = 123;
    assert!(Composition::new(&base(), &[bad]).is_err());
    let bad = image(Kind::Sysext, vec![file("/usr/bin")]);
    assert!(Composition::new(&base(), &[bad]).is_err());
}

#[test]
fn physical_resolution_prevents_alias_and_symlink_escapes() {
    assert_eq!(
        Composition::new(&base(), &[])
            .unwrap()
            .resolve("/bin/echo")
            .unwrap(),
        "/usr/bin/echo"
    );
    for entries in [
        vec![link("/usr/leak", "../../etc/passwd")],
        vec![link("/usr/leak", "/etc")],
        vec![link("/usr/a", "b"), link("/usr/b", "a")],
        vec![link("/usr/a", "bin"), file("/usr/a/hidden")],
        vec![file("/usr/missing/child")],
        vec![link("/usr/a", "bin/echo/../echo")],
    ] {
        assert!(Composition::new(&base(), &[image(Kind::Sysext, entries)]).is_err());
    }
    let good = image(Kind::Sysext, vec![link("/usr/a", "../usr/bin/echo")]);
    assert!(Composition::new(&base(), &[good]).is_ok());
}

#[test]
fn configuration_cannot_replace_identity_or_escape_managed_etc() {
    for path in [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/sudoers.d/admin",
        "/usr/bin/x",
    ] {
        assert!(image(Kind::Confext, vec![file(path)]).validate().is_err());
    }
    let config = image(
        Kind::Confext,
        vec![dir("/etc/example"), file("/etc/example/service.json")],
    );
    let composed = Composition::new(&base(), &[config]).unwrap();
    assert!(composed.entries.contains_key("/etc/example/service.json"));
    assert!(!composed.entries.contains_key("/etc/passwd"));
}

#[test]
fn initramfs_and_root_template_validation_enforce_stage1_invariants() {
    assert!(initramfs().validate().is_ok());
    assert!(root_template().validate().is_ok());

    for required in Release::REQUIRED_INITRAMFS_BINS {
        let mut missing = initramfs();
        missing.entries.retain(|e| e.path != *required);
        assert!(
            missing.validate().is_err(),
            "expected failure without {required}"
        );
    }

    let mut non_exec = initramfs();
    non_exec
        .entries
        .iter_mut()
        .find(|e| e.path == "/init")
        .unwrap()
        .mode = 0o644;
    assert!(non_exec.validate().is_err());

    let mut bad_initramfs = initramfs();
    bad_initramfs.entries.push(dir("/etc"));
    bad_initramfs.entries.push(file("/etc/passwd"));
    bad_initramfs.entries.sort_by(|a, b| a.path.cmp(&b.path));
    assert!(bad_initramfs.validate().is_err());

    for required in ["/etc/passwd", "/etc/group", "/var", "/root"] {
        let mut missing = root_template();
        missing.entries.retain(|e| e.path != required);
        assert!(
            missing.validate().is_err(),
            "expected failure without {required}"
        );
    }
    let mut bad_trust = root_template();
    bad_trust.entries.push(file("/etc/os-trust"));
    bad_trust.entries.sort_by(|a, b| a.path.cmp(&b.path));
    assert!(bad_trust.validate().is_err());
}

#[test]
fn base64url_strict_decoding_rejects_padding_non_canonical_and_wrong_lengths() {
    let sample = [0x01u8, 0x02, 0x03, 0xff];
    let enc = b64url_encode(&sample);
    assert_eq!(b64url_decode_exact(&enc, sample.len()).unwrap(), sample);
    // Reject padding `=`.
    assert!(b64url_decode_strict(&format!("{enc}==")).is_err());
    assert!(b64url_decode_exact(&format!("{enc}=="), sample.len()).is_err());
    // Reject standard base64 `+` and `/`.
    assert!(b64url_decode_strict("ab+c").is_err());
    assert!(b64url_decode_strict("ab/c").is_err());
    // Reject non-canonical trailing bits: 1 byte 0x00 encodes as "AA"; "AB" sets low unused bits.
    assert_eq!(b64url_encode(&[0x00]), "AA");
    assert_eq!(b64url_decode_exact("AA", 1).unwrap(), vec![0x00]);
    assert!(b64url_decode_strict("AB").is_err());
    assert!(b64url_decode_exact("AB", 1).is_err());
    // Reject whitespace and wrong expected decoded lengths.
    assert!(b64url_decode_strict(&format!(" {enc}")).is_err());
    assert!(b64url_decode_exact(&enc, sample.len() + 1).is_err());
    assert!(b64url_decode_exact(&enc, sample.len() - 1).is_err());
}

#[cfg(feature = "signing")]
#[test]
fn dual_signature_v4_binds_exact_bytes_domain_both_algs_and_rejects_v3_single_sig() {
    let ml_seed = [42u8; 32];
    let slh_sk = test_slh_key(43);
    let ml_pk = mldsa87_public_key_from_seed(&ml_seed);
    let slh_pk = slh_dsa_public_key_from_secret(&slh_sk).unwrap();
    let mut trust = Trust::default();
    assert_eq!(trust.version, 4);
    assert_eq!(IMAGE_VERSION, 4);
    assert_eq!(RELEASE_VERSION, 4);
    assert_eq!(TRUST_VERSION, 4);
    assert_eq!(SIGNATURE_VERSION, 4);
    let ml_id = trust.add_release_key(&ml_pk).unwrap();
    let slh_id = trust.add_release_slh_key(&slh_pk).unwrap();
    assert_eq!(ml_id.len(), 96);
    assert_eq!(slh_id.len(), 96);
    assert_eq!(ml_id, key_id_hex(ALG_ML_DSA_87, &ml_pk));
    assert_eq!(slh_id, key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_pk));

    let bytes = serde_json::to_vec(&base()).unwrap();
    for domain in [
        SIGNING_DOMAIN_RELEASE_V4,
        SIGNING_DOMAIN_IMAGE_V4,
        SIGNING_DOMAIN_OCI_ARTIFACT_V4,
        SIGNING_DOMAIN_KERNEL_V4,
    ] {
        let sig = signed_dual(&bytes, domain, &ml_seed, &slh_sk);
        assert_eq!(
            trust.verify_dual(domain, &bytes, &sig).unwrap(),
            (ml_id.clone(), slh_id.clone())
        );
        assert_eq!(trust.verify(domain, &bytes, &sig).unwrap(), ml_id);
    }

    let img_sig = signed_dual(&bytes, SIGNING_DOMAIN_IMAGE_V4, &ml_seed, &slh_sk);

    // Signing helpers explicitly reject legacy v3 artifact domains.
    for v3_dom in [
        SIGNING_DOMAIN_RELEASE_V3,
        SIGNING_DOMAIN_IMAGE_V3,
        SIGNING_DOMAIN_OCI_ARTIFACT_V3,
        SIGNING_DOMAIN_KERNEL_V3,
    ] {
        assert!(sign_mldsa87(v3_dom, &bytes, &ml_seed).is_err());
        assert!(sign_slh_dsa(v3_dom, &bytes, &slh_sk).is_err());
        assert!(sign_dual_v4(v3_dom, &bytes, &ml_seed, &slh_sk).is_err());
        let err = trust.verify_dual(v3_dom, &bytes, &img_sig).unwrap_err();
        assert!(err.0.contains("v3"), "unexpected error: {err}");
    }

    // Single-sig v3 AND single-sig v4 `os.signature` payloads MUST be rejected with explicit error.
    let single_v4 = serde_json::to_vec(
        &sign_mldsa87(SIGNING_DOMAIN_IMAGE_V4, &bytes, &ml_seed).unwrap(),
    )
    .unwrap();
    let err = trust
        .verify(SIGNING_DOMAIN_IMAGE_V4, &bytes, &single_v4)
        .unwrap_err();
    assert!(
        err.0.contains("single-signature"),
        "unexpected single-sig error: {err}"
    );
    let mut single_v3_val: Detached = parse(&single_v4).unwrap();
    single_v3_val.version = SIGNATURE_VERSION_V3;
    let err = trust
        .verify(
            SIGNING_DOMAIN_IMAGE_V4,
            &bytes,
            &serde_json::to_vec(&single_v3_val).unwrap(),
        )
        .unwrap_err();
    assert!(
        err.0.contains("single-signature"),
        "unexpected v3 single-sig error: {err}"
    );

    // v1/v2 domains, rotation, catalog, and delegation domains rejected by artifact verify_dual.
    for bad_dom in [
        "os.image.v1",
        "os.image.v2",
        "os.release.v1",
        "os.release.v2",
        "os.oci.artifact.v1",
        SIGNING_DOMAIN_TRUST_ROTATION_V3,
        SIGNING_DOMAIN_CATALOG_DDI_V4,
        SIGNING_DOMAIN_DELEGATION_V4,
    ] {
        assert!(trust.verify_dual(bad_dom, &bytes, &img_sig).is_err());
    }

    // Wrong v4 domain rejected (both header mismatch AND explicit FIPS 204/205 ctx binding).
    assert!(
        trust
            .verify_dual(SIGNING_DOMAIN_RELEASE_V4, &bytes, &img_sig)
            .is_err()
    );
    let mut relabeled: DualSignatureV4 = parse(&img_sig).unwrap();
    relabeled.domain = SIGNING_DOMAIN_RELEASE_V4.into();
    assert!(
        trust
            .verify_dual(
                SIGNING_DOMAIN_RELEASE_V4,
                &bytes,
                &serde_json::to_vec(&relabeled).unwrap()
            )
            .is_err()
    );

    // Corrupted ML-DSA-87 alone (with valid SLH-DSA) fails closed.
    let mut bad_ml: DualSignatureV4 = parse(&img_sig).unwrap();
    let mut ml_raw = b64url_decode_exact(&bad_ml.mldsa.signature, ML_DSA_87_SIGNATURE_LEN).unwrap();
    ml_raw[17] ^= 0x01;
    bad_ml.mldsa.signature = b64url_encode(&ml_raw);
    assert!(
        trust
            .verify_dual(
                SIGNING_DOMAIN_IMAGE_V4,
                &bytes,
                &serde_json::to_vec(&bad_ml).unwrap()
            )
            .is_err()
    );

    // Corrupted SLH-DSA-SHA2-256s alone (with valid ML-DSA-87) fails closed.
    let mut bad_slh: DualSignatureV4 = parse(&img_sig).unwrap();
    let mut slh_raw =
        b64url_decode_exact(&bad_slh.slh.signature, SLH_DSA_SHA2_256S_SIGNATURE_LEN).unwrap();
    slh_raw[4096] ^= 0x80;
    bad_slh.slh.signature = b64url_encode(&slh_raw);
    assert!(
        trust
            .verify_dual(
                SIGNING_DOMAIN_IMAGE_V4,
                &bytes,
                &serde_json::to_vec(&bad_slh).unwrap()
            )
            .is_err()
    );

    // Downgraded DualSignatureV4 version = 3 rejected explicitly.
    let mut bad_ver: DualSignatureV4 = parse(&img_sig).unwrap();
    bad_ver.version = SIGNATURE_VERSION_V3;
    let err = trust
        .verify_dual(
            SIGNING_DOMAIN_IMAGE_V4,
            &bytes,
            &serde_json::to_vec(&bad_ver).unwrap(),
        )
        .unwrap_err();
    assert!(err.0.contains("v3"), "unexpected error: {err}");

    // Empty-context ML-DSA-87 signature MUST NOT verify inside DualSignatureV4.
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(ml_seed));
    let empty_ctx = sk
        .expanded_key()
        .sign_deterministic(&bytes, b"")
        .unwrap()
        .encode();
    let mut empty_dual: DualSignatureV4 = parse(&img_sig).unwrap();
    empty_dual.mldsa.signature = b64url_encode(empty_ctx.as_slice());
    assert!(
        trust
            .verify_dual(
                SIGNING_DOMAIN_IMAGE_V4,
                &bytes,
                &serde_json::to_vec(&empty_dual).unwrap()
            )
            .is_err()
    );

    // Raw-byte tampering (single trailing space) rejected.
    let mut changed = bytes.clone();
    changed.push(b' ');
    assert!(
        trust
            .verify_dual(SIGNING_DOMAIN_IMAGE_V4, &changed, &img_sig)
            .is_err()
    );

    // Trust missing release_slh_keys rejected even when ML-DSA release key matches.
    let mut no_slh_trust = trust.clone();
    no_slh_trust.release_slh_keys.clear();
    assert!(
        no_slh_trust
            .verify_dual(SIGNING_DOMAIN_IMAGE_V4, &bytes, &img_sig)
            .is_err()
    );

    // Legacy v3 Trust rejected explicitly.
    let mut v3_trust_val = serde_json::to_value(&trust).unwrap();
    v3_trust_val["version"] = serde_json::json!(TRUST_VERSION_V3);
    let err = Trust::parse(&serde_json::to_vec(&v3_trust_val).unwrap()).unwrap_err();
    assert!(err.0.contains("v3"), "unexpected error: {err}");

    // Key ID mismatch in Trust rejected.
    let mut bad_key_id_trust = Trust::default();
    bad_key_id_trust.release_keys.insert(
        "a".repeat(96),
        TrustKeyEntry {
            alg: ALG_ML_DSA_87.into(),
            public_key: b64url_encode(&ml_pk),
        },
    );
    assert!(bad_key_id_trust.validate().is_err());

    // Revoking SLH-DSA key alone immediately fails verification.
    let mut revoked_slh = trust.clone();
    revoked_slh.revoked.insert(slh_id);
    assert!(
        revoked_slh
            .verify_dual(SIGNING_DOMAIN_IMAGE_V4, &bytes, &img_sig)
            .is_err()
    );

    // Revoking ML-DSA key alone immediately fails verification.
    trust.revoked.insert(ml_id);
    assert!(
        trust
            .verify_dual(SIGNING_DOMAIN_IMAGE_V4, &bytes, &img_sig)
            .is_err()
    );
}

#[cfg(feature = "signing")]
#[test]
fn dual_signed_trust_rotation_enforces_both_roots_monotonicity_and_raw_bytes() {
    let root_ml_1 = [0x11u8; 32];
    let root_slh_1 = test_slh_key(0x21);
    let rel_ml_1 = [0x31u8; 32];
    let rel_slh_1 = test_slh_key(0x41);

    let root_ml_2 = [0x12u8; 32];
    let root_slh_2 = test_slh_key(0x22);
    let rel_ml_2 = [0x32u8; 32];
    let rel_slh_2 = test_slh_key(0x42);

    // Epoch 1 trust bundle.
    let mut trust1 = Trust {
        epoch: 1,
        min_release_seq: 1,
        min_delegation_revocation_seq: 2,
        ..Trust::default()
    };
    trust1.revoked_delegations.insert("del-old-0".into());
    let root_ml_1_id = trust1
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml_1))
        .unwrap();
    let root_slh_1_id = trust1
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh_1).unwrap())
        .unwrap();
    let rel_1_id = trust1
        .add_release_key(&mldsa87_public_key_from_seed(&rel_ml_1))
        .unwrap();
    trust1
        .add_release_slh_key(&slh_dsa_public_key_from_secret(&rel_slh_1).unwrap())
        .unwrap();
    // Preserve custom pretty formatting to verify exact raw-byte hashing across chained rotations!
    let raw_t1 = serde_json::to_vec_pretty(&trust1).unwrap();

    // Epoch 2 trust bundle: revokes rel_1, adds rel_2 + root_2 keys, bumps min_release_seq = 5,
    // raises min_delegation_revocation_seq = 4, and revokes "del-old-1".
    let mut trust2 = trust1.clone();
    trust2.epoch = 2;
    trust2.min_release_seq = 5;
    trust2.min_delegation_revocation_seq = 4;
    trust2.revoked.insert(rel_1_id.clone());
    trust2.revoked_delegations.insert("del-old-1".into());
    trust2
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml_2))
        .unwrap();
    trust2
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh_2).unwrap())
        .unwrap();
    let rel_2_id = trust2
        .add_release_key(&mldsa87_public_key_from_seed(&rel_ml_2))
        .unwrap();
    trust2
        .add_release_slh_key(&slh_dsa_public_key_from_secret(&rel_slh_2).unwrap())
        .unwrap();
    let raw_t2 = serde_json::to_vec(&trust2).unwrap();

    // Valid dual-signed epoch 1 -> epoch 2 rotation.
    let (rot_1_2, sig_1_2) =
        sign_trust_rotation(&raw_t1, &raw_t2, &root_ml_1, &root_slh_1).unwrap();
    let (verified_raw_t2, verified_t2) = Trust::verify_rotation(&raw_t1, &rot_1_2, &sig_1_2).unwrap();
    assert_eq!(verified_raw_t2, raw_t2);
    assert_eq!(verified_t2, trust2);
    // After rotation, rel_1 is revoked and rel_2 dual-verifies cleanly.
    assert!(
        verified_t2
            .verify(
                SIGNING_DOMAIN_IMAGE_V4,
                b"{}",
                &signed_dual(b"{}", SIGNING_DOMAIN_IMAGE_V4, &rel_ml_1, &rel_slh_1)
            )
            .is_err()
    );
    assert_eq!(
        verified_t2
            .verify(
                SIGNING_DOMAIN_IMAGE_V4,
                b"{}",
                &signed_dual(b"{}", SIGNING_DOMAIN_IMAGE_V4, &rel_ml_2, &rel_slh_2)
            )
            .unwrap(),
        rel_2_id
    );

    // Chained epoch 2 -> epoch 3 using new root_2 keys over exact verified_raw_t2 bytes!
    let mut trust3 = trust2.clone();
    trust3.epoch = 3;
    trust3.min_release_seq = 7;
    trust3.revoked.insert(root_ml_1_id.clone());
    trust3.revoked.insert(root_slh_1_id.clone());
    let raw_t3 = serde_json::to_vec(&trust3).unwrap();
    let (rot_2_3, sig_2_3) =
        sign_trust_rotation(&verified_raw_t2, &raw_t3, &root_ml_2, &root_slh_2).unwrap();
    let (verified_raw_t3, verified_t3) =
        Trust::verify_rotation(&verified_raw_t2, &rot_2_3, &sig_2_3).unwrap();
    assert_eq!(verified_raw_t3, raw_t3);
    assert_eq!(verified_t3.epoch, 3);
    assert_eq!(verified_t3.min_release_seq, 7);

    // 1. Corrupting ONLY the ML-DSA-87 signature fails closed even with valid SLH-DSA-SHA2-256s!
    let mut bad_ml_sigs: RotationSignatures = parse(&sig_1_2).unwrap();
    let mut ml_bytes =
        b64url_decode_exact(&bad_ml_sigs.mldsa.signature, ML_DSA_87_SIGNATURE_LEN).unwrap();
    ml_bytes[0] ^= 0x01;
    bad_ml_sigs.mldsa.signature = b64url_encode(&ml_bytes);
    assert!(
        Trust::verify_rotation(
            &raw_t1,
            &rot_1_2,
            &serde_json::to_vec(&bad_ml_sigs).unwrap()
        )
        .is_err()
    );

    // 2. Corrupting ONLY the SLH-DSA-SHA2-256s signature fails closed even with valid ML-DSA-87!
    let mut bad_slh_sigs: RotationSignatures = parse(&sig_1_2).unwrap();
    let mut slh_bytes =
        b64url_decode_exact(&bad_slh_sigs.slh.signature, SLH_DSA_SHA2_256S_SIGNATURE_LEN).unwrap();
    slh_bytes[0] ^= 0x01;
    bad_slh_sigs.slh.signature = b64url_encode(&slh_bytes);
    assert!(
        Trust::verify_rotation(
            &raw_t1,
            &rot_1_2,
            &serde_json::to_vec(&bad_slh_sigs).unwrap()
        )
        .is_err()
    );

    // 3. Release key cannot stand in for root_mldsa_keys!
    let mut rel_as_root: RotationSignatures = parse(&sig_1_2).unwrap();
    rel_as_root.mldsa =
        sign_mldsa87(SIGNING_DOMAIN_TRUST_ROTATION_V3, &rot_1_2, &rel_ml_1).unwrap();
    assert!(
        Trust::verify_rotation(
            &raw_t1,
            &rot_1_2,
            &serde_json::to_vec(&rel_as_root).unwrap()
        )
        .is_err()
    );

    // 4. Re-serialized / whitespace-mutated current trust bytes MUST fail `previous_trust_sha384`!
    let compact_t1 = serde_json::to_vec(&trust1).unwrap();
    assert_ne!(compact_t1, raw_t1);
    assert!(Trust::verify_rotation(&compact_t1, &rot_1_2, &sig_1_2).is_err());

    // 5. Tampered raw rotation bytes MUST fail verification!
    let mut tampered_rot = rot_1_2.clone();
    tampered_rot.push(b' ');
    assert!(Trust::verify_rotation(&raw_t1, &tampered_rot, &sig_1_2).is_err());

    // Helper to build raw dual-signed rotation without self-verification for negative policy tests.
    let sign_unchecked = |rot: &TrustRotation| -> (Vec<u8>, Vec<u8>) {
        let rot_raw = serde_json::to_vec(rot).unwrap();
        let sigs = RotationSignatures {
            format: "os.rotation-signatures".into(),
            version: ROTATION_VERSION,
            mldsa: sign_mldsa87(SIGNING_DOMAIN_TRUST_ROTATION_V3, &rot_raw, &root_ml_2).unwrap(),
            slh: sign_slh_dsa(SIGNING_DOMAIN_TRUST_ROTATION_V3, &rot_raw, &root_slh_2).unwrap(),
        };
        (rot_raw, serde_json::to_vec(&sigs).unwrap())
    };

    // 6. Epoch rollback / skip rejected (epoch 2 -> 1, 2, or 4).
    for bad_epoch in [1u64, 2, 4] {
        let mut t = trust2.clone();
        t.epoch = bad_epoch;
        let t_raw = serde_json::to_vec(&t).unwrap();
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: bad_epoch,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(&t_raw),
            min_delegation_revocation_seq: None,
            revoked_delegations: vec![],
        };
        let (r, s) = sign_unchecked(&rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 7. min_release_seq rollback rejected (5 -> 4).
    {
        let mut t = trust2.clone();
        t.epoch = 3;
        t.min_release_seq = 4;
        let t_raw = serde_json::to_vec(&t).unwrap();
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 3,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(&t_raw),
            min_delegation_revocation_seq: None,
            revoked_delegations: vec![],
        };
        let (r, s) = sign_unchecked(&rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 8. Dropping a previously revoked key rejected!
    {
        let mut t = trust2.clone();
        t.epoch = 3;
        t.revoked.clear();
        let t_raw = serde_json::to_vec(&t).unwrap();
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 3,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(&t_raw),
            min_delegation_revocation_seq: None,
            revoked_delegations: vec![],
        };
        let (r, s) = sign_unchecked(&rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 8b. min_delegation_revocation_seq rollback rejected (4 -> 3)!
    {
        let mut t = trust2.clone();
        t.epoch = 3;
        t.min_delegation_revocation_seq = 3;
        let t_raw = serde_json::to_vec(&t).unwrap();
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 3,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(&t_raw),
            min_delegation_revocation_seq: Some(3),
            revoked_delegations: vec![],
        };
        let (r, s) = sign_unchecked(&rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 8c. Dropping a previously revoked delegation rejected!
    {
        let mut t = trust2.clone();
        t.epoch = 3;
        t.revoked_delegations.remove("del-old-0");
        let t_raw = serde_json::to_vec(&t).unwrap();
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 3,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(&t_raw),
            min_delegation_revocation_seq: Some(4),
            revoked_delegations: vec!["del-old-1".into()],
        };
        let (r, s) = sign_unchecked(&rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 8d. Rotation payload min_delegation_revocation_seq disagreeing with next_trust rejected!
    {
        let mut t = trust2.clone();
        t.epoch = 3;
        t.min_delegation_revocation_seq = 5;
        let t_raw = serde_json::to_vec(&t).unwrap();
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 3,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(&t_raw),
            min_delegation_revocation_seq: Some(6),
            revoked_delegations: vec![],
        };
        let (r, s) = sign_unchecked(&rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 9. Duplicate JSON keys inside trust_b64 payload rejected via strict::parse!
    {
        let dup_json = format!(
            r#"{{"format":"os.trust","version":4,"epoch":3,"epoch":3,"min_release_seq":5,"root_mldsa_keys":{{}},"root_slh_keys":{{}},"release_keys":{{}},"revoked":["{rel_1_id}"]}}"#
        );
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 3,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(dup_json.as_bytes()),
            min_delegation_revocation_seq: None,
            revoked_delegations: vec![],
        };
        let (r, s) = sign_unchecked(&rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 10. Revoked root key (root_ml_1 / root_slh_1 revoked in epoch 3) cannot sign epoch 3 -> 4!
    {
        let mut t4 = trust3.clone();
        t4.epoch = 4;
        let t4_raw = serde_json::to_vec(&t4).unwrap();
        assert!(sign_trust_rotation(&raw_t3, &t4_raw, &root_ml_1, &root_slh_2).is_err());
        assert!(sign_trust_rotation(&raw_t3, &t4_raw, &root_ml_2, &root_slh_1).is_err());
    }
}

#[cfg(feature = "signing")]
#[test]
fn catalog_ddi_v4_transcript_and_dual_signature_tamper_rejections() {
    let ml_seed = [0x51u8; 32];
    let slh_sk = test_slh_key(0x52);
    let ml_pk = mldsa87_public_key_from_seed(&ml_seed);
    let slh_pk = slh_dsa_public_key_from_secret(&slh_sk).unwrap();
    let expected_ml_kid = key_id_hex(ALG_ML_DSA_87, &ml_pk);
    let expected_slh_kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_pk);

    let base_manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: "org:acme".into(),
        scope: CatalogScope::Org,
        kind: DdiKind::Rootfs,
        slug: "dev-sysroot".into(),
        version: "1.2.3-rc.1+build4".into(),
        publisher_key_id: "pubk:acme-main".into(),
        key_epoch: 3,
        root_digest_sha384: digest(b"cowfs-merkle-root"),
        encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
        oci_ref: Some("acme/dev-sysroot:1.2.3".into()),
        volume_id: Some("vol-abc-123".into()),
        tenant: Some("acme".into()),
        description: Some("Acme Rust dev sysroot".into()),
        architecture: Some("wasm32".into()),
        size_bytes: Some(1_048_576),
        created_at: Some(1_760_000_000),
        release_seq: None,
    };
    let manifest_json = serde_json::to_vec(&base_manifest).unwrap();

    // Byte-for-byte transcript layout assertion (`#1101` §1).
    let transcript = catalog_ddi_v4_transcript(&base_manifest, &manifest_json).unwrap();
    let fields = pqc_common::decode_fields(&transcript).unwrap();
    assert_eq!(fields.len(), 11);
    assert_eq!(fields[0], b"os.catalog.ddi.v4");
    assert_eq!(fields[1], b"4");
    assert_eq!(fields[2], b"org:acme");
    assert_eq!(fields[3], b"org");
    assert_eq!(fields[4], b"rootfs");
    assert_eq!(fields[5], b"dev-sysroot");
    assert_eq!(fields[6], b"1.2.3-rc.1+build4");
    assert_eq!(fields[7], b"pubk:acme-main");
    assert_eq!(fields[8], &3u32.to_be_bytes());
    assert_eq!(fields[9], base_manifest.root_digest_sha384.as_bytes());
    let expected_hash = Sha384::digest(&manifest_json);
    assert_eq!(fields[10], expected_hash.as_slice());
    assert_eq!(fields[10].len(), 48);

    // Positive dual-sig sign & verify.
    let sig = sign_catalog_ddi_v4(&manifest_json, &ml_seed, &slh_sk).unwrap();
    assert_eq!(sig.version, 4);
    assert_eq!(sig.domain, SIGNING_DOMAIN_CATALOG_DDI_V4);
    let (parsed, dsa_kid, slh_kid) =
        verify_catalog_ddi_v4(&manifest_json, &sig, &ml_pk, &slh_pk).unwrap();
    assert_eq!(parsed, base_manifest);
    assert_eq!(dsa_kid, expected_ml_kid);
    assert_eq!(slh_kid, expected_slh_kid);

    // Tampering any canonical field or even whitespace MUST reject the signature.
    let mut mutations: Vec<CatalogDdiManifestV4> = Vec::new();
    let mut m = base_manifest.clone();
    m.publisher = "org:evil".into();
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.scope = CatalogScope::Private;
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.kind = DdiKind::Sysext;
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.slug = "other-sysroot".into();
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.version = "1.2.4".into();
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.publisher_key_id = "pubk:spoofed".into();
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.key_epoch = 4;
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.root_digest_sha384 = digest(b"tampered-root");
    mutations.push(m);
    let mut m = base_manifest.clone();
    m.description = Some("tampered description".into());
    mutations.push(m);
    for tampered in mutations {
        let raw = serde_json::to_vec(&tampered).unwrap();
        assert!(verify_catalog_ddi_v4(&raw, &sig, &ml_pk, &slh_pk).is_err());
    }
    let mut ws = manifest_json.clone();
    ws.push(b' ');
    assert!(verify_catalog_ddi_v4(&ws, &sig, &ml_pk, &slh_pk).is_err());

    // Corrupted ML-DSA or SLH-DSA rejected.
    let mut bad_ml = sig.clone();
    let mut raw_ml = b64url_decode_exact(&bad_ml.mldsa.signature, ML_DSA_87_SIGNATURE_LEN).unwrap();
    raw_ml[0] ^= 0x01;
    bad_ml.mldsa.signature = b64url_encode(&raw_ml);
    assert!(verify_catalog_ddi_v4(&manifest_json, &bad_ml, &ml_pk, &slh_pk).is_err());

    let mut bad_slh = sig;
    let mut raw_slh =
        b64url_decode_exact(&bad_slh.slh.signature, SLH_DSA_SHA2_256S_SIGNATURE_LEN).unwrap();
    raw_slh[0] ^= 0x01;
    bad_slh.slh.signature = b64url_encode(&raw_slh);
    assert!(verify_catalog_ddi_v4(&manifest_json, &bad_slh, &ml_pk, &slh_pk).is_err());

    // Scope, publisher, encryption_mode, key_epoch, and unknown/duplicate field rejections.
    assert!(CatalogScope::parse("public").is_err());
    assert!(CatalogScope::parse("community").is_err());
    for (s, expected) in [
        ("official_public", CatalogScope::OfficialPublic),
        ("private", CatalogScope::Private),
        ("org", CatalogScope::Org),
    ] {
        assert_eq!(CatalogScope::parse(s).unwrap(), expected);
        assert_eq!(expected.as_str(), s);
    }
    for (k, expected) in [
        ("rootfs", DdiKind::Rootfs),
        ("boot", DdiKind::Boot),
        ("sysext", DdiKind::Sysext),
        ("confext", DdiKind::Confext),
        ("home", DdiKind::Home),
    ] {
        assert_eq!(DdiKind::parse(k).unwrap(), expected);
        assert_eq!(expected.as_str(), k);
    }
    assert!(DdiKind::parse("kernel").is_err());

    let mut bad_official_pub = base_manifest.clone();
    bad_official_pub.scope = CatalogScope::OfficialPublic;
    bad_official_pub.encryption_mode = Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into());
    assert!(bad_official_pub.validate().is_err()); // publisher != "root"

    let mut bad_official_enc = bad_official_pub;
    bad_official_enc.publisher = OFFICIAL_PUBLISHER.into();
    assert!(bad_official_enc.validate().is_ok());
    bad_official_enc.encryption_mode = Some(ENCRYPTION_MODE_ENCRYPTED.into());
    assert!(bad_official_enc.validate().is_err());

    let mut bad_org_enc = base_manifest.clone();
    bad_org_enc.encryption_mode = Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into());
    assert!(bad_org_enc.validate().is_err());

    let mut bad_epoch = base_manifest.clone();
    bad_epoch.key_epoch = 0;
    assert!(bad_epoch.validate().is_err());

    let mut bad_extra = serde_json::to_value(&base_manifest).unwrap();
    bad_extra["extra"] = serde_json::json!("nope");
    assert!(CatalogDdiManifestV4::parse(&serde_json::to_vec(&bad_extra).unwrap()).is_err());
}

#[cfg(feature = "signing")]
#[test]
fn cold_root_delegation_v4_validation_expiry_revocation_and_official_ddi_binding() {
    let root_ml = [0x71u8; 32];
    let root_slh = test_slh_key(0x72);
    let del_ml = [0x73u8; 32];
    let del_slh = test_slh_key(0x74);
    let rel_ml = [0x75u8; 32];
    let rel_slh = test_slh_key(0x76);

    let del_ml_pk = mldsa87_public_key_from_seed(&del_ml);
    let del_slh_pk = slh_dsa_public_key_from_secret(&del_slh).unwrap();
    let del_ml_kid = key_id_hex(ALG_ML_DSA_87, &del_ml_pk);
    let del_slh_kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &del_slh_pk);

    let mut trust = Trust {
        epoch: 1,
        min_delegation_revocation_seq: 5,
        ..Trust::default()
    };
    trust
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml))
        .unwrap();
    trust
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh).unwrap())
        .unwrap();
    trust
        .add_release_key(&mldsa87_public_key_from_seed(&rel_ml))
        .unwrap();
    trust
        .add_release_slh_key(&slh_dsa_public_key_from_secret(&rel_slh).unwrap())
        .unwrap();

    let delegation = ColdRootDelegationV4 {
        version: DELEGATION_VERSION,
        delegation_id: "del-root-2026-q4".into(),
        scope: "official_public".into(),
        publisher: "root".into(),
        publisher_key_id: "pubk:root-official".into(),
        key_epoch: 2,
        ml_dsa_87_pk_b64: b64url_encode(&del_ml_pk),
        dsa_kid_hex: del_ml_kid.clone(),
        slh_dsa_sha2_256s_pk_b64: b64url_encode(&del_slh_pk),
        slh_kid_hex: del_slh_kid.clone(),
        not_before: 1_000,
        expires_at: 2_000,
        revocation_seq: 5,
    };

    // Byte-for-byte transcript layout assertion (`#1101` §2).
    let transcript = delegation_v4_transcript(&delegation).unwrap();
    let fields = pqc_common::decode_fields(&transcript).unwrap();
    assert_eq!(fields.len(), 14);
    assert_eq!(fields[0], b"os.delegation.v4");
    assert_eq!(fields[1], b"4");
    assert_eq!(fields[2], b"del-root-2026-q4");
    assert_eq!(fields[3], b"official_public");
    assert_eq!(fields[4], b"root");
    assert_eq!(fields[5], b"pubk:root-official");
    assert_eq!(fields[6], &2u32.to_be_bytes());
    assert_eq!(fields[7], del_ml_kid.as_bytes());
    assert_eq!(fields[8], del_slh_kid.as_bytes());
    assert_eq!(fields[9], &1_000u64.to_be_bytes());
    assert_eq!(fields[10], &2_000u64.to_be_bytes());
    assert_eq!(fields[11], &5u64.to_be_bytes());
    assert_eq!(fields[12], del_ml_pk.as_slice());
    assert_eq!(fields[13], del_slh_pk.as_slice());

    let signed = sign_cold_root_delegation_v4(delegation.clone(), &root_ml, &root_slh).unwrap();
    let rt = SignedColdRootDelegationV4::parse(&serde_json::to_vec(&signed).unwrap()).unwrap();
    assert_eq!(rt, signed);

    // Valid at inclusive `not_before` and `expires_at - 1`.
    assert_eq!(
        signed.verify_cold_root_delegation_v4(&trust, 1_000).unwrap(),
        (del_ml_pk.clone(), del_slh_pk.clone())
    );
    assert!(signed.verify_cold_root_delegation_v4(&trust, 1_999).is_ok());

    // Not-yet-valid and expired rejected (`now < not_before`, `now >= expires_at`).
    assert!(signed.verify_cold_root_delegation_v4(&trust, 999).is_err());
    assert!(signed.verify_cold_root_delegation_v4(&trust, 2_000).is_err());
    assert!(signed.verify_cold_root_delegation_v4(&trust, 2_500).is_err());

    // `revocation_seq` below `trust.min_delegation_revocation_seq` rejected.
    let mut higher_floor = trust.clone();
    higher_floor.min_delegation_revocation_seq = 6;
    assert!(
        signed
            .verify_cold_root_delegation_v4(&higher_floor, 1_500)
            .is_err()
    );

    // Revoked `delegation_id` rejected.
    let mut revoked_id = trust.clone();
    revoked_id
        .revoked_delegations
        .insert("del-root-2026-q4".into());
    assert!(
        signed
            .verify_cold_root_delegation_v4(&revoked_id, 1_500)
            .is_err()
    );

    // Revoked delegate ML-DSA or SLH-DSA KID rejected.
    let mut revoked_dsa = trust.clone();
    revoked_dsa.revoked.insert(del_ml_kid.clone());
    assert!(
        signed
            .verify_cold_root_delegation_v4(&revoked_dsa, 1_500)
            .is_err()
    );
    let mut revoked_slh = trust.clone();
    revoked_slh.revoked.insert(del_slh_kid.clone());
    assert!(
        signed
            .verify_cold_root_delegation_v4(&revoked_slh, 1_500)
            .is_err()
    );

    // Derived KID mismatch rejected.
    let mut bad_kid = delegation.clone();
    bad_kid.dsa_kid_hex = "0".repeat(96);
    assert!(bad_kid.validate().is_err());
    let mut bad_slh_kid = delegation.clone();
    bad_slh_kid.slh_kid_hex = "0".repeat(96);
    assert!(bad_slh_kid.validate().is_err());

    // Even when cryptographically signed by BOTH cold-root keys, invalid scope / publisher /
    // time window MUST fail verification!
    let force_sign = |d: ColdRootDelegationV4| -> SignedColdRootDelegationV4 {
        let t = delegation_v4_transcript(&d).unwrap();
        let sig = sign_dual_v4(SIGNING_DOMAIN_DELEGATION_V4, &t, &root_ml, &root_slh).unwrap();
        SignedColdRootDelegationV4 {
            delegation: d,
            signature: sig,
        }
    };
    for bad_scope in ["private", "org", "public"] {
        let mut d = delegation.clone();
        d.scope = bad_scope.into();
        assert!(
            force_sign(d)
                .verify_cold_root_delegation_v4(&trust, 1_500)
                .is_err()
        );
    }
    let mut bad_pub = delegation.clone();
    bad_pub.publisher = "acme".into();
    assert!(
        force_sign(bad_pub)
            .verify_cold_root_delegation_v4(&trust, 1_500)
            .is_err()
    );
    for (nb, exp) in [(1_500, 1_500), (2_000, 1_000)] {
        let mut d = delegation.clone();
        d.not_before = nb;
        d.expires_at = exp;
        assert!(
            force_sign(d)
                .verify_cold_root_delegation_v4(&trust, 1_500)
                .is_err()
        );
    }

    // Release keys cannot sign a cold-root delegation!
    let forged = sign_cold_root_delegation_v4(delegation, &rel_ml, &rel_slh).unwrap();
    assert!(forged.verify_cold_root_delegation_v4(&trust, 1_500).is_err());

    // Phase 3 R2 H1: Embedded `official_public` delegation MUST be rejected on all 4 unscoped v4
    // artifact domains (`os.release.v4`, `os.image.v4`, `os.kernel.v4`, `os.oci.artifact.v4`),
    // even inside its validity window, and NEVER mix-and-matched with `release_keys`.
    let mut trust_with_del = trust.clone();
    trust_with_del.delegations.push(signed.clone());
    let artifact = b"{\"format\":\"os.image\"}";
    for domain in [
        SIGNING_DOMAIN_RELEASE_V4,
        SIGNING_DOMAIN_IMAGE_V4,
        SIGNING_DOMAIN_KERNEL_V4,
        SIGNING_DOMAIN_OCI_ARTIFACT_V4,
    ] {
        let del_sig = signed_dual(artifact, domain, &del_ml, &del_slh);
        assert!(
            trust_with_del
                .verify_dual(domain, artifact, &del_sig)
                .is_err(),
            "verify_dual must reject embedded delegation for {domain}"
        );
        let err = trust_with_del
            .verify_dual_at(domain, artifact, &del_sig, 1_500)
            .unwrap_err();
        assert!(
            err.0.contains("os.catalog.ddi.v4"),
            "verify_dual_at must restrict embedded delegation on {domain}, got: {err}"
        );
        let mixed_sig = signed_dual(artifact, domain, &rel_ml, &del_slh);
        assert!(
            trust_with_del
                .verify_dual_at(domain, artifact, &mixed_sig, 1_500)
                .is_err(),
            "mixed release/delegation key pair must fail for {domain}"
        );
        // Active direct `(release_keys, release_slh_keys)` continue to verify artifact domains.
        let rel_sig = signed_dual(artifact, domain, &rel_ml, &rel_slh);
        assert!(
            trust_with_del
                .verify_dual_at(domain, artifact, &rel_sig, 1_500)
                .is_ok(),
            "direct release keys must still verify {domain}"
        );
    }

    // Unscoped arbitrary bytes under `os.catalog.ddi.v4` MUST also be rejected even when signed
    // by the delegated key pair.
    let raw_cat_sig = signed_dual(artifact, SIGNING_DOMAIN_CATALOG_DDI_V4, &del_ml, &del_slh);
    assert!(
        trust_with_del
            .verify_dual_at(SIGNING_DOMAIN_CATALOG_DDI_V4, artifact, &raw_cat_sig, 1_500)
            .is_err()
    );

    // End-to-end `verify_official_catalog_ddi_v4` AND `Trust::verify_dual_at(SIGNING_DOMAIN_CATALOG_DDI_V4, ...)`:
    // positive within window, rejected by `verify_dual` (no timestamp), rejected outside window,
    // rejected on `publisher_key_id`/`key_epoch`/scope/publisher mismatch, and rejected for raw `release_keys`.
    let official_manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: "root".into(),
        scope: CatalogScope::OfficialPublic,
        kind: DdiKind::Boot,
        slug: "official-boot".into(),
        version: "4.0.0".into(),
        publisher_key_id: "pubk:root-official".into(),
        key_epoch: 2,
        root_digest_sha384: digest(b"official-boot-root"),
        encryption_mode: Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
        oci_ref: None,
        volume_id: None,
        tenant: None,
        description: None,
        architecture: Some("wasm32".into()),
        size_bytes: None,
        created_at: None,
        release_seq: None,
    };
    let official_raw = serde_json::to_vec(&official_manifest).unwrap();
    let official_sig = sign_catalog_ddi_v4(&official_raw, &del_ml, &del_slh).unwrap();
    let official_sig_bytes = serde_json::to_vec(&official_sig).unwrap();
    assert!(
        verify_official_catalog_ddi_v4(&official_raw, &official_sig, &signed, &trust, 1_500)
            .is_ok()
    );
    assert!(
        trust_with_del
            .verify_dual(SIGNING_DOMAIN_CATALOG_DDI_V4, &official_raw, &official_sig_bytes)
            .is_err()
    );
    assert_eq!(
        trust_with_del
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_raw,
                &official_sig_bytes,
                1_500,
            )
            .unwrap(),
        (del_ml_kid.clone(), del_slh_kid.clone())
    );
    assert!(
        trust_with_del
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_raw,
                &official_sig_bytes,
                2_000,
            )
            .is_err()
    );
    assert!(
        verify_official_catalog_ddi_v4(&official_raw, &official_sig, &signed, &trust, 2_000)
            .is_err()
    );
    let rel_cat_sig =
        serde_json::to_vec(&sign_catalog_ddi_v4(&official_raw, &rel_ml, &rel_slh).unwrap())
            .unwrap();
    assert!(
        trust_with_del
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_raw,
                &rel_cat_sig,
                1_500,
            )
            .is_err()
    );
    let mut wrong_epoch = official_manifest.clone();
    wrong_epoch.key_epoch = 3;
    let wrong_epoch_raw = serde_json::to_vec(&wrong_epoch).unwrap();
    let wrong_epoch_sig = sign_catalog_ddi_v4(&wrong_epoch_raw, &del_ml, &del_slh).unwrap();
    let wrong_epoch_sig_bytes = serde_json::to_vec(&wrong_epoch_sig).unwrap();
    assert!(
        verify_official_catalog_ddi_v4(&wrong_epoch_raw, &wrong_epoch_sig, &signed, &trust, 1_500)
            .is_err()
    );
    assert!(
        trust_with_del
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &wrong_epoch_raw,
                &wrong_epoch_sig_bytes,
                1_500,
            )
            .is_err()
    );
    let mut wrong_scope = official_manifest;
    wrong_scope.scope = CatalogScope::Org;
    wrong_scope.publisher = "org:acme".into();
    wrong_scope.encryption_mode = Some(ENCRYPTION_MODE_ENCRYPTED.into());
    let wrong_scope_raw = serde_json::to_vec(&wrong_scope).unwrap();
    let wrong_scope_sig =
        serde_json::to_vec(&sign_catalog_ddi_v4(&wrong_scope_raw, &del_ml, &del_slh).unwrap())
            .unwrap();
    assert!(
        trust_with_del
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &wrong_scope_raw,
                &wrong_scope_sig,
                1_500,
            )
            .is_err()
    );
}

#[test]
fn release_v4_compatibility_and_loader_binding_fail_closed() {
    let mut r = release_v4();
    assert!(r.validate().is_ok());
    assert!(r.verify_boot_loader(&boot_image()).is_ok());
    assert_eq!(
        r.images().collect::<Vec<_>>(),
        vec![
            r.boot.as_str(),
            r.initramfs.as_str(),
            r.root_template.as_str(),
            r.base.as_str(),
        ]
    );

    // v1, v2, v3, and v5 release manifests are refused.
    for bad_ver in [1u32, 2, RELEASE_VERSION_V3, 5] {
        r.version = bad_ver;
        let err = r.validate().unwrap_err();
        if bad_ver == RELEASE_VERSION_V3 {
            assert!(err.0.contains("v3"), "unexpected error: {err}");
        }
    }
    r.version = RELEASE_VERSION;

    // Incompatible schema, protocol, or host_adapter ranges fail closed.
    r.schema.max = 6;
    assert!(r.validate().is_err());
    r.schema.max = SCHEMA;
    r.protocol.max = 1;
    assert!(r.validate().is_err());
    r.protocol = Range {
        min: PROTOCOL,
        max: PROTOCOL,
    };
    r.loader.host_adapter = Range { min: 1, max: 1 };
    assert!(r.validate().is_err());
    r.loader.host_adapter = Range {
        min: HOST_ADAPTER,
        max: HOST_ADAPTER,
    };

    // Duplicate image digests refused.
    r.sysext.push(r.base.clone());
    assert!(r.validate().is_err());
    r.sysext.clear();

    // Tampered client_kernel_sha384 OR pqc_verify_sha384 fails verify_boot_loader.
    r.loader.client_kernel_sha384 = digest(b"wrong");
    assert!(r.verify_boot_loader(&boot_image()).is_err());
    r = release_v4();
    r.loader.pqc_verify_sha384 = digest(b"wrong-pqc");
    assert!(r.verify_boot_loader(&boot_image()).is_err());

    // Boot image missing pqc-verify assets fails verify_boot_loader.
    r = release_v4();
    let mut missing_pqc = boot_image();
    missing_pqc.entries.retain(|e| e.path != "/pqc_verify_bg.wasm");
    assert!(r.verify_boot_loader(&missing_pqc).is_err());

    // Optional monotonic release_seq parses and omits cleanly when None.
    r = release_v4();
    let without_seq = serde_json::to_vec(&r).unwrap();
    assert!(!String::from_utf8_lossy(&without_seq).contains("release_seq"));
    r.release_seq = Some(42);
    let with_seq = serde_json::to_vec(&r).unwrap();
    let parsed = Release::parse(&with_seq).unwrap();
    assert_eq!(parsed.release_seq, Some(42));
}

#[test]
fn verify_content_checks_multi_chunk_sha384_digests_and_rejects_mismatch() {
    let mut payload = vec![0u8; CHUNK_SIZE_MIN as usize * 2 + 321];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 37) & 0xff) as u8;
    }
    let full_sha = digest(&payload);
    assert_eq!(full_sha.len(), 96);
    let valid_chunks = chunk_digests(&payload, CHUNK_SIZE_MIN).unwrap();
    assert_eq!(valid_chunks.len(), 3);

    let make_img = |chunks: Vec<String>| {
        image(
            Kind::Base,
            vec![
                dir("/"),
                dir("/usr"),
                Entry {
                    path: "/usr/multi.bin".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    node: Node::File {
                        sha384: full_sha.clone(),
                        size: payload.len() as u64,
                        chunk_size: CHUNK_SIZE_MIN,
                        chunks,
                    },
                },
                file_bytes("/usr/empty.bin", b""),
            ],
        )
    };

    let empty_sha = digest(b"");
    assert_eq!(empty_sha, EMPTY_SHA384);
    let valid_img = make_img(valid_chunks.clone());
    assert!(valid_img.validate().is_ok());
    assert!(
        valid_img
            .verify_content(|sha| {
                if sha == full_sha {
                    Ok(std::io::Cursor::new(payload.as_slice()))
                } else if sha == empty_sha {
                    Ok(std::io::Cursor::new(&[][..]))
                } else {
                    Err(Error("missing blob".into()))
                }
            })
            .is_ok()
    );

    // Same valid whole-file sha384 and exact length, but corrupted 2nd chunk digest -> MUST fail!
    let mut bad_chunks = valid_chunks.clone();
    bad_chunks[1] = digest(b"wrong-chunk-1");
    let bad_img = make_img(bad_chunks);
    assert!(bad_img.validate().is_ok());
    assert!(
        bad_img
            .verify_content(|sha| {
                if sha == full_sha {
                    Ok(std::io::Cursor::new(payload.as_slice()))
                } else {
                    Ok(std::io::Cursor::new(&[][..]))
                }
            })
            .is_err()
    );

    // Valid manifest, but 1-bit flipped payload -> MUST fail!
    let mut flipped = payload.clone();
    flipped[CHUNK_SIZE_MIN as usize + 5] ^= 0x01;
    assert!(
        valid_img
            .verify_content(|sha| {
                if sha == full_sha {
                    Ok(std::io::Cursor::new(flipped.as_slice()))
                } else {
                    Ok(std::io::Cursor::new(&[][..]))
                }
            })
            .is_err()
    );

    // Truncated stream -> MUST fail!
    assert!(
        valid_img
            .verify_content(|sha| {
                if sha == full_sha {
                    Ok(std::io::Cursor::new(&payload[..payload.len() - 1]))
                } else {
                    Ok(std::io::Cursor::new(&[][..]))
                }
            })
            .is_err()
    );
}

#[cfg(feature = "signing")]
#[test]
fn trust_check_release_seq_enforces_signed_floor_and_provenance_consistency() {
    let rel_seed = [0x61u8; 32];
    let rel_slh = test_slh_key(0x64);
    let root_ml = [0x62u8; 32];
    let root_slh = test_slh_key(0x63);

    let mut trust_ep1 = Trust {
        epoch: 1,
        min_release_seq: 0,
        ..Trust::default()
    };
    trust_ep1
        .add_release_key(&mldsa87_public_key_from_seed(&rel_seed))
        .unwrap();
    trust_ep1
        .add_release_slh_key(&slh_dsa_public_key_from_secret(&rel_slh).unwrap())
        .unwrap();
    trust_ep1
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml))
        .unwrap();
    trust_ep1
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh).unwrap())
        .unwrap();

    // Floor 0 allows unsequenced and sequenced releases, but still rejects malformed/conflicting provenance seq.
    let mut r_unseq = release_v4();
    assert!(trust_ep1.check_release_seq(&r_unseq).is_ok());
    r_unseq.provenance.insert("release_seq".into(), "7".into());
    assert_eq!(r_unseq.effective_release_seq().unwrap(), Some(7));
    assert!(trust_ep1.check_release_seq(&r_unseq).is_ok());

    for bad in ["", "-1", "+1", " 1", "1a", "99999999999999999999999999"] {
        let mut r_bad = release_v4();
        r_bad.provenance.insert("release_seq".into(), bad.into());
        assert!(
            trust_ep1.check_release_seq(&r_bad).is_err(),
            "accepted {bad:?}"
        );
        assert!(r_bad.validate().is_err(), "validate accepted {bad:?}");
    }

    let mut r_conflict = release_v4();
    r_conflict.release_seq = Some(5);
    r_conflict
        .provenance
        .insert("release_seq".into(), "6".into());
    assert!(trust_ep1.check_release_seq(&r_conflict).is_err());
    assert!(r_conflict.validate().is_err());

    // Matching release_seq + provenance["release_seq"] succeeds.
    r_conflict
        .provenance
        .insert("release_seq".into(), "5".into());
    assert_eq!(r_conflict.effective_release_seq().unwrap(), Some(5));
    assert!(trust_ep1.check_release_seq(&r_conflict).is_ok());

    // Floor > 0 rejects missing sequence and below-floor sequence, even with the SAME publisher key!
    let mut r_seq1 = release_v4();
    r_seq1.release_seq = Some(1);
    let r_seq1_bytes = serde_json::to_vec(&r_seq1).unwrap();
    let r_seq1_sig = signed_dual(&r_seq1_bytes, SIGNING_DOMAIN_RELEASE_V4, &rel_seed, &rel_slh);

    let mut trust_floor1 = trust_ep1.clone();
    trust_floor1.min_release_seq = 1;
    let raw_t1 = serde_json::to_vec(&trust_floor1).unwrap();

    // Under floor 1: seq=1 verifies, unsequenced fails.
    assert!(
        trust_floor1
            .verify(SIGNING_DOMAIN_RELEASE_V4, &r_seq1_bytes, &r_seq1_sig)
            .is_ok()
    );
    assert!(trust_floor1.check_release_seq(&r_seq1).is_ok());
    assert!(trust_floor1.check_release_seq(&release_v4()).is_err());

    // Raise floor to 2 via dual-signed rotation while keeping the EXACT SAME release key!
    let mut trust_floor2 = trust_floor1.clone();
    trust_floor2.epoch = 2;
    trust_floor2.min_release_seq = 2;
    let raw_t2 = serde_json::to_vec(&trust_floor2).unwrap();
    let (rot_payload, rot_sig) =
        sign_trust_rotation(&raw_t1, &raw_t2, &root_ml, &root_slh).unwrap();
    let (_, verified_t2) = Trust::verify_rotation(&raw_t1, &rot_payload, &rot_sig).unwrap();

    // Signature still matches the same release key, but check_release_seq retires seq=1 and unsequenced!
    assert!(
        verified_t2
            .verify(SIGNING_DOMAIN_RELEASE_V4, &r_seq1_bytes, &r_seq1_sig)
            .is_ok()
    );
    assert!(verified_t2.check_release_seq(&r_seq1).is_err());
    assert!(verified_t2.check_release_seq(&release_v4()).is_err());

    let mut r_seq2 = release_v4();
    r_seq2.release_seq = Some(2);
    assert!(verified_t2.check_release_seq(&r_seq2).is_ok());

    // TrustRotationRecord structural roundtrip.
    let record = TrustRotationRecord {
        payload_b64: b64url_encode(&rot_payload),
        signature: parse(&rot_sig).unwrap(),
    };
    let arr_bytes = serde_json::to_vec(&vec![record.clone()]).unwrap();
    let parsed_records = parse_trust_rotations(&arr_bytes).unwrap();
    assert_eq!(parsed_records, vec![record]);
}

#[test]
fn release_kernel_descriptor_sha384_and_uki_binding_fail_closed() {
    let mut r = release_v4();
    let kernel_raw = serde_json::to_vec(&serde_json::json!({
        "kind": "os.wasm.kernel",
        "architecture": "wasm32",
        "sha384": r.loader.client_kernel_sha384,
        "initramfs_sha384": r.initramfs,
    }))
    .unwrap();
    r.kernel_descriptor_sha384 = digest(&kernel_raw);
    assert!(r.validate().is_ok());
    assert!(
        r.verify_kernel_descriptor_binding(
            &kernel_raw,
            &r.loader.client_kernel_sha384,
            Some(&r.initramfs)
        )
        .is_ok()
    );

    // Missing or malformed kernel_descriptor_sha384 fails Release::parse/validate.
    let mut v = serde_json::to_value(&r).unwrap();
    v.as_object_mut().unwrap().remove("kernel_descriptor_sha384");
    assert!(Release::parse(&serde_json::to_vec(&v).unwrap()).is_err());

    let mut bad_hex = r.clone();
    bad_hex.kernel_descriptor_sha384 = "a".repeat(64);
    assert!(bad_hex.validate().is_err());

    // Wrong kernel.json bytes, wrong sha384, wrong or missing initramfs_sha384 all fail closed.
    assert!(
        r.verify_kernel_descriptor_binding(
            b"different-kernel-bytes",
            &r.loader.client_kernel_sha384,
            Some(&r.initramfs)
        )
        .is_err()
    );
    assert!(
        r.verify_kernel_descriptor_binding(
            &kernel_raw,
            &digest(b"wrong-kernel-wasm"),
            Some(&r.initramfs)
        )
        .is_err()
    );
    assert!(
        r.verify_kernel_descriptor_binding(
            &kernel_raw,
            &r.loader.client_kernel_sha384,
            Some(&digest(b"wrong-initramfs"))
        )
        .is_err()
    );
    assert!(
        r.verify_kernel_descriptor_binding(&kernel_raw, &r.loader.client_kernel_sha384, None)
            .is_err()
    );

    // Positive UKI descriptor binding (`os.wasm.uki`, `default_cmdline`, `expected_root_sha384 == root_template`).
    let uki_raw = serde_json::to_vec(&serde_json::json!({
        "kind": "os.wasm.uki",
        "architecture": "wasm32",
        "sha384": r.loader.client_kernel_sha384,
        "initramfs_sha384": r.initramfs,
        "default_cmdline": "root=cowfs:UUID=auto ro os.usr=current quiet",
        "expected_root_sha384": r.root_template,
    }))
    .unwrap();
    let mut r_uki = release_v4();
    r_uki.kernel_descriptor_sha384 = digest(&uki_raw);
    r_uki
        .verify_kernel_descriptor_binding(
            &uki_raw,
            &r_uki.loader.client_kernel_sha384,
            Some(&r_uki.initramfs),
        )
        .unwrap();

    // Mismatched expected_root_sha384 rejected by default binding; explicit root binding accepts when matched.
    let uki_base_root = serde_json::to_vec(&serde_json::json!({
        "kind": "os.wasm.uki",
        "architecture": "wasm32",
        "sha384": r.loader.client_kernel_sha384,
        "initramfs_sha384": r.initramfs,
        "expected_root_sha384": r.base,
    }))
    .unwrap();
    let mut r_uki_base = release_v4();
    r_uki_base.kernel_descriptor_sha384 = digest(&uki_base_root);
    assert!(
        r_uki_base
            .verify_kernel_descriptor_binding(
                &uki_base_root,
                &r_uki_base.loader.client_kernel_sha384,
                Some(&r_uki_base.initramfs),
            )
            .is_err()
    );
    r_uki_base
        .verify_kernel_descriptor_binding_with_root(
            &uki_base_root,
            &r_uki_base.loader.client_kernel_sha384,
            Some(&r_uki_base.initramfs),
            &r_uki_base.base,
        )
        .unwrap();

    // Negative UKI cases: missing initramfs_sha384 in JSON, control chars in default_cmdline,
    // malformed expected_root_sha384, wrong kind, wrong arch, duplicate keys.
    for bad_raw in [
        serde_json::to_vec(&serde_json::json!({
            "kind": "os.wasm.uki",
            "architecture": "wasm32",
            "sha384": r.loader.client_kernel_sha384,
        }))
        .unwrap(),
        serde_json::to_vec(&serde_json::json!({
            "kind": "os.wasm.uki",
            "architecture": "wasm32",
            "sha384": r.loader.client_kernel_sha384,
            "initramfs_sha384": r.initramfs,
            "default_cmdline": "quiet\ninit=/bin/sh",
        }))
        .unwrap(),
        serde_json::to_vec(&serde_json::json!({
            "kind": "os.wasm.uki",
            "architecture": "wasm32",
            "sha384": r.loader.client_kernel_sha384,
            "initramfs_sha384": r.initramfs,
            "default_cmdline": "quiet\0evil",
        }))
        .unwrap(),
        serde_json::to_vec(&serde_json::json!({
            "kind": "os.wasm.uki",
            "architecture": "wasm32",
            "sha384": r.loader.client_kernel_sha384,
            "initramfs_sha384": r.initramfs,
            "expected_root_sha384": r.root_template.to_ascii_uppercase(),
        }))
        .unwrap(),
        serde_json::to_vec(&serde_json::json!({
            "kind": "os.wasm.initramfs",
            "architecture": "wasm32",
            "sha384": r.loader.client_kernel_sha384,
            "initramfs_sha384": r.initramfs,
        }))
        .unwrap(),
        serde_json::to_vec(&serde_json::json!({
            "kind": "os.wasm.uki",
            "architecture": "x86_64",
            "sha384": r.loader.client_kernel_sha384,
            "initramfs_sha384": r.initramfs,
        }))
        .unwrap(),
        format!(
            r#"{{"kind":"os.wasm.uki","kind":"os.wasm.uki","sha384":"{}","initramfs_sha384":"{}"}}"#,
            r.loader.client_kernel_sha384, r.initramfs
        )
        .into_bytes(),
    ] {
        let mut r_bad = release_v4();
        r_bad.kernel_descriptor_sha384 = digest(&bad_raw);
        assert!(
            r_bad
                .verify_kernel_descriptor_binding(
                    &bad_raw,
                    &r_bad.loader.client_kernel_sha384,
                    Some(&r_bad.initramfs),
                )
                .is_err(),
            "expected failure for {}",
            String::from_utf8_lossy(&bad_raw)
        );
    }
}

#[test]
fn release_initramfs_descriptor_sha384_and_binding_fail_closed() {
    let mut r = release_v4();
    let initramfs_raw = b"{\"kind\":\"os.wasm.initramfs\",\"architecture\":\"wasm32\"}";
    r.initramfs_descriptor_sha384 = digest(initramfs_raw);
    assert!(r.validate().is_ok());
    assert!(
        r.verify_initramfs_descriptor_binding(
            initramfs_raw,
            "os.wasm.initramfs",
            "wasm32",
            &r.initramfs,
        )
        .is_ok()
    );

    // Missing or malformed initramfs_descriptor_sha384 fails Release::parse/validate.
    let mut v = serde_json::to_value(&r).unwrap();
    v.as_object_mut()
        .unwrap()
        .remove("initramfs_descriptor_sha384");
    assert!(Release::parse(&serde_json::to_vec(&v).unwrap()).is_err());

    let mut bad_hex = r.clone();
    bad_hex.initramfs_descriptor_sha384 = "a".repeat(64);
    assert!(bad_hex.validate().is_err());

    let mut upper_hex = r.clone();
    upper_hex.initramfs_descriptor_sha384 = r.initramfs_descriptor_sha384.to_ascii_uppercase();
    assert!(upper_hex.validate().is_err());

    // Wrong raw bytes, wrong kind, wrong arch, wrong sha384 all fail closed.
    assert!(
        r.verify_initramfs_descriptor_binding(
            b"different-initramfs-bytes",
            "os.wasm.initramfs",
            "wasm32",
            &r.initramfs,
        )
        .is_err()
    );
    assert!(
        r.verify_initramfs_descriptor_binding(
            initramfs_raw,
            "os.wasm.kernel",
            "wasm32",
            &r.initramfs,
        )
        .is_err()
    );
    assert!(
        r.verify_initramfs_descriptor_binding(
            initramfs_raw,
            "os.wasm.initramfs",
            "x86_64",
            &r.initramfs,
        )
        .is_err()
    );
    assert!(
        r.verify_initramfs_descriptor_binding(
            initramfs_raw,
            "os.wasm.initramfs",
            "wasm32",
            &digest(b"wrong-initramfs"),
        )
        .is_err()
    );
}

#[test]
fn phase4_protected_paths_whiteouts_opaque_dirs_and_symlinks() {
    // Extended protected() covers OS-release, initrd-release, trust stores, homed-keys, and identity files.
    for p in [
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/sudoers.d/wheel",
        "/etc/os-trust",
        "/etc/os-trust/publisher-pins.json",
        "/etc/os/homed-keys",
        "/etc/os/homed-keys/local.json",
        "/etc/os-release",
        "/usr/lib/os-release",
        "/etc/initrd-release",
        "/usr/lib/initrd-release",
    ] {
        assert!(protected(p), "expected protected: {p}");
    }
    assert!(!protected("/etc/motd"));
    assert!(!protected("/etc/fstab"));
    assert!(!protected("/etc/crypttab"));
    assert!(!protected("/etc/os-release.bak"));
    assert!(!protected("/usr/lib/extension-release.d/extension-release.demo"));

    // Kind::Base is the signed immutable OS `/usr` image: baked file `/usr/lib/os-release`
    // is permitted, while `/etc/*`, `/usr/lib/initrd-release`, whiteouts, opaque markers,
    // non-dir protected ancestors, and symlinks targeting protected paths are strictly rejected.
    let base_img = image(Kind::Base, vec![]);
    assert!(base_img.allows("/usr/lib/os-release", false));
    assert!(!base_img.allows("/usr/lib/os-release", true));
    for p in [
        "/usr/lib/initrd-release",
        "/etc/os-release",
        "/etc/initrd-release",
        "/etc/os-trust",
        "/etc/os/homed-keys",
        "/etc/passwd",
        "/usr/lib/.wh.os-release",
        "/usr/lib/.wh.initrd-release",
        "/usr/lib/.wh..wh..opq",
        "/usr/.wh.lib",
        "/usr/.wh..wh..opq",
        "/usr/share/.wh.old",
        "/usr/lib",
        "/usr",
    ] {
        assert!(!base_img.allows(p, false), "Base must reject {p}");
    }
    assert!(base_img.allows("/usr/lib", true));
    assert!(base_img.allows("/usr/bin/echo", false));
    assert!(base_img.allows("/etc", true));
    assert!(
        image(
            Kind::Base,
            vec![dir("/"), dir("/usr"), dir("/usr/lib"), file("/usr/lib/os-release")],
        )
        .validate()
        .is_ok()
    );
    // Base must reject symlinks at `/usr/lib/os-release` or targeting protected/out-of-root paths.
    for bad_base in [
        vec![dir("/"), dir("/usr"), dir("/usr/lib"), link("/usr/lib/os-release", "/usr/bin/echo")],
        vec![dir("/"), dir("/usr"), dir("/usr/bin"), link("/usr/bin/leak", "/etc/os-release")],
        vec![dir("/"), dir("/usr"), dir("/usr/bin"), link("/usr/bin/leak", "../lib/os-release")],
        vec![dir("/"), dir("/usr"), dir("/usr/bin"), link("/usr/bin/esc", "../../../etc/os-trust")],
        vec![dir("/"), dir("/usr"), dir("/usr/bin"), link("/usr/bin/root", "../..")],
        vec![dir("/"), dir("/usr"), dir("/usr/bin"), link("/usr/bin/etc-alias", "/etc")],
        vec![dir("/"), dir("/usr"), file("/usr/lib")],
        vec![dir("/"), dir("/usr"), dir("/usr/lib"), file("/usr/lib/.wh.os-release")],
        vec![dir("/"), dir("/usr"), dir("/usr/lib"), file("/usr/lib/.wh..wh..opq")],
    ] {
        assert!(
            image(Kind::Base, bad_base).validate().is_err(),
            "Base must reject B12 violation"
        );
    }
    // Standard usr-merge symlinks in Base (`/lib -> usr/lib`, `/lib64 -> usr/lib`, `/usr/lib64 -> lib`) remain valid!
    let usr_merge_base = image(
        Kind::Base,
        vec![
            dir("/"),
            link("/bin", "usr/bin"),
            link("/lib", "usr/lib"),
            link("/lib64", "usr/lib"),
            dir("/usr"),
            dir("/usr/bin"),
            file("/usr/bin/echo"),
            dir("/usr/lib"),
            file("/usr/lib/os-release"),
            link("/usr/lib64", "lib"),
        ],
    );
    assert!(usr_merge_base.validate().is_ok());
    assert!(Composition::new(&usr_merge_base, &[]).is_ok());

    let sysext_img = image(Kind::Sysext, vec![]);
    assert!(!sysext_img.allows("/usr/lib/os-release", false));
    assert!(!sysext_img.allows("/usr/lib/initrd-release", false));
    assert!(!sysext_img.allows("/usr/lib/.wh.os-release", false));
    assert!(!sysext_img.allows("/usr/lib/.wh..wh..opq", false));
    assert!(!sysext_img.allows("/usr/.wh.lib", false));
    assert!(!sysext_img.allows("/usr/lib", false)); // non-dir replacing protected ancestor
    assert!(sysext_img.allows("/usr/lib", true));
    assert!(sysext_img.allows("/usr/bin/tool", false));
    assert!(sysext_img.allows("/opt/app/bin", false));
    assert!(sysext_img.allows("/usr/share/doc/.wh.old", false));

    let confext_img = image(Kind::Confext, vec![]);
    for p in [
        "/etc/os-release",
        "/etc/initrd-release",
        "/etc/os-trust",
        "/etc/os-trust/pins.json",
        "/etc/os/homed-keys",
        "/etc/os/homed-keys/k.json",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d/x",
        "/etc/.wh.os-release",
        "/etc/.wh.initrd-release",
        "/etc/.wh.passwd",
        "/etc/.wh.os-trust",
        "/etc/.wh.os",
        "/etc/os/.wh.homed-keys",
        "/etc/.wh..wh..opq",
        "/etc/os/.wh..wh..opq",
        "/etc/conf.d/.wh..wh.plnk",
        "/etc/.wh.foo/bar",
        "/etc/.wh.",
        "/etc/.wh..",
        "/etc/.wh...",
        "/etc/.wh..wh.nested",
        "/usr/bin/x",
    ] {
        assert!(!confext_img.allows(p, false), "Confext must reject {p}");
        assert!(
            is_forbidden_extension_path(p, DdiKind::Confext),
            "is_forbidden_extension_path must reject {p}"
        );
    }
    assert!(!confext_img.allows("/etc/os", false));
    assert!(confext_img.allows("/etc/os", true));
    assert!(confext_img.allows("/etc/conf.d/app.conf", false));
    assert!(confext_img.allows("/etc/conf.d/.wh.legacy.conf", false));
    assert!(confext_img.allows("/etc/conf.d/.wh..wh..opq", false));
    assert!(is_forbidden_extension_path("/etc/motd", DdiKind::Rootfs));

    // Opaque directory checks (for trusted.overlay.opaque xattr on dirs).
    assert!(is_forbidden_extension_opaque_dir("/etc", DdiKind::Confext));
    assert!(is_forbidden_extension_opaque_dir("/etc/os", DdiKind::Confext));
    assert!(is_forbidden_extension_opaque_dir("/usr", DdiKind::Sysext));
    assert!(is_forbidden_extension_opaque_dir("/usr/lib", DdiKind::Sysext));
    assert!(!is_forbidden_extension_opaque_dir("/etc/conf.d", DdiKind::Confext));
    assert!(!is_forbidden_extension_opaque_dir("/usr/share/demo", DdiKind::Sysext));

    // Symlink checks: targeting protected paths, escaping roots, or replacing ancestors forbidden.
    for (link_path, target, class) in [
        ("/etc/alias", "/etc/os-release", DdiKind::Confext),
        ("/etc/alias", "os-release", DdiKind::Confext),
        ("/etc/sub/alias", "../passwd", DdiKind::Confext),
        ("/etc/sub/alias", "../../usr/lib/os-release", DdiKind::Confext),
        ("/etc/alias", "/etc/os/homed-keys/local.json", DdiKind::Confext),
        ("/etc/alias", "/var/evil", DdiKind::Confext),
        ("/etc/alias", "../../../etc/shadow", DdiKind::Confext),
        ("/etc/os", "/etc/fake-os", DdiKind::Confext),
        ("/usr/lib", "/usr/fake-lib", DdiKind::Sysext),
        ("/usr/lib/alias", "os-release", DdiKind::Sysext),
        ("/usr/bin/alias", "/etc/os-release", DdiKind::Sysext),
        // H8: symlinks resolving to `/` or protected ancestor directories (`/etc`, `/etc/os`, `/usr`, `/usr/lib`).
        ("/etc/root", "/", DdiKind::Confext),
        ("/etc/root", "..", DdiKind::Confext),
        ("/etc/root-etc", "/etc", DdiKind::Confext),
        ("/etc/sub/up", "..", DdiKind::Confext),
        ("/etc/os-alias", "/etc/os", DdiKind::Confext),
        ("/etc/sub/os-alias", "../os", DdiKind::Confext),
        ("/etc/out-and-back", "/var/../etc/ok", DdiKind::Confext),
        ("/usr/bin/root", "/", DdiKind::Sysext),
        ("/usr/bin/root", "../..", DdiKind::Sysext),
        ("/usr/bin/up", "..", DdiKind::Sysext),
        ("/usr/lib-alias", "/usr/lib", DdiKind::Sysext),
        ("/usr/bin/lib-alias", "../lib", DdiKind::Sysext),
        ("/usr/out-and-back", "/var/../usr/bin/x", DdiKind::Sysext),
        ("/etc/wh-link", "/etc/conf.d/.wh.foo", DdiKind::Confext),
    ] {
        assert!(
            is_forbidden_extension_symlink(link_path, target, class),
            "expected forbidden symlink {link_path} -> {target} ({class})"
        );
    }
    assert!(!is_forbidden_extension_symlink(
        "/etc/conf.d/cur",
        "v2.conf",
        DdiKind::Confext
    ));
    assert!(!is_forbidden_extension_symlink(
        "/usr/bin/tool",
        "../lib/tool/main",
        DdiKind::Sysext
    ));
    assert!(
        image(Kind::Confext, vec![link("/etc/x", "/etc/os-release")])
            .validate()
            .is_err()
    );
    assert!(
        image(Kind::Sysext, vec![link("/usr/lib/x", "os-release")])
            .validate()
            .is_err()
    );
    assert!(is_forbidden_extension_entry(
        "/etc/os",
        DdiKind::Confext,
        false,
        None,
        false
    ));
    assert!(is_forbidden_extension_entry(
        "/etc",
        DdiKind::Confext,
        true,
        None,
        true
    ));
    assert!(!is_forbidden_extension_entry(
        "/etc/conf.d",
        DdiKind::Confext,
        true,
        None,
        true
    ));

    // RootTemplate may still bake /etc/os-release, /etc/passwd, and /etc/os/homed-keys (not /etc/os-trust).
    let rt_img = image(Kind::RootTemplate, vec![]);
    assert!(rt_img.allows("/etc/os-release", false));
    assert!(rt_img.allows("/etc/passwd", false));
    assert!(rt_img.allows("/etc/os/homed-keys/host.json", false));
    assert!(!rt_img.allows("/etc/os-trust", false));

    // R2-H14: multi-hop symlink chain audit rejects physical escapes, protected targets, and loops.
    // 1. Shallower intermediate link allows relative `..` chain to escape `/etc` into `/var`.
    assert!(
        os_image::audit_extension_tree_symlinks(
            DdiKind::Confext,
            [
                ("/etc/a/b/c/l1", "/etc/x"),
                ("/etc/a/b/c/l2", "l1/../../var/evil"),
            ]
        )
        .is_err()
    );
    // 2. Intermediate link into `/etc/os/sub` + `..` reaches protected `/etc/os/homed-keys`.
    assert!(
        os_image::audit_extension_tree_symlinks(
            DdiKind::Confext,
            [
                ("/etc/l1", "/etc/os/sub"),
                ("/etc/l2", "/etc/l1/../homed-keys"),
            ]
        )
        .is_err()
    );
    assert!(
        os_image::audit_extension_tree_symlinks(
            DdiKind::Confext,
            [
                ("/etc/l1", "/etc/os/sub"),
                ("/etc/l2", "l1/../homed-keys/local.json"),
            ]
        )
        .is_err()
    );
    // 3. Intermediate link resolves to protected ancestor `/etc/os`.
    assert!(
        os_image::audit_extension_tree_symlinks(
            DdiKind::Confext,
            [("/etc/l1", "/etc/os/sub"), ("/etc/l2", "/etc/l1/..")]
        )
        .is_err()
    );
    // 4. Sysext multi-hop chain resolving to `/usr/lib/os-release`.
    assert!(
        os_image::audit_extension_tree_symlinks(
            DdiKind::Sysext,
            [
                ("/usr/a/l1", "/usr/lib/sub"),
                ("/usr/a/l2", "l1/../os-release"),
            ]
        )
        .is_err()
    );
    // 5. Symlink loop rejected via hop limit (> 40).
    assert!(
        os_image::audit_extension_tree_symlinks(
            DdiKind::Confext,
            [("/etc/a", "b"), ("/etc/b", "a")]
        )
        .is_err()
    );
    // 6. Image::validate also rejects multi-hop symlink escapes directly.
    assert!(
        image(
            Kind::Confext,
            vec![
                link("/etc/l1", "/etc/os/sub"),
                link("/etc/l2", "/etc/l1/../homed-keys"),
            ]
        )
        .validate()
        .is_err()
    );
    // 7. Legitimate multi-hop chain strictly within extension roots succeeds.
    os_image::audit_extension_tree_symlinks(
        DdiKind::Confext,
        [
            ("/etc/conf.d/cur", "next"),
            ("/etc/conf.d/next", "/etc/conf.d/v2.conf"),
        ],
    )
    .unwrap();
    os_image::audit_extension_tree_symlinks(
        DdiKind::Sysext,
        [
            ("/usr/bin/alias1", "alias2"),
            ("/usr/bin/alias2", "../lib/tool/main"),
        ],
    )
    .unwrap();
}

#[test]
fn phase4_trust_homed_keys_and_publisher_pin_verify_only() {
    // Empty homed_keys is omitted from serialized JSON and defaults empty on older bundles.
    let mut trust = Trust::default();
    let val = serde_json::to_value(&trust).unwrap();
    assert!(val.get("homed_keys").is_none());
    let roundtrip: Trust = serde_json::from_value(val).unwrap();
    assert!(roundtrip.homed_keys.is_empty());

    let fake_pk = vec![0x5Au8; ML_DSA_87_PUBLIC_KEY_LEN];
    let kid = trust.add_homed_key(&fake_pk).unwrap();
    trust.validate().unwrap();
    let raw = serde_json::to_vec(&trust).unwrap();
    let parsed = Trust::parse(&raw).unwrap();
    assert_eq!(parsed.homed_keys.len(), 1);
    assert!(parsed.homed_keys.contains_key(&kid));

    // Mismatched algorithm / key id in homed_keys fails Trust::validate().
    let mut bad_trust = trust.clone();
    bad_trust.homed_keys.get_mut(&kid).unwrap().alg = ALG_SLH_DSA_SHA2_256S.into();
    assert!(bad_trust.validate().is_err());

    // PublisherPin structure validation (strictly verify-only, works under --no-default-features).
    let pin = PublisherPin {
        key_id: "pubk:local-admin".into(),
        mldsa_87_pk_b64: b64url_encode(&vec![0x11u8; ML_DSA_87_PUBLIC_KEY_LEN]),
        slh_dsa_sha2_256s_pk_b64: b64url_encode(&[0x22u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]),
        scope: CatalogScope::Private,
        publisher: "admin-local".into(),
        revoked: false,
    };
    let pins_json = serde_json::to_vec(&vec![pin.clone()]).unwrap();
    assert_eq!(PublisherPin::parse_list(&pins_json).unwrap(), vec![pin.clone()]);

    // official_public is forbidden on PublisherPin (must use cold-root delegation).
    let mut bad_scope = pin.clone();
    bad_scope.scope = CatalogScope::OfficialPublic;
    assert!(bad_scope.validate_and_decode().is_err());

    // Bad base64 length rejected.
    let mut bad_len = pin;
    bad_len.slh_dsa_sha2_256s_pk_b64 = b64url_encode(&[0u8; 32]);
    assert!(bad_len.validate_and_decode().is_err());

    // vpick version characters (~ and ^) accepted inside valid_catalog_version (not leading).
    assert!(valid_catalog_version("1.0~rc1"));
    assert!(valid_catalog_version("1.0^git20261209"));
    assert!(!valid_catalog_version("~1.0"));
    assert!(!valid_catalog_version("^1.0"));
    assert!(!valid_catalog_version(".1.0"));
    assert!(!valid_catalog_version("1..0"));
}

#[cfg(feature = "signing")]
#[test]
fn phase4_verify_local_extension_manifest_v4_end_to_end() {
    let root_ml = [0x81u8; 32];
    let root_slh = test_slh_key(0x82);
    let del_ml = [0x83u8; 32];
    let del_slh = test_slh_key(0x84);
    let priv_ml = [0x85u8; 32];
    let priv_slh = test_slh_key(0x86);
    let alt_ml = [0x87u8; 32];
    let alt_slh = test_slh_key(0x88);

    let del_ml_pk = mldsa87_public_key_from_seed(&del_ml);
    let del_slh_pk = slh_dsa_public_key_from_secret(&del_slh).unwrap();
    let priv_ml_pk = mldsa87_public_key_from_seed(&priv_ml);
    let priv_slh_pk = slh_dsa_public_key_from_secret(&priv_slh).unwrap();
    let alt_ml_pk = mldsa87_public_key_from_seed(&alt_ml);
    let alt_slh_pk = slh_dsa_public_key_from_secret(&alt_slh).unwrap();

    let mut trust = Trust::default();
    trust
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml))
        .unwrap();
    trust
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh).unwrap())
        .unwrap();

    // 1. Private confext verified via PublisherPin (including vpick pre-release version `1.0~rc1`).
    let root_digest = digest(b"confext-cowpack-root");
    let priv_manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: "local-admin".into(),
        scope: CatalogScope::Private,
        kind: DdiKind::Confext,
        slug: "netcfg".into(),
        version: "1.0~rc1".into(),
        publisher_key_id: "pubk:local-1".into(),
        key_epoch: 1,
        root_digest_sha384: root_digest.clone(),
        encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
        oci_ref: None,
        volume_id: None,
        tenant: None,
        description: Some("Local network confext".into()),
        architecture: Some("wasm32".into()),
        size_bytes: Some(4096),
        created_at: Some(1_500),
        release_seq: None,
    };
    let priv_manifest_bytes = serde_json::to_vec(&priv_manifest).unwrap();
    let priv_sig = sign_catalog_ddi_v4(&priv_manifest_bytes, &priv_ml, &priv_slh).unwrap();
    let priv_sig_bytes = serde_json::to_vec(&priv_sig).unwrap();

    let priv_pin = PublisherPin {
        key_id: "pubk:local-1".into(),
        mldsa_87_pk_b64: b64url_encode(&priv_ml_pk),
        slh_dsa_sha2_256s_pk_b64: b64url_encode(&priv_slh_pk),
        scope: CatalogScope::Private,
        publisher: "local-admin".into(),
        revoked: false,
    };
    let (verified, dsa_kid, slh_kid) = verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Confext,
        "netcfg",
        &root_digest,
        &trust,
        None,
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .unwrap();
    assert_eq!(verified, priv_manifest);
    assert_eq!(dsa_kid, key_id_hex(ALG_ML_DSA_87, &priv_ml_pk));
    assert_eq!(slh_kid, key_id_hex(ALG_SLH_DSA_SHA2_256S, &priv_slh_pk));

    // Wrong kind, slug, root digest, or non-extension kind fail closed.
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Sysext,
        "netcfg",
        &root_digest,
        &trust,
        None,
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .is_err());
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Confext,
        "other",
        &root_digest,
        &trust,
        None,
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .is_err());
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Confext,
        "netcfg",
        &digest(b"tampered-root"),
        &trust,
        None,
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .is_err());
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Home,
        "netcfg",
        &root_digest,
        &trust,
        None,
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .is_err());

    // Revoked pin MUST reject even if duplicated alongside an unrevoked entry.
    let mut revoked_pin = priv_pin.clone();
    revoked_pin.revoked = true;
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Confext,
        "netcfg",
        &root_digest,
        &trust,
        None,
        &[priv_pin.clone(), revoked_pin],
        1_500,
    )
    .is_err());

    // Revocation inside Trust.revoked MUST also reject pinned private extensions.
    let mut trust_revoked = trust.clone();
    trust_revoked.revoked.insert(dsa_kid);
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Confext,
        "netcfg",
        &root_digest,
        &trust_revoked,
        None,
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .is_err());

    // Never mix ML-DSA key from pin A with SLH-DSA key from pin B.
    let split_a = PublisherPin {
        key_id: "pubk:local-1".into(),
        mldsa_87_pk_b64: b64url_encode(&priv_ml_pk),
        slh_dsa_sha2_256s_pk_b64: b64url_encode(&alt_slh_pk),
        scope: CatalogScope::Private,
        publisher: "local-admin".into(),
        revoked: false,
    };
    let split_b = PublisherPin {
        key_id: "pubk:local-1".into(),
        mldsa_87_pk_b64: b64url_encode(&alt_ml_pk),
        slh_dsa_sha2_256s_pk_b64: b64url_encode(&priv_slh_pk),
        scope: CatalogScope::Private,
        publisher: "local-admin".into(),
        revoked: false,
    };
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Confext,
        "netcfg",
        &root_digest,
        &trust,
        None,
        &[split_a, split_b],
        1_500,
    )
    .is_err());

    // Legacy single-signature payload rejected.
    let legacy_sig = serde_json::to_vec(&priv_sig.mldsa).unwrap();
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &legacy_sig,
        DdiKind::Confext,
        "netcfg",
        &root_digest,
        &trust,
        None,
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .is_err());

    // 2. OfficialPublic sysext verified via sibling AND embedded ColdRootDelegationV4.
    let delegation = ColdRootDelegationV4 {
        version: DELEGATION_VERSION,
        delegation_id: "del-ext-1".into(),
        scope: "official_public".into(),
        publisher: "root".into(),
        publisher_key_id: "pubk:root-ext".into(),
        key_epoch: 1,
        ml_dsa_87_pk_b64: b64url_encode(&del_ml_pk),
        dsa_kid_hex: key_id_hex(ALG_ML_DSA_87, &del_ml_pk),
        slh_dsa_sha2_256s_pk_b64: b64url_encode(&del_slh_pk),
        slh_kid_hex: key_id_hex(ALG_SLH_DSA_SHA2_256S, &del_slh_pk),
        not_before: 1_000,
        expires_at: 2_000,
        revocation_seq: 1,
    };
    let signed_del = sign_cold_root_delegation_v4(delegation, &root_ml, &root_slh).unwrap();
    let del_bytes = serde_json::to_vec(&signed_del).unwrap();

    // Private manifest must reject unexpected delegation_json.
    assert!(verify_local_extension_manifest_v4(
        &priv_manifest_bytes,
        &priv_sig_bytes,
        DdiKind::Confext,
        "netcfg",
        &root_digest,
        &trust,
        Some(&del_bytes),
        std::slice::from_ref(&priv_pin),
        1_500,
    )
    .is_err());

    let off_root = digest(b"sysext-official-root");
    let off_manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: "root".into(),
        scope: CatalogScope::OfficialPublic,
        kind: DdiKind::Sysext,
        slug: "devtools".into(),
        version: "2.0^git1".into(),
        publisher_key_id: "pubk:root-ext".into(),
        key_epoch: 1,
        root_digest_sha384: off_root.clone(),
        encryption_mode: Some(ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
        oci_ref: None,
        volume_id: None,
        tenant: None,
        description: None,
        architecture: Some("wasm32".into()),
        size_bytes: None,
        created_at: None,
        release_seq: None,
    };
    let off_manifest_bytes = serde_json::to_vec(&off_manifest).unwrap();
    let off_sig = sign_catalog_ddi_v4(&off_manifest_bytes, &del_ml, &del_slh).unwrap();
    let off_sig_bytes = serde_json::to_vec(&off_sig).unwrap();

    // Sibling delegation succeeds inside window, fails after expiry.
    verify_local_extension_manifest_v4(
        &off_manifest_bytes,
        &off_sig_bytes,
        DdiKind::Sysext,
        "devtools",
        &off_root,
        &trust,
        Some(&del_bytes),
        &[],
        1_500,
    )
    .unwrap();
    assert!(verify_local_extension_manifest_v4(
        &off_manifest_bytes,
        &off_sig_bytes,
        DdiKind::Sysext,
        "devtools",
        &off_root,
        &trust,
        Some(&del_bytes),
        &[],
        2_000,
    )
    .is_err());

    // Embedded delegation succeeds without sibling file.
    let mut trust_embedded = trust;
    trust_embedded.delegations.push(signed_del);
    verify_local_extension_manifest_v4(
        &off_manifest_bytes,
        &off_sig_bytes,
        DdiKind::Sysext,
        "devtools",
        &off_root,
        &trust_embedded,
        None,
        &[],
        1_500,
    )
    .unwrap();
}

#[cfg(feature = "signing")]
#[test]
fn catalog_ddi_manifest_release_seq_is_cryptographically_bound_and_enforced() {
    let ml_seed = [0x91u8; 32];
    let slh_sk = test_slh_key(0x92);
    let ml_pk = mldsa87_public_key_from_seed(&ml_seed);
    let slh_pk = slh_dsa_public_key_from_secret(&slh_sk).unwrap();

    let manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: "org:acme".into(),
        scope: CatalogScope::Org,
        kind: DdiKind::Sysext,
        slug: "devtools".into(),
        version: "5.0.0".into(),
        publisher_key_id: "pubk:acme-rel".into(),
        key_epoch: 1,
        root_digest_sha384: digest(b"devtools-v5-root"),
        encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
        oci_ref: None,
        volume_id: None,
        tenant: Some("acme".into()),
        description: None,
        architecture: Some("wasm32".into()),
        size_bytes: Some(8192),
        created_at: Some(1_796_000_000),
        release_seq: Some(12),
    };
    let raw = serde_json::to_vec(&manifest).unwrap();
    let sig = sign_catalog_ddi_v4(&raw, &ml_seed, &slh_sk).unwrap();

    let (verified, _, _) = verify_catalog_ddi_v4(&raw, &sig, &ml_pk, &slh_pk).unwrap();
    assert_eq!(verified.release_seq, Some(12));

    let trust = Trust {
        min_release_seq: 10,
        ..Default::default()
    };
    trust.check_catalog_release_seq(&verified, 12).unwrap();
    assert!(trust.check_catalog_release_seq(&verified, 13).is_err());

    // Tampering with release_seq after signing MUST invalidate the dual v4 signature.
    let mut tampered = manifest;
    tampered.release_seq = Some(99);
    let tampered_raw = serde_json::to_vec(&tampered).unwrap();
    assert!(verify_catalog_ddi_v4(&tampered_raw, &sig, &ml_pk, &slh_pk).is_err());
}
