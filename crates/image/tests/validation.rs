use os_image::*;
use sha2::{Digest, Sha384};
use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::collections::BTreeMap;

/// Deterministic SHA-384 counter DRBG for repeatable test-only SLH-DSA key generation through the
/// exact public `SigningKey::new(&mut rng) -> to_bytes() -> try_from(&[u8; 128])` path.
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
        let mut h = Sha384::new();
        h.update(b"os-image-test-drbg-v1");
        h.update(self.seed);
        h.update(self.counter.to_be_bytes());
        self.counter += 1;
        self.buf.copy_from_slice(&h.finalize());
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
fn release_v3() -> Release {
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
fn signed_mldsa(bytes: &[u8], domain: &str, seed: &[u8; 32]) -> Vec<u8> {
    serde_json::to_vec(&sign_mldsa87(domain, bytes, seed).unwrap()).unwrap()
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
        ("version", serde_json::json!(4)),
        ("features", serde_json::json!(["unknown"])),
    ] {
        let mut v = v.clone();
        v[field] = value;
        assert!(Image::parse(&serde_json::to_vec(&v).unwrap()).is_err());
    }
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
fn mldsa87_signature_binds_exact_bytes_v3_domain_key_id_and_revocation() {
    let seed = [42u8; 32];
    let pk = mldsa87_public_key_from_seed(&seed);
    let mut trust = Trust::default();
    let id = trust.add_release_key(&pk).unwrap();
    assert_eq!(id.len(), 96);
    assert_eq!(id, key_id_hex(ALG_ML_DSA_87, &pk));

    let bytes = serde_json::to_vec(&base()).unwrap();
    for domain in [
        SIGNING_DOMAIN_RELEASE_V3,
        SIGNING_DOMAIN_IMAGE_V3,
        SIGNING_DOMAIN_OCI_ARTIFACT_V3,
        SIGNING_DOMAIN_KERNEL_V3,
    ] {
        let sig = signed_mldsa(&bytes, domain, &seed);
        assert_eq!(trust.verify(domain, &bytes, &sig).unwrap(), id);
    }

    let img_sig = signed_mldsa(&bytes, SIGNING_DOMAIN_IMAGE_V3, &seed);

    // v1/v2 domains and rotation domain MUST be rejected by single-sig verify.
    for bad_dom in [
        "os.image.v1",
        "os.image.v2",
        "os.release.v1",
        "os.release.v2",
        "os.oci.artifact.v1",
        SIGNING_DOMAIN_TRUST_ROTATION_V3,
    ] {
        assert!(trust.verify(bad_dom, &bytes, &img_sig).is_err());
    }

    // Wrong v3 domain rejected (explicit FIPS 204 ctx binding).
    assert!(
        trust
            .verify(SIGNING_DOMAIN_RELEASE_V3, &bytes, &img_sig)
            .is_err()
    );
    assert!(
        trust
            .verify(SIGNING_DOMAIN_KERNEL_V3, &bytes, &img_sig)
            .is_err()
    );

    // Empty-context ML-DSA-87 signature MUST NOT verify under v3 domain.
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(seed));
    let empty_ctx = sk
        .expanded_key()
        .sign_deterministic(&bytes, b"")
        .unwrap()
        .encode();
    let empty_detached = serde_json::to_vec(&Detached {
        format: "os.signature".into(),
        version: SIGNATURE_VERSION,
        alg: ALG_ML_DSA_87.into(),
        key: id.clone(),
        signature: b64url_encode(empty_ctx.as_slice()),
    })
    .unwrap();
    assert!(
        trust
            .verify(SIGNING_DOMAIN_IMAGE_V3, &bytes, &empty_detached)
            .is_err()
    );

    // Raw-byte tampering (even a single trailing space) rejected.
    let mut changed = bytes.clone();
    changed.push(b' ');
    assert!(
        trust
            .verify(SIGNING_DOMAIN_IMAGE_V3, &changed, &img_sig)
            .is_err()
    );

    // Untrusted empty trust bundle rejected.
    assert!(
        Trust::default()
            .verify(SIGNING_DOMAIN_IMAGE_V3, &bytes, &img_sig)
            .is_err()
    );

    // Key ID mismatch in Trust rejected by both validate() and verify().
    let mut bad_key_id_trust = Trust::default();
    bad_key_id_trust.release_keys.insert(
        "a".repeat(96),
        TrustKeyEntry {
            alg: ALG_ML_DSA_87.into(),
            public_key: b64url_encode(&pk),
        },
    );
    assert!(bad_key_id_trust.validate().is_err());
    assert!(
        bad_key_id_trust
            .verify(SIGNING_DOMAIN_IMAGE_V3, &bytes, &img_sig)
            .is_err()
    );

    // Mismatched alg in detached signature rejected.
    let mut bad_alg: Detached = parse(&img_sig).unwrap();
    bad_alg.alg = ALG_SLH_DSA_SHA2_256S.into();
    assert!(
        trust
            .verify(
                SIGNING_DOMAIN_IMAGE_V3,
                &bytes,
                &serde_json::to_vec(&bad_alg).unwrap()
            )
            .is_err()
    );

    // Revocation wins immediately.
    trust.revoked.insert(id);
    assert!(
        trust
            .verify(SIGNING_DOMAIN_IMAGE_V3, &bytes, &img_sig)
            .is_err()
    );
}

#[test]
fn dual_signed_trust_rotation_enforces_both_roots_monotonicity_and_raw_bytes() {
    let root_ml_1 = [0x11u8; 32];
    let root_slh_1 = test_slh_key(0x21);
    let rel_1 = [0x31u8; 32];

    let root_ml_2 = [0x12u8; 32];
    let root_slh_2 = test_slh_key(0x22);
    let rel_2 = [0x32u8; 32];

    // Epoch 1 trust bundle.
    let mut trust1 = Trust {
        epoch: 1,
        min_release_seq: 1,
        ..Trust::default()
    };
    let root_ml_1_id = trust1
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml_1))
        .unwrap();
    let root_slh_1_id = trust1
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh_1).unwrap())
        .unwrap();
    let rel_1_id = trust1
        .add_release_key(&mldsa87_public_key_from_seed(&rel_1))
        .unwrap();
    // Preserve custom pretty formatting to verify exact raw-byte hashing across chained rotations!
    let raw_t1 = serde_json::to_vec_pretty(&trust1).unwrap();

    // Epoch 2 trust bundle: revokes rel_1, adds rel_2 + root_2 keys, bumps min_release_seq = 5.
    let mut trust2 = trust1.clone();
    trust2.epoch = 2;
    trust2.min_release_seq = 5;
    trust2.revoked.insert(rel_1_id.clone());
    trust2
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml_2))
        .unwrap();
    trust2
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh_2).unwrap())
        .unwrap();
    let rel_2_id = trust2
        .add_release_key(&mldsa87_public_key_from_seed(&rel_2))
        .unwrap();
    let raw_t2 = serde_json::to_vec(&trust2).unwrap();

    // Valid dual-signed epoch 1 -> epoch 2 rotation.
    let (rot_1_2, sig_1_2) =
        sign_trust_rotation(&raw_t1, &raw_t2, &root_ml_1, &root_slh_1).unwrap();
    let (verified_raw_t2, verified_t2) = Trust::verify_rotation(&raw_t1, &rot_1_2, &sig_1_2).unwrap();
    assert_eq!(verified_raw_t2, raw_t2);
    assert_eq!(verified_t2, trust2);
    // After rotation, rel_1 is revoked and rel_2 verifies cleanly.
    assert!(
        verified_t2
            .verify(
                SIGNING_DOMAIN_IMAGE_V3,
                b"{}",
                &signed_mldsa(b"{}", SIGNING_DOMAIN_IMAGE_V3, &rel_1)
            )
            .is_err()
    );
    assert_eq!(
        verified_t2
            .verify(
                SIGNING_DOMAIN_IMAGE_V3,
                b"{}",
                &signed_mldsa(b"{}", SIGNING_DOMAIN_IMAGE_V3, &rel_2)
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
    let mut ml_bytes = b64url_decode_exact(&bad_ml_sigs.mldsa.signature, ML_DSA_87_SIGNATURE_LEN).unwrap();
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
        sign_mldsa87(SIGNING_DOMAIN_TRUST_ROTATION_V3, &rot_1_2, &rel_1).unwrap();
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
    let sign_unchecked = |cur_raw: &[u8], rot: &TrustRotation| -> (Vec<u8>, Vec<u8>) {
        let _ = cur_raw;
        let rot_raw = serde_json::to_vec(rot).unwrap();
        let sigs = RotationSignatures {
            format: "os.rotation-signatures".into(),
            version: ROTATION_VERSION,
            mldsa: sign_mldsa87(SIGNING_DOMAIN_TRUST_ROTATION_V3, &rot_raw, &root_ml_2).unwrap(),
            slh: sign_slh_dsa(SIGNING_DOMAIN_TRUST_ROTATION_V3, &rot_raw, &root_slh_2).unwrap(),
        };
        (rot_raw, serde_json::to_vec(&sigs).unwrap())
    };

    // 6. Epoch rollback / skip rejected (epoch 2 -> 2 or epoch 2 -> 4).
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
        };
        let (r, s) = sign_unchecked(&raw_t2, &rot);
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
        };
        let (r, s) = sign_unchecked(&raw_t2, &rot);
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
        };
        let (r, s) = sign_unchecked(&raw_t2, &rot);
        assert!(Trust::verify_rotation(&raw_t2, &r, &s).is_err());
    }

    // 9. Duplicate JSON keys inside trust_b64 payload rejected via strict::parse!
    {
        let dup_json = format!(
            r#"{{"format":"os.trust","version":3,"epoch":3,"epoch":3,"min_release_seq":5,"root_mldsa_keys":{{}},"root_slh_keys":{{}},"release_keys":{{}},"revoked":["{rel_1_id}"]}}"#
        );
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 3,
            previous_trust_sha384: sha384_hex(&raw_t2),
            trust_b64: b64url_encode(dup_json.as_bytes()),
        };
        let (r, s) = sign_unchecked(&raw_t2, &rot);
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

#[test]
fn release_v3_compatibility_and_loader_binding_fail_closed() {
    let mut r = release_v3();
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

    // v1 and v2 release manifests are refused.
    for bad_ver in [1u32, 2, 4] {
        r.version = bad_ver;
        assert!(r.validate().is_err());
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
    r = release_v3();
    r.loader.pqc_verify_sha384 = digest(b"wrong-pqc");
    assert!(r.verify_boot_loader(&boot_image()).is_err());

    // Boot image missing pqc-verify assets fails verify_boot_loader.
    r = release_v3();
    let mut missing_pqc = boot_image();
    missing_pqc.entries.retain(|e| e.path != "/pqc_verify_bg.wasm");
    assert!(r.verify_boot_loader(&missing_pqc).is_err());

    // Optional monotonic release_seq parses and omits cleanly when None.
    r = release_v3();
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

#[test]
fn trust_check_release_seq_enforces_signed_floor_and_provenance_consistency() {
    let rel_seed = [0x61u8; 32];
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
        .add_root_mldsa_key(&mldsa87_public_key_from_seed(&root_ml))
        .unwrap();
    trust_ep1
        .add_root_slh_key(&slh_dsa_public_key_from_secret(&root_slh).unwrap())
        .unwrap();

    // Floor 0 allows unsequenced and sequenced releases, but still rejects malformed/conflicting provenance seq.
    let mut r_unseq = release_v3();
    assert!(trust_ep1.check_release_seq(&r_unseq).is_ok());
    r_unseq.provenance.insert("release_seq".into(), "7".into());
    assert_eq!(r_unseq.effective_release_seq().unwrap(), Some(7));
    assert!(trust_ep1.check_release_seq(&r_unseq).is_ok());

    for bad in ["", "-1", "+1", " 1", "1a", "99999999999999999999999999"] {
        let mut r_bad = release_v3();
        r_bad.provenance.insert("release_seq".into(), bad.into());
        assert!(trust_ep1.check_release_seq(&r_bad).is_err(), "accepted {bad:?}");
        assert!(r_bad.validate().is_err(), "validate accepted {bad:?}");
    }

    let mut r_conflict = release_v3();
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
    let mut r_seq1 = release_v3();
    r_seq1.release_seq = Some(1);
    let r_seq1_bytes = serde_json::to_vec(&r_seq1).unwrap();
    let r_seq1_sig = signed_mldsa(&r_seq1_bytes, SIGNING_DOMAIN_RELEASE_V3, &rel_seed);

    let mut trust_floor1 = trust_ep1.clone();
    trust_floor1.min_release_seq = 1;
    let raw_t1 = serde_json::to_vec(&trust_floor1).unwrap();

    // Under floor 1: seq=1 verifies, unsequenced fails.
    assert!(
        trust_floor1
            .verify(SIGNING_DOMAIN_RELEASE_V3, &r_seq1_bytes, &r_seq1_sig)
            .is_ok()
    );
    assert!(trust_floor1.check_release_seq(&r_seq1).is_ok());
    assert!(trust_floor1.check_release_seq(&release_v3()).is_err());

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
            .verify(SIGNING_DOMAIN_RELEASE_V3, &r_seq1_bytes, &r_seq1_sig)
            .is_ok()
    );
    assert!(verified_t2.check_release_seq(&r_seq1).is_err());
    assert!(verified_t2.check_release_seq(&release_v3()).is_err());

    let mut r_seq2 = release_v3();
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
fn release_kernel_descriptor_sha384_and_binding_fail_closed() {
    let mut r = release_v3();
    let kernel_raw = b"{\"kind\":\"os.wasm.kernel\",\"sha384\":\"...\"}";
    r.kernel_descriptor_sha384 = digest(kernel_raw);
    assert!(r.validate().is_ok());
    assert!(
        r.verify_kernel_descriptor_binding(
            kernel_raw,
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
            kernel_raw,
            &digest(b"wrong-kernel-wasm"),
            Some(&r.initramfs)
        )
        .is_err()
    );
    assert!(
        r.verify_kernel_descriptor_binding(
            kernel_raw,
            &r.loader.client_kernel_sha384,
            Some(&digest(b"wrong-initramfs"))
        )
        .is_err()
    );
    assert!(
        r.verify_kernel_descriptor_binding(kernel_raw, &r.loader.client_kernel_sha384, None)
            .is_err()
    );
}

#[test]
fn release_initramfs_descriptor_sha384_and_binding_fail_closed() {
    let mut r = release_v3();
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
