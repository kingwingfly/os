use os_image::*;
#[cfg(feature = "signing")]
use sha2::{Digest, Sha384};
#[cfg(feature = "signing")]
use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read};
#[cfg(feature = "signing")]
use std::sync::OnceLock;

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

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
        h.update(b"os-image-adversarial-drbg-v1");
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
struct SigningFixtures {
    root1_ml: [u8; ML_DSA_87_SEED_LEN],
    root1_slh: [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
    root1_ml_pk: Vec<u8>,
    root1_slh_pk: Vec<u8>,
    root2_ml: [u8; ML_DSA_87_SEED_LEN],
    root2_slh: [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
    root2_ml_pk: Vec<u8>,
    root2_slh_pk: Vec<u8>,
    del_ml: [u8; ML_DSA_87_SEED_LEN],
    del_slh: [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
    del_ml_pk: Vec<u8>,
    del_slh_pk: Vec<u8>,
    org_ml_pk: Vec<u8>,
    org_slh_pk: Vec<u8>,
    alt_ml_pk: Vec<u8>,
    alt_slh_pk: Vec<u8>,
    org_manifest: CatalogDdiManifestV4,
    org_manifest_bytes: Vec<u8>,
    org_sig: DualSignatureV4,
    org_root_digest: String,
}

#[cfg(feature = "signing")]
fn fixtures() -> &'static SigningFixtures {
    static FIXTURES: OnceLock<SigningFixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let mk_slh = |tag: u8| {
            let mut rng = TestDrbg::new([tag; 32]);
            slh_dsa_keygen(&mut rng)
        };
        let root1_ml = [0x11u8; ML_DSA_87_SEED_LEN];
        let root1_slh = mk_slh(0x12);
        let root2_ml = [0x21u8; ML_DSA_87_SEED_LEN];
        let root2_slh = mk_slh(0x22);
        let del_ml = [0x31u8; ML_DSA_87_SEED_LEN];
        let del_slh = mk_slh(0x32);
        let org_ml = [0x41u8; ML_DSA_87_SEED_LEN];
        let org_slh = mk_slh(0x42);
        let alt_ml = [0x51u8; ML_DSA_87_SEED_LEN];

        let root2_slh_pk = slh_dsa_public_key_from_secret(&root2_slh).unwrap();
        let org_root_digest = digest(b"root-digest-a");
        let org_manifest = sample_catalog_manifest(
            "acme",
            CatalogScope::Org,
            DdiKind::Sysext,
            "devtool",
            "1.0.0",
            "pubk:alpha",
            1,
            &org_root_digest,
        );
        let org_manifest_bytes = serde_json::to_vec(&org_manifest).unwrap();
        let org_sig = sign_catalog_ddi_v4(&org_manifest_bytes, &org_ml, &org_slh).unwrap();

        SigningFixtures {
            root1_ml_pk: mldsa87_public_key_from_seed(&root1_ml),
            root1_slh_pk: slh_dsa_public_key_from_secret(&root1_slh).unwrap(),
            root2_ml_pk: mldsa87_public_key_from_seed(&root2_ml),
            alt_slh_pk: root2_slh_pk.clone(),
            root2_slh_pk,
            del_ml_pk: mldsa87_public_key_from_seed(&del_ml),
            del_slh_pk: slh_dsa_public_key_from_secret(&del_slh).unwrap(),
            org_ml_pk: mldsa87_public_key_from_seed(&org_ml),
            org_slh_pk: slh_dsa_public_key_from_secret(&org_slh).unwrap(),
            alt_ml_pk: mldsa87_public_key_from_seed(&alt_ml),
            root1_ml,
            root1_slh,
            root2_ml,
            root2_slh,
            del_ml,
            del_slh,
            org_manifest,
            org_manifest_bytes,
            org_sig,
            org_root_digest,
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn sample_catalog_manifest(
    publisher: &str,
    scope: CatalogScope,
    kind: DdiKind,
    slug: &str,
    version: &str,
    publisher_key_id: &str,
    key_epoch: u32,
    root_digest_sha384: &str,
) -> CatalogDdiManifestV4 {
    CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: publisher.to_string(),
        scope,
        kind,
        slug: slug.to_string(),
        version: version.to_string(),
        publisher_key_id: publisher_key_id.to_string(),
        key_epoch,
        root_digest_sha384: root_digest_sha384.to_string(),
        encryption_mode: Some(if scope == CatalogScope::OfficialPublic {
            ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.to_string()
        } else {
            ENCRYPTION_MODE_ENCRYPTED.to_string()
        }),
        oci_ref: None,
        volume_id: None,
        tenant: None,
        description: Some("adversarial test manifest".to_string()),
        architecture: Some("wasm32".to_string()),
        size_bytes: Some(4096),
        created_at: Some(1_700_000_000),
        release_seq: Some(1),
    }
}

fn dummy_signed_delegation(delegation_id: &str, tag: u8) -> SignedColdRootDelegationV4 {
    let mldsa_pk = vec![tag; ML_DSA_87_PUBLIC_KEY_LEN];
    let slh_pk = vec![tag.wrapping_add(1); SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
    let dsa_kid_hex = key_id_hex(ALG_ML_DSA_87, &mldsa_pk);
    let slh_kid_hex = key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_pk);
    let root_dsa_kid = key_id_hex(ALG_ML_DSA_87, &[0xAAu8; ML_DSA_87_PUBLIC_KEY_LEN]);
    let root_slh_kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &[0xBBu8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN]);
    SignedColdRootDelegationV4 {
        delegation: ColdRootDelegationV4 {
            version: DELEGATION_VERSION,
            delegation_id: delegation_id.to_string(),
            scope: "official_public".to_string(),
            publisher: OFFICIAL_PUBLISHER.to_string(),
            publisher_key_id: "pubk:root-1".to_string(),
            key_epoch: 1,
            ml_dsa_87_pk_b64: b64url_encode(&mldsa_pk),
            dsa_kid_hex,
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&slh_pk),
            slh_kid_hex,
            not_before: 100,
            expires_at: 200,
            revocation_seq: 1,
        },
        signature: DualSignatureV4 {
            version: SIGNATURE_VERSION,
            domain: SIGNING_DOMAIN_DELEGATION_V4.to_string(),
            mldsa: Detached {
                format: "os.signature".to_string(),
                version: SIGNATURE_VERSION,
                alg: ALG_ML_DSA_87.to_string(),
                key: root_dsa_kid,
                signature: b64url_encode(&vec![0x11u8; ML_DSA_87_SIGNATURE_LEN]),
            },
            slh: Detached {
                format: "os.signature".to_string(),
                version: SIGNATURE_VERSION,
                alg: ALG_SLH_DSA_SHA2_256S.to_string(),
                key: root_slh_kid,
                signature: b64url_encode(&vec![0x22u8; SLH_DSA_SHA2_256S_SIGNATURE_LEN]),
            },
        },
    }
}

fn rand_slug(rng: &mut SplitMix64, min_len: usize, max_len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let len = min_len + rng.gen_range(max_len - min_len + 1);
    let mut s = String::with_capacity(len);
    for i in 0..len {
        if i > 0 && i + 1 < len && rng.gen_range(6) == 0 {
            s.push('-');
        } else {
            s.push(CHARS[rng.gen_range(CHARS.len())] as char);
        }
    }
    s
}

fn rand_version(rng: &mut SplitMix64) -> String {
    const TAIL: &[u8] = b"0123456789abcdef._+-~^";
    let len = 1 + rng.gen_range(14);
    let mut s = String::with_capacity(len);
    s.push((b'0' + (rng.gen_range(10) as u8)) as char);
    for _ in 1..len {
        let ch = TAIL[rng.gen_range(TAIL.len())] as char;
        if ch == '.' && s.ends_with('.') {
            s.push('0');
        } else {
            s.push(ch);
        }
    }
    s
}

// ===========================================================================
// Suite 1: Transcript Canonicalization, Injectivity, Strict JSON & Base64url
// ===========================================================================

#[test]
fn v4_transcript_canonicalization_injectivity_and_strict_json_fuzz() {
    let mut rng = SplitMix64::new(0x494d_4147_455f_0001);
    let d1 = digest(b"root-digest-a");
    let d2 = digest(b"root-digest-b");

    // 1. Cross-crate version validator parity with os_abi::boot::valid_vpick_version.
    for bad in [
        "",
        "-1.0",
        "+1.0",
        "_1.0",
        ".1.0",
        "~1.0",
        "^1.0",
        "1..0",
        "1.0/2",
        "1.0 2",
        "1.0\0",
        &"1".repeat(129),
    ] {
        assert!(
            !valid_catalog_version(bad),
            "valid_catalog_version must reject {bad:?}"
        );
    }
    assert!(valid_catalog_version("1.0~rc1+git2^patch3_4"));
    assert!(valid_catalog_version(&"1".repeat(128)));

    // 2. Adversarial boundary-transfer pairs on catalog_ddi_v4_transcript.
    let base_m = sample_catalog_manifest(
        "acme",
        CatalogScope::Org,
        DdiKind::Sysext,
        "devtool",
        "1.0.0",
        "pubk:alpha",
        1,
        &d1,
    );
    let base_json = serde_json::to_vec(&base_m).unwrap();
    let base_t = catalog_ddi_v4_transcript(&base_m, &base_json).unwrap();

    // Moving suffix between publisher & publisher_key_id.
    let mut m_pub_shift = base_m.clone();
    m_pub_shift.publisher = "ac".into();
    m_pub_shift.publisher_key_id = "mepubs:alpha".into();
    let t_shift =
        catalog_ddi_v4_transcript(&m_pub_shift, &serde_json::to_vec(&m_pub_shift).unwrap())
            .unwrap();
    assert_ne!(base_t, t_shift);

    // Moving suffix between slug & version.
    let mut m_slug_shift = base_m.clone();
    m_slug_shift.slug = "dev".into();
    m_slug_shift.version = "tool1.0.0".into();
    let t_slug =
        catalog_ddi_v4_transcript(&m_slug_shift, &serde_json::to_vec(&m_slug_shift).unwrap())
            .unwrap();
    assert_ne!(base_t, t_slug);

    // Toggling key_epoch endianness (1 vs 1u32.swap_bytes()).
    let mut m_epoch = base_m.clone();
    m_epoch.key_epoch = 1u32.swap_bytes();
    assert_ne!(
        base_t,
        catalog_ddi_v4_transcript(&m_epoch, &serde_json::to_vec(&m_epoch).unwrap()).unwrap()
    );

    // Swapping scope / kind.
    let mut m_scope = base_m.clone();
    m_scope.scope = CatalogScope::Private;
    assert_ne!(
        base_t,
        catalog_ddi_v4_transcript(&m_scope, &serde_json::to_vec(&m_scope).unwrap()).unwrap()
    );
    let mut m_kind = base_m.clone();
    m_kind.kind = DdiKind::Confext;
    assert_ne!(
        base_t,
        catalog_ddi_v4_transcript(&m_kind, &serde_json::to_vec(&m_kind).unwrap()).unwrap()
    );

    // Exact-byte sensitivity: reordered JSON keys, Unicode escape \u0061 for 'a', trailing \n.
    let reordered_json = format!(
        r#"{{"version":"1.0.0","slug":"devtool","kind":"sysext","scope":"org","publisher":"acme","schema_version":4,"publisher_key_id":"pubk:alpha","key_epoch":1,"root_digest_sha384":"{d1}","encryption_mode":"encrypted","description":"adversarial test manifest","architecture":"wasm32","size_bytes":4096,"created_at":1700000000,"release_seq":1}}"#
    );
    let parsed_reordered = CatalogDdiManifestV4::parse(reordered_json.as_bytes()).unwrap();
    assert_eq!(parsed_reordered, base_m);
    assert_ne!(
        base_t,
        catalog_ddi_v4_transcript(&parsed_reordered, reordered_json.as_bytes()).unwrap()
    );

    let escaped_json = String::from_utf8(base_json.clone())
        .unwrap()
        .replacen("\"acme\"", "\"\\u0061cme\"", 1);
    let parsed_escaped = CatalogDdiManifestV4::parse(escaped_json.as_bytes()).unwrap();
    assert_eq!(parsed_escaped, base_m);
    assert_ne!(
        base_t,
        catalog_ddi_v4_transcript(&parsed_escaped, escaped_json.as_bytes()).unwrap()
    );

    let mut newline_json = base_json.clone();
    newline_json.push(b'\n');
    let parsed_nl = CatalogDdiManifestV4::parse(&newline_json).unwrap();
    assert_eq!(parsed_nl, base_m);
    assert_ne!(
        base_t,
        catalog_ddi_v4_transcript(&parsed_nl, &newline_json).unwrap()
    );

    // Under `signing`, verify a cached DualSignatureV4 rejects reordered / escaped / trailing-\n JSON!
    #[cfg(feature = "signing")]
    {
        let fx = fixtures();
        assert_eq!(fx.org_manifest_bytes, base_json);
        verify_catalog_ddi_v4(&base_json, &fx.org_sig, &fx.org_ml_pk, &fx.org_slh_pk).unwrap();
        assert!(verify_catalog_ddi_v4(
            reordered_json.as_bytes(),
            &fx.org_sig,
            &fx.org_ml_pk,
            &fx.org_slh_pk
        )
        .is_err());
        assert!(verify_catalog_ddi_v4(
            escaped_json.as_bytes(),
            &fx.org_sig,
            &fx.org_ml_pk,
            &fx.org_slh_pk
        )
        .is_err());
        assert!(
            verify_catalog_ddi_v4(&newline_json, &fx.org_sig, &fx.org_ml_pk, &fx.org_slh_pk)
                .is_err()
        );
    }

    // 3. 250-pair PRNG injectivity loop on catalog_ddi_v4_transcript.
    let scopes = [
        CatalogScope::OfficialPublic,
        CatalogScope::Org,
        CatalogScope::Private,
    ];
    let kinds = [DdiKind::Sysext, DdiKind::Confext, DdiKind::Rootfs];
    for pair_idx in 0..250 {
        let sc1 = scopes[rng.gen_range(scopes.len())];
        let pub1 = if sc1 == CatalogScope::OfficialPublic {
            OFFICIAL_PUBLISHER.to_string()
        } else {
            rand_slug(&mut rng, 2, 10)
        };
        let k1 = kinds[rng.gen_range(kinds.len())];
        let slug1 = rand_slug(&mut rng, 2, 10);
        let ver1 = rand_version(&mut rng);
        let pkid1 = format!("pubk:{}", rand_slug(&mut rng, 2, 8));
        let ep1 = 1 + (rng.next_u64() as u32 % 1000);
        let dig1 = if pair_idx % 2 == 0 { &d1 } else { &d2 };
        let m1 = sample_catalog_manifest(&pub1, sc1, k1, &slug1, &ver1, &pkid1, ep1, dig1);
        let j1 = serde_json::to_vec(&m1).unwrap();

        let mut m2 = m1.clone();
        match pair_idx % 7 {
            0 => m2.slug = format!("{}z", m2.slug),
            1 => m2.version = format!("{}9", m2.version),
            2 => m2.publisher_key_id = format!("{}-alt", m2.publisher_key_id),
            3 => m2.key_epoch = m2.key_epoch.wrapping_add(1).max(1),
            4 => m2.root_digest_sha384 = if dig1 == &d1 { d2.clone() } else { d1.clone() },
            5 => {
                m2.kind = match m2.kind {
                    DdiKind::Sysext => DdiKind::Confext,
                    _ => DdiKind::Sysext,
                }
            }
            _ => {
                m2.description = Some(format!("mut-{pair_idx}"));
            }
        }
        let j2 = serde_json::to_vec(&m2).unwrap();
        assert_ne!(j1, j2);
        let t1 = catalog_ddi_v4_transcript(&m1, &j1).unwrap();
        let t2 = catalog_ddi_v4_transcript(&m2, &j2).unwrap();
        assert_ne!(
            t1, t2,
            "catalog_ddi_v4_transcript collision on PRNG pair {pair_idx}"
        );
    }

    // 4. 150-pair PRNG injectivity loop on delegation_v4_transcript + key_id_hex domain separation.
    let pk_a = vec![0x42u8; ML_DSA_87_PUBLIC_KEY_LEN];
    let slh_a = vec![0x43u8; SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
    assert_ne!(
        key_id_hex(ALG_ML_DSA_87, &slh_a),
        key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_a),
        "key_id_hex must domain-separate ML-DSA-87 vs SLH-DSA-SHA2-256s"
    );
    let pk_a_b64 = b64url_encode(&pk_a);
    let dsa_kid_a = key_id_hex(ALG_ML_DSA_87, &pk_a);
    let slh_a_b64 = b64url_encode(&slh_a);
    let slh_kid_a = key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_a);

    for pair_idx in 0..150 {
        let nb = rng.next_u64() % 10_000;
        let exp = nb + 1 + (rng.next_u64() % 10_000);
        let d_base = ColdRootDelegationV4 {
            version: DELEGATION_VERSION,
            delegation_id: format!("del-{}", rand_slug(&mut rng, 2, 10)),
            scope: "official_public".into(),
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: format!("pubk:{}", rand_slug(&mut rng, 2, 8)),
            key_epoch: 1 + (rng.next_u64() as u32 % 500),
            ml_dsa_87_pk_b64: pk_a_b64.clone(),
            dsa_kid_hex: dsa_kid_a.clone(),
            slh_dsa_sha2_256s_pk_b64: slh_a_b64.clone(),
            slh_kid_hex: slh_kid_a.clone(),
            not_before: nb,
            expires_at: exp,
            revocation_seq: rng.next_u64() % 10_000,
        };
        let mut d_alt = d_base.clone();
        match pair_idx % 6 {
            0 => {
                // Boundary shift across delegation_id and publisher_key_id.
                d_alt.delegation_id.push('x');
            }
            1 => d_alt.publisher_key_id.push('y'),
            2 => d_alt.key_epoch = d_alt.key_epoch.swap_bytes().max(1) ^ 0x0101,
            3 => d_alt.not_before = d_alt.not_before.saturating_add(1).min(d_alt.expires_at - 1),
            4 => d_alt.expires_at = d_alt.expires_at.saturating_add(1),
            _ => d_alt.revocation_seq = d_alt.revocation_seq.wrapping_add(1),
        }
        if d_alt == d_base {
            d_alt.expires_at += 1;
        }
        let t1 = delegation_v4_transcript(&d_base).unwrap();
        let t2 = delegation_v4_transcript(&d_alt).unwrap();
        assert_ne!(
            t1, t2,
            "delegation_v4_transcript collision on PRNG pair {pair_idx}"
        );
    }

    // 5. Strict JSON canonicalization (strict::parse via os_image::parse).
    // Unicode-escaped duplicate keys at root and nested levels MUST fail!
    assert!(parse::<serde_json::Value>(br#"{"version":4,"\u0076ersion":4}"#).is_err());
    assert!(parse::<serde_json::Value>(br#"{"outer":{"key":1,"\u006bey":2}}"#).is_err());
    // Concatenated JSON objects rejected.
    assert!(parse::<serde_json::Value>(b"{}{}").is_err());
    // Invalid UTF-8 rejected.
    assert!(CatalogDdiManifestV4::parse(&[0x7b, 0xff, 0xfe, 0x7d]).is_err());
    // Deeply nested JSON (150 nested arrays / objects) fails cleanly with Error (no stack overflow).
    let deep_arr = format!("{}0{}", "[".repeat(150), "]".repeat(150));
    assert!(parse::<serde_json::Value>(deep_arr.as_bytes()).is_err());
    let deep_obj = format!("{}1{}", "{\"a\":".repeat(150), "}".repeat(150));
    assert!(parse::<serde_json::Value>(deep_obj.as_bytes()).is_err());

    // Exact MANIFEST_MAX (4_194_304 ok vs 4_194_305 err).
    let mut padded_max = vec![b' '; MANIFEST_MAX - base_json.len()];
    padded_max.extend_from_slice(&base_json);
    assert_eq!(padded_max.len(), MANIFEST_MAX);
    assert_eq!(CatalogDdiManifestV4::parse(&padded_max).unwrap(), base_m);

    let mut padded_over = vec![b' '; MANIFEST_MAX + 1 - base_json.len()];
    padded_over.extend_from_slice(&base_json);
    assert_eq!(padded_over.len(), MANIFEST_MAX + 1);
    assert!(CatalogDdiManifestV4::parse(&padded_over).is_err());

    // 6. Exhaustive base64url canonical trailing-bit sweep for lengths 1..=66 + overflow guard.
    const B64_ALPHA: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut b64_inv = [255u8; 128];
    for (i, &c) in B64_ALPHA.iter().enumerate() {
        b64_inv[c as usize] = i as u8;
    }

    for len in 1..=66usize {
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let enc = b64url_encode(&raw);
        assert_eq!(b64url_decode_strict(&enc).unwrap(), raw);
        assert_eq!(b64url_decode_exact(&enc, len).unwrap(), raw);

        let unused_masks: &[u8] = match len % 3 {
            1 => &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            2 => &[1, 2, 3],
            _ => &[],
        };
        if !unused_masks.is_empty() {
            let enc_bytes = enc.as_bytes();
            let last_val = b64_inv[*enc_bytes.last().unwrap() as usize];
            for &mask in unused_masks {
                let mut mutated = enc_bytes.to_vec();
                *mutated.last_mut().unwrap() = B64_ALPHA[(last_val | mask) as usize];
                let bad_str = std::str::from_utf8(&mutated).unwrap();
                assert!(
                    b64url_decode_strict(bad_str).is_err(),
                    "b64url_decode_strict accepted non-canonical trailing bits (len={len}, mask={mask})"
                );
                assert!(
                    b64url_decode_exact(bad_str, len).is_err(),
                    "b64url_decode_exact accepted non-canonical trailing bits (len={len}, mask={mask})"
                );
            }
        }
    }
    // Overflow guard on b64url_decode_exact.
    assert!(b64url_decode_exact("AA", usize::MAX).is_err());
    assert!(b64url_decode_exact("AA", usize::MAX - 2).is_err());
}

// ===========================================================================
// Suite 2: DualSignatureV4 Context Binding & Structure Tamper Matrix
// ===========================================================================

#[cfg(feature = "signing")]
#[test]
fn dual_sig_v4_context_binding_and_structure_tamper_matrix() {
    let fx = fixtures();
    let payload = br#"{"hello":"dual-v4-context-binding"}"#;

    let mut trust = Trust::default();
    trust.add_release_key(&fx.del_ml_pk).unwrap();
    trust.add_release_slh_key(&fx.del_slh_pk).unwrap();

    // Sign payload under os.image.v4 and os.release.v4 (2 SLH-DSA signs).
    let sig_image = sign_dual_v4(SIGNING_DOMAIN_IMAGE_V4, payload, &fx.del_ml, &fx.del_slh).unwrap();
    let sig_release =
        sign_dual_v4(SIGNING_DOMAIN_RELEASE_V4, payload, &fx.del_ml, &fx.del_slh).unwrap();

    let sig_image_bytes = serde_json::to_vec(&sig_image).unwrap();
    let sig_release_bytes = serde_json::to_vec(&sig_release).unwrap();
    trust
        .verify_dual(SIGNING_DOMAIN_IMAGE_V4, payload, &sig_image_bytes)
        .unwrap();
    trust
        .verify_dual(SIGNING_DOMAIN_RELEASE_V4, payload, &sig_release_bytes)
        .unwrap();

    // 1. Empty-context SLH-DSA-SHA2-256s forgery (1 SLH-DSA sign with ctx = b"").
    let slh_sk = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::try_from(fx.del_slh.as_slice()).unwrap();
    let empty_ctx_slh_sig = slh_sk
        .try_sign_with_context(payload, b"", None)
        .unwrap()
        .to_vec();
    assert!(!verify_slh_dsa_raw(
        SIGNING_DOMAIN_IMAGE_V4,
        payload,
        &fx.del_slh_pk,
        &empty_ctx_slh_sig
    ));
    let mut forged_empty_ctx = sig_image.clone();
    forged_empty_ctx.slh.signature = b64url_encode(&empty_ctx_slh_sig);
    assert!(
        trust
            .verify_dual(
                SIGNING_DOMAIN_IMAGE_V4,
                payload,
                &serde_json::to_vec(&forged_empty_ctx).unwrap()
            )
            .is_err()
    );

    // 2. Cross-domain split replay: ML-DSA from os.image.v4 + SLH-DSA from os.release.v4.
    let mut split_img_dom = sig_image.clone();
    split_img_dom.slh = sig_release.slh.clone();
    assert!(
        trust
            .verify_dual(
                SIGNING_DOMAIN_IMAGE_V4,
                payload,
                &serde_json::to_vec(&split_img_dom).unwrap()
            )
            .is_err()
    );
    let mut split_rel_dom = sig_release.clone();
    split_rel_dom.mldsa = sig_image.mldsa.clone();
    assert!(
        trust
            .verify_dual(
                SIGNING_DOMAIN_RELEASE_V4,
                payload,
                &serde_json::to_vec(&split_rel_dom).unwrap()
            )
            .is_err()
    );

    // 3. Detached sub-field tampering inside DualSignatureV4 (version = 4).
    let mut bad_ml_ver = sig_image.clone();
    bad_ml_ver.mldsa.version = SIGNATURE_VERSION_V3;
    assert!(bad_ml_ver.validate_structure(SIGNING_DOMAIN_IMAGE_V4).is_err());

    let mut bad_slh_ver = sig_image.clone();
    bad_slh_ver.slh.version = SIGNATURE_VERSION_V3;
    assert!(bad_slh_ver.validate_structure(SIGNING_DOMAIN_IMAGE_V4).is_err());

    let mut swapped_algs = sig_image.clone();
    std::mem::swap(&mut swapped_algs.mldsa.alg, &mut swapped_algs.slh.alg);
    assert!(swapped_algs.validate_structure(SIGNING_DOMAIN_IMAGE_V4).is_err());

    let mut bad_fmt = sig_image.clone();
    bad_fmt.mldsa.format = "os.other".into();
    assert!(bad_fmt.validate_structure(SIGNING_DOMAIN_IMAGE_V4).is_err());
    let mut bad_slh_fmt = sig_image.clone();
    bad_slh_fmt.slh.format = "os.other".into();
    assert!(bad_slh_fmt.validate_structure(SIGNING_DOMAIN_IMAGE_V4).is_err());

    // Unknown JSON field rejected via deny_unknown_fields.
    let mut sig_val = serde_json::to_value(&sig_image).unwrap();
    sig_val
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), serde_json::json!(true));
    assert!(DualSignatureV4::parse(&serde_json::to_vec(&sig_val).unwrap()).is_err());

    // 4. Context length boundary: domain.len() == 255 vs 256 (MAX_CONTEXT_LEN), and MANIFEST_MAX + 1.
    let dom_255 = "d".repeat(MAX_CONTEXT_LEN);
    let dom_256 = "d".repeat(MAX_CONTEXT_LEN + 1);
    let raw_ml_sig = b64url_decode_exact(&sig_image.mldsa.signature, ML_DSA_87_SIGNATURE_LEN).unwrap();
    let raw_slh_sig =
        b64url_decode_exact(&sig_image.slh.signature, SLH_DSA_SHA2_256S_SIGNATURE_LEN).unwrap();
    assert!(verify_mldsa87_raw(
        SIGNING_DOMAIN_IMAGE_V4,
        payload,
        &fx.del_ml_pk,
        &raw_ml_sig
    ));
    assert!(verify_slh_dsa_raw(
        SIGNING_DOMAIN_IMAGE_V4,
        payload,
        &fx.del_slh_pk,
        &raw_slh_sig
    ));
    // Verify real ML-DSA-87 signature with exact 255-byte context succeeds while 256-byte context fails.
    let ml_sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(fx.del_ml));
    let ml_255_sig = ml_sk
        .expanded_key()
        .sign_deterministic(payload, dom_255.as_bytes())
        .unwrap()
        .encode();
    assert!(verify_mldsa87_raw(
        &dom_255,
        payload,
        &fx.del_ml_pk,
        ml_255_sig.as_slice()
    ));
    assert!(!verify_mldsa87_raw(
        &dom_256,
        payload,
        &fx.del_ml_pk,
        ml_255_sig.as_slice()
    ));
    // SLH-DSA raw verifier rejects > 255-byte context immediately, and accepts 255-byte context syntax.
    assert!(!verify_slh_dsa_raw(
        &dom_256,
        payload,
        &fx.del_slh_pk,
        &raw_slh_sig
    ));
    assert!(!verify_slh_dsa_raw(
        &dom_255,
        payload,
        &fx.del_slh_pk,
        &raw_slh_sig
    ));

    // msg.len() == MANIFEST_MAX + 1 rejected by verify_with_raw_keys & Trust::verify_dual.
    let huge_msg = vec![0u8; MANIFEST_MAX + 1];
    assert!(sig_image
        .verify_with_raw_keys(
            SIGNING_DOMAIN_IMAGE_V4,
            &huge_msg,
            &fx.del_ml_pk,
            &fx.del_slh_pk
        )
        .is_err());
    assert!(trust
        .verify_dual(SIGNING_DOMAIN_IMAGE_V4, &huge_msg, &sig_image_bytes)
        .is_err());
}

// ===========================================================================
// Suite 3: Cold-Root Delegation, Multi-Entry Selection, Revocation, Caps & Rotation
// ===========================================================================

#[test]
fn cold_root_delegation_multi_entry_revocation_expiry_and_rotation_caps() {
    // --- Part A: Verify-only hard caps & TrustRotationRecord negative matrix (unconditional) ---
    let mut cap_trust = Trust::default();
    let d_dup = dummy_signed_delegation("del-dup", 0x10);
    cap_trust.delegations.push(d_dup.clone());
    cap_trust.delegations.push(d_dup);
    assert!(
        cap_trust.validate().is_err(),
        "duplicate delegation_id in trust.delegations must be rejected"
    );

    // Exact MAX_TRUST_DELEGATIONS (256 ok vs 257 err).
    let mut max_del_trust = Trust::default();
    for i in 0..MAX_TRUST_DELEGATIONS {
        max_del_trust
            .delegations
            .push(dummy_signed_delegation(&format!("del-{i:04}"), (i % 250) as u8));
    }
    max_del_trust.validate().unwrap();
    max_del_trust
        .delegations
        .push(dummy_signed_delegation("del-overflow", 0xFE));
    assert!(max_del_trust.validate().is_err());

    // Exact MAX_REVOKED_DELEGATIONS (4096 ok vs 4097 err) on Trust and TrustRotationRecord.
    let mut rev_trust = Trust::default();
    for i in 0..MAX_REVOKED_DELEGATIONS {
        rev_trust
            .revoked_delegations
            .insert(format!("rev-del-{i:04}"));
    }
    rev_trust.validate().unwrap();
    let mut rev_trust_over = rev_trust.clone();
    rev_trust_over
        .revoked_delegations
        .insert("rev-del-overflow".into());
    assert!(rev_trust_over.validate().is_err());

    let make_rot_record = |rot: &TrustRotation| TrustRotationRecord {
        payload_b64: b64url_encode(&serde_json::to_vec(rot).unwrap()),
        signature: RotationSignatures {
            format: "os.rotation-signatures".into(),
            version: ROTATION_VERSION,
            mldsa: Detached {
                format: "os.signature".into(),
                version: SIGNATURE_VERSION,
                alg: ALG_ML_DSA_87.into(),
                key: "a".repeat(96),
                signature: b64url_encode(&vec![0x11u8; ML_DSA_87_SIGNATURE_LEN]),
            },
            slh: Detached {
                format: "os.signature".into(),
                version: SIGNATURE_VERSION,
                alg: ALG_SLH_DSA_SHA2_256S.into(),
                key: "b".repeat(96),
                signature: b64url_encode(&vec![0x22u8; SLH_DSA_SHA2_256S_SIGNATURE_LEN]),
            },
        },
    };

    let mut next_t = rev_trust.clone();
    next_t.epoch = 2;
    let next_t_raw = serde_json::to_vec(&next_t).unwrap();
    let valid_rot = TrustRotation {
        format: "os.trust.rotation".into(),
        version: ROTATION_VERSION,
        epoch: 2,
        previous_trust_sha384: digest(b"prev-trust"),
        trust_b64: b64url_encode(&next_t_raw),
        min_delegation_revocation_seq: Some(0),
        revoked_delegations: next_t.revoked_delegations.iter().cloned().collect(),
    };
    let valid_rec = make_rot_record(&valid_rot);
    valid_rec.validate_and_decode().unwrap();

    // 4097 revoked_delegations in TrustRotation rejected.
    let mut over_rot = valid_rot.clone();
    over_rot.revoked_delegations.push("rev-extra".into());
    assert!(make_rot_record(&over_rot).validate_and_decode().is_err());

    // Duplicate ID in TrustRotation::revoked_delegations rejected.
    let mut dup_rot = valid_rot.clone();
    dup_rot.revoked_delegations = vec!["rev-del-0000".into(), "rev-del-0000".into()];
    assert!(make_rot_record(&dup_rot).validate_and_decode().is_err());

    // Invalid IDs ("../bad", 129 chars) in TrustRotation::revoked_delegations rejected.
    for bad_id in ["../bad".to_string(), "a".repeat(129)] {
        let mut bad_rot = valid_rot.clone();
        bad_rot.revoked_delegations = vec![bad_id];
        assert!(make_rot_record(&bad_rot).validate_and_decode().is_err());
    }

    // ID absent from next_trust.revoked_delegations rejected.
    let mut absent_rot = valid_rot.clone();
    absent_rot.revoked_delegations = vec!["rev-not-in-next-trust".into()];
    assert!(make_rot_record(&absent_rot).validate_and_decode().is_err());

    // TrustRotationRecord negative matrix: epoch = 1, bad payload_b64, next_trust.epoch mismatch,
    // bad signature headers, duplicate JSON keys in parse_trust_rotations.
    let mut ep1_rot = valid_rot.clone();
    ep1_rot.epoch = 1;
    assert!(make_rot_record(&ep1_rot).validate_and_decode().is_err());

    let mut bad_b64_rec = valid_rec.clone();
    bad_b64_rec.payload_b64 = "!!!not-b64!!!".into();
    assert!(bad_b64_rec.validate_and_decode().is_err());

    let mut ep_mismatch_rot = valid_rot.clone();
    ep_mismatch_rot.epoch = 3;
    assert!(make_rot_record(&ep_mismatch_rot).validate_and_decode().is_err());

    let mut bad_sig_rec = valid_rec.clone();
    bad_sig_rec.signature.mldsa.alg = ALG_SLH_DSA_SHA2_256S.into();
    assert!(bad_sig_rec.validate_and_decode().is_err());

    let mut bad_sig_fmt = valid_rec.clone();
    bad_sig_fmt.signature.format = "os.wrong".into();
    assert!(bad_sig_fmt.validate_and_decode().is_err());

    let dup_key_rot_json = br#"[{"payload_b64":"e30","payload_b64":"e30","signature":{}}]"#;
    assert!(parse_trust_rotations(dup_key_rot_json).is_err());

    // epoch == u64::MAX overflow guard in Trust::verify_rotation.
    let max_epoch_trust = Trust {
        epoch: u64::MAX,
        ..Trust::default()
    };
    let max_epoch_raw = serde_json::to_vec(&max_epoch_trust).unwrap();
    let overflow_rot = TrustRotation {
        format: "os.trust.rotation".into(),
        version: ROTATION_VERSION,
        epoch: u64::MAX,
        previous_trust_sha384: digest(&max_epoch_raw),
        trust_b64: b64url_encode(&max_epoch_raw),
        min_delegation_revocation_seq: Some(0),
        revoked_delegations: vec![],
    };
    assert!(Trust::verify_rotation(
        &max_epoch_raw,
        &serde_json::to_vec(&overflow_rot).unwrap(),
        &serde_json::to_vec(&valid_rec.signature).unwrap()
    )
    .is_err());

    // --- Part B: Cryptographic delegation, multi-entry selection, revocation & Org scope ---
    #[cfg(feature = "signing")]
    {
        let fx = fixtures();
        let mut trust = Trust::default();
        let root1_ml_kid = trust.add_root_mldsa_key(&fx.root1_ml_pk).unwrap();
        let root1_slh_kid = trust.add_root_slh_key(&fx.root1_slh_pk).unwrap();
        trust.add_root_mldsa_key(&fx.root2_ml_pk).unwrap();
        trust.add_root_slh_key(&fx.root2_slh_pk).unwrap();

        let del_dsa_kid = key_id_hex(ALG_ML_DSA_87, &fx.del_ml_pk);
        let del_slh_kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &fx.del_slh_pk);

        // Build TWO delegations for the exact same (dsa_kid_hex, slh_kid_hex):
        // del-1: valid window [100, 500), revocation_seq = 1 (signed by root1)
        // del-2: boundary window [0, u64::MAX), revocation_seq = 5 (signed by root1)
        let del1_payload = ColdRootDelegationV4 {
            version: DELEGATION_VERSION,
            delegation_id: "del-1".into(),
            scope: "official_public".into(),
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "pubk:official-del".into(),
            key_epoch: 1,
            ml_dsa_87_pk_b64: b64url_encode(&fx.del_ml_pk),
            dsa_kid_hex: del_dsa_kid.clone(),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&fx.del_slh_pk),
            slh_kid_hex: del_slh_kid.clone(),
            not_before: 100,
            expires_at: 500,
            revocation_seq: 1,
        };
        let del2_payload = ColdRootDelegationV4 {
            delegation_id: "del-2".into(),
            not_before: 0,
            expires_at: u64::MAX,
            revocation_seq: 5,
            ..del1_payload.clone()
        };
        let del1 = sign_cold_root_delegation_v4(del1_payload, &fx.root1_ml, &fx.root1_slh).unwrap();
        let del2 = sign_cold_root_delegation_v4(del2_payload, &fx.root1_ml, &fx.root1_slh).unwrap();

        // Sign ONE official_public sysext manifest under delegate keys.
        let root_dig = digest(b"official-sysext-root");
        let official_manifest = sample_catalog_manifest(
            OFFICIAL_PUBLISHER,
            CatalogScope::OfficialPublic,
            DdiKind::Sysext,
            "coretools",
            "1.0~rc1",
            "pubk:official-del",
            1,
            &root_dig,
        );
        let official_manifest_bytes = serde_json::to_vec(&official_manifest).unwrap();
        let official_sig =
            sign_catalog_ddi_v4(&official_manifest_bytes, &fx.del_ml, &fx.del_slh).unwrap();
        let official_sig_bytes = serde_json::to_vec(&official_sig).unwrap();

        // Boundary timestamp checks on del2 ([0, u64::MAX)):
        del2.verify_cold_root_delegation_v4(&trust, 0).unwrap();
        del2.verify_cold_root_delegation_v4(&trust, u64::MAX - 1)
            .unwrap();
        assert!(del2.verify_cold_root_delegation_v4(&trust, u64::MAX).is_err());

        // publisher_key_id mismatch on verify_official_catalog_ddi_v4.
        let mut wrong_pkid_m = official_manifest.clone();
        wrong_pkid_m.publisher_key_id = "pubk:other-del".into();
        let wrong_pkid_bytes = serde_json::to_vec(&wrong_pkid_m).unwrap();
        assert!(verify_official_catalog_ddi_v4(
            &wrong_pkid_bytes,
            &official_sig,
            &del2,
            &trust,
            250
        )
        .is_err());

        // Multi-delegation same-KID selection: del-1 expired / revoked / below floor, del-2 valid.
        let mut multi_trust = trust.clone();
        multi_trust.delegations = vec![del1.clone(), del2.clone()];

        // Case 1: del-1 expired at now = 600 -> skips del-1 and succeeds via del-2!
        multi_trust
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_manifest_bytes,
                &official_sig_bytes,
                600,
            )
            .unwrap();
        verify_local_extension_manifest_v4(
            &official_manifest_bytes,
            &official_sig_bytes,
            DdiKind::Sysext,
            "coretools",
            &root_dig,
            &multi_trust,
            None,
            &[],
            600,
        )
        .unwrap();

        // Case 2: del-1 explicitly revoked in revoked_delegations at now = 250 -> skips del-1, succeeds via del-2.
        let mut rev1_trust = multi_trust.clone();
        rev1_trust.revoked_delegations.insert("del-1".into());
        rev1_trust
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_manifest_bytes,
                &official_sig_bytes,
                250,
            )
            .unwrap();

        // Case 3: del-1 below min_delegation_revocation_seq (floor = 3) -> skips del-1, succeeds via del-2.
        let mut floor_trust = multi_trust.clone();
        floor_trust.min_delegation_revocation_seq = 3;
        floor_trust
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_manifest_bytes,
                &official_sig_bytes,
                250,
            )
            .unwrap();

        // Revoking del-2 too MUST fail closed!
        rev1_trust.revoked_delegations.insert("del-2".into());
        assert!(rev1_trust
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_manifest_bytes,
                &official_sig_bytes,
                250
            )
            .is_err());
        assert!(verify_local_extension_manifest_v4(
            &official_manifest_bytes,
            &official_sig_bytes,
            DdiKind::Sysext,
            "coretools",
            &root_dig,
            &rev1_trust,
            None,
            &[],
            250
        )
        .is_err());

        // Forged embedded delegation in trust.delegations: Trust::validate() passes structurally,
        // but verify_dual_at and verify_local_extension_manifest_v4 MUST fail cryptographically!
        let mut forged_del = del2.clone();
        let mut raw_sig =
            b64url_decode_exact(&forged_del.signature.mldsa.signature, ML_DSA_87_SIGNATURE_LEN)
                .unwrap();
        raw_sig[0] ^= 0x80;
        forged_del.signature.mldsa.signature = b64url_encode(&raw_sig);
        let mut forged_trust = trust.clone();
        forged_trust.delegations = vec![forged_del];
        forged_trust.validate().unwrap();
        assert!(forged_trust
            .verify_dual_at(
                SIGNING_DOMAIN_CATALOG_DDI_V4,
                &official_manifest_bytes,
                &official_sig_bytes,
                250
            )
            .is_err());
        assert!(verify_local_extension_manifest_v4(
            &official_manifest_bytes,
            &official_sig_bytes,
            DdiKind::Sysext,
            "coretools",
            &root_dig,
            &forged_trust,
            None,
            &[],
            250
        )
        .is_err());

        // Root-key revocation via signed TrustRotation immediately invalidates previously signed delegation!
        let raw_cur = serde_json::to_vec(&trust).unwrap();
        let mut next_revoke_ml = trust.clone();
        next_revoke_ml.epoch = 2;
        next_revoke_ml.revoked.insert(root1_ml_kid.clone());
        let raw_next_ml = serde_json::to_vec(&next_revoke_ml).unwrap();
        let (rot_bytes, rot_sig_bytes) =
            sign_trust_rotation(&raw_cur, &raw_next_ml, &fx.root2_ml, &fx.root2_slh).unwrap();
        let (_raw_verified, rotated_ml_trust) =
            Trust::verify_rotation(&raw_cur, &rot_bytes, &rot_sig_bytes).unwrap();
        assert!(del1.verify_cold_root_delegation_v4(&rotated_ml_trust, 250).is_err());
        assert!(verify_official_catalog_ddi_v4(
            &official_manifest_bytes,
            &official_sig,
            &del1,
            &rotated_ml_trust,
            250
        )
        .is_err());

        // Revoking ONLY root1_slh_kid also invalidates del1 immediately!
        let mut revoked_slh_trust = trust.clone();
        revoked_slh_trust.revoked.insert(root1_slh_kid);
        assert!(del1
            .verify_cold_root_delegation_v4(&revoked_slh_trust, 250)
            .is_err());

        // sign_trust_rotation rejects epoch == u64::MAX overflow.
        assert!(sign_trust_rotation(
            &max_epoch_raw,
            &max_epoch_raw,
            &fx.root1_ml,
            &fx.root1_slh
        )
        .is_err());

        // Org scope happy path + revoked-pin isolation matrix + architecture checks (reuses cached org_sig!).
        let org_sig_bytes = serde_json::to_vec(&fx.org_sig).unwrap();

        let valid_org_pin = PublisherPin {
            key_id: "pubk:alpha".into(),
            mldsa_87_pk_b64: b64url_encode(&fx.org_ml_pk),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&fx.org_slh_pk),
            scope: CatalogScope::Org,
            publisher: "acme".into(),
            revoked: false,
        };
        verify_local_extension_manifest_v4(
            &fx.org_manifest_bytes,
            &org_sig_bytes,
            DdiKind::Sysext,
            "devtool",
            &fx.org_root_digest,
            &trust,
            None,
            std::slice::from_ref(&valid_org_pin),
            250,
        )
        .unwrap();

        // Revoked pin matching ONLY slh_kid, ONLY dsa_kid, or ONLY id_matches MUST reject
        // even when a valid non-revoked pin matching all 3 is present!
        let rev_only_slh = PublisherPin {
            key_id: "pubk:other-id".into(),
            mldsa_87_pk_b64: b64url_encode(&fx.alt_ml_pk),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&fx.org_slh_pk),
            scope: CatalogScope::Private,
            publisher: "someone-else".into(),
            revoked: true,
        };
        let rev_only_dsa = PublisherPin {
            key_id: "pubk:other-id".into(),
            mldsa_87_pk_b64: b64url_encode(&fx.org_ml_pk),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&fx.alt_slh_pk),
            scope: CatalogScope::Private,
            publisher: "someone-else".into(),
            revoked: true,
        };
        let rev_only_id = PublisherPin {
            key_id: "pubk:alpha".into(),
            mldsa_87_pk_b64: b64url_encode(&fx.alt_ml_pk),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&fx.alt_slh_pk),
            scope: CatalogScope::Org,
            publisher: "acme".into(),
            revoked: true,
        };
        for (label, rev_pin) in [
            ("only-slh", rev_only_slh),
            ("only-dsa", rev_only_dsa),
            ("only-id", rev_only_id),
        ] {
            let pins = vec![valid_org_pin.clone(), rev_pin];
            assert!(
                verify_local_extension_manifest_v4(
                    &fx.org_manifest_bytes,
                    &org_sig_bytes,
                    DdiKind::Sysext,
                    "devtool",
                    &fx.org_root_digest,
                    &trust,
                    None,
                    &pins,
                    250
                )
                .is_err(),
                "revoked pin ({label}) must reject even alongside valid non-revoked pin"
            );
        }

        // Missing architecture or architecture = Some("x86_64") rejected before signature verify.
        for bad_arch in [None, Some("x86_64".to_string())] {
            let mut m = fx.org_manifest.clone();
            m.architecture = bad_arch;
            let raw = serde_json::to_vec(&m).unwrap();
            assert!(verify_local_extension_manifest_v4(
                &raw,
                &org_sig_bytes,
                DdiKind::Sysext,
                "devtool",
                &fx.org_root_digest,
                &trust,
                None,
                std::slice::from_ref(&valid_org_pin),
                250
            )
            .is_err());
        }
    }
}

// ===========================================================================
// Suite 4: Chunk Reader, Symlink Graph Fuzz, Composition & Kernel Descriptor
// ===========================================================================

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    mode: ReadMode,
}

enum ReadMode {
    OneByte,
    Prng(SplitMix64),
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let rem = self.data.len() - self.pos;
        let step = match &mut self.mode {
            ReadMode::OneByte => 1,
            ReadMode::Prng(rng) => 1 + rng.gen_range(8192),
        };
        let n = rem.min(buf.len()).min(step);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

struct CountingReader<'a> {
    data: &'a [u8],
    pos: usize,
    bytes_read: usize,
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let n = (self.data.len() - self.pos).min(buf.len()).min(1024);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        self.bytes_read += n;
        Ok(n)
    }
}

fn oracle_audit_symlinks(class: DdiKind, symlinks: &[(&str, &str)]) -> bool {
    if !matches!(class, DdiKind::Sysext | DdiKind::Confext) {
        return false;
    }
    let mut map = BTreeMap::new();
    for &(lp, target) in symlinks {
        if is_forbidden_extension_symlink(lp, target, class) {
            return false;
        }
        if map.insert(lp, target).is_some() {
            return false;
        }
    }
    // No symlink beneath a symlink ancestor.
    for &lp in map.keys() {
        let mut cur = lp;
        while let Some(idx) = cur.rfind('/') {
            if idx == 0 {
                break;
            }
            cur = &cur[..idx];
            if map.contains_key(cur) {
                return false;
            }
        }
    }
    let in_roots = |p: &str| match class {
        DdiKind::Sysext => p == "/usr" || p.starts_with("/usr/") || p == "/opt" || p.starts_with("/opt/"),
        DdiKind::Confext => p == "/etc" || p.starts_with("/etc/"),
        _ => false,
    };
    let is_prot_anc = |p: &str| matches!(p, "/etc" | "/etc/os" | "/usr" | "/usr/lib");

    for &lp in map.keys() {
        let mut todo: VecDeque<String> = lp[1..]
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let mut parts: Vec<String> = Vec::new();
        let mut hops = 0usize;
        while let Some(seg) = todo.pop_front() {
            match seg.as_str() {
                "" | "." => continue,
                ".." => {
                    if parts.is_empty() {
                        return false;
                    }
                    if !in_roots(&format!("/{}", parts[0])) {
                        return false;
                    }
                    parts.pop();
                    continue;
                }
                name => {
                    if name.len() > 255 || name.contains('\0') {
                        return false;
                    }
                    parts.push(name.to_string());
                }
            }
            let cur = format!("/{}", parts.join("/"));
            if let Some(&target) = map.get(cur.as_str()) {
                hops += 1;
                if hops > 40 || target.is_empty() || target.len() > 4096 || target.contains('\0') {
                    return false;
                }
                parts.pop();
                if target.starts_with('/') {
                    parts.clear();
                }
                for tseg in target.split('/').rev() {
                    todo.push_front(tseg.to_string());
                }
            } else if !todo.is_empty() && !in_roots(&cur) {
                return false;
            }
        }
        let resolved = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        if resolved == "/"
            || is_prot_anc(&resolved)
            || is_forbidden_extension_path(&resolved, class)
        {
            return false;
        }
        // Check whiteout/opaque markers in resolved components.
        if resolved
            .split('/')
            .any(|seg| seg.starts_with(".wh."))
        {
            return false;
        }
    }
    true
}

fn make_entry(path: &str, node: Node) -> Entry {
    Entry {
        path: path.into(),
        uid: 0,
        gid: 0,
        mode: 0o755,
        node,
    }
}

fn make_base_with_links(links: Vec<Entry>, extra_files: Vec<Entry>) -> Image {
    let mut entries = vec![
        make_entry("/", Node::Directory),
        make_entry("/usr", Node::Directory),
        make_entry("/usr/bin", Node::Directory),
        make_entry("/usr/share", Node::Directory),
        make_entry("/usr/share/hop", Node::Directory),
    ];
    entries.extend(links);
    entries.extend(extra_files);
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Image {
        format: "os.image".into(),
        version: IMAGE_VERSION,
        kind: Kind::Base,
        name: "hop-base".into(),
        revision: "1".into(),
        abi: ABI,
        features: vec![],
        level: LEVEL,
        provenance: BTreeMap::new(),
        entries,
    }
}

#[test]
fn image_verify_reader_chunks_symlink_graph_fuzz_and_kernel_descriptor() {
    // 1. verify_reader_chunks across exact chunk boundaries with 1-byte and PRNG-chunked readers.
    let mut rng = SplitMix64::new(0x4348_554e_4b5f_0004);
    for &size in &[0usize, 1, 65_535, 65_536, 65_537, 131_072] {
        let mut data = vec![0u8; size];
        rng.fill_bytes(&mut data);
        let sha = digest(&data);
        let chunks = chunk_digests(&data, CHUNK_SIZE_MIN).unwrap();

        // 1-byte reader (use for <= 65_537; PRNG reader for all sizes so debug stays fast).
        if size <= 65_537 {
            let r1 = ChunkedReader {
                data: &data,
                pos: 0,
                mode: ReadMode::OneByte,
            };
            verify_reader_chunks(r1, &sha, size as u64, CHUNK_SIZE_MIN, &chunks).unwrap();
        }
        let r_prng = ChunkedReader {
            data: &data,
            pos: 0,
            mode: ReadMode::Prng(SplitMix64::new(size as u64 ^ 0xCAFE)),
        };
        verify_reader_chunks(r_prng, &sha, size as u64, CHUNK_SIZE_MIN, &chunks).unwrap();
    }

    // Oversized stream (expected_size + 1) fails early without consuming huge trailing data.
    let payload_64k = vec![0x5Au8; 65_536];
    let sha_64k = digest(&payload_64k);
    let chunks_64k = chunk_digests(&payload_64k, CHUNK_SIZE_MIN).unwrap();
    let oversized_stream = vec![0x5Au8; 65_536 + 64 * 1024];
    let mut cr = CountingReader {
        data: &oversized_stream,
        pos: 0,
        bytes_read: 0,
    };
    assert!(verify_reader_chunks(&mut cr, &sha_64k, 65_536, CHUNK_SIZE_MIN, &chunks_64k).is_err());
    assert!(
        cr.bytes_read <= 65_536 + 1024,
        "oversized stream must fail early (read {} bytes)",
        cr.bytes_read
    );

    // size == 0 with 1-byte stream fails.
    assert!(verify_reader_chunks(&[0x01u8][..], &digest(b""), 0, CHUNK_SIZE_MIN, &[]).is_err());

    // Corrupted chunk digest fails.
    let mut bad_chunks = chunks_64k.clone();
    bad_chunks[0] = digest(b"corrupted");
    assert!(verify_reader_chunks(&payload_64k[..], &sha_64k, 65_536, CHUNK_SIZE_MIN, &bad_chunks).is_err());

    // Invalid chunk sizes rejected.
    for bad_cs in [0u32, 32_768, 98_304, 2_097_152] {
        assert!(expected_chunk_count(1024, bad_cs).is_err());
        assert!(verify_reader_chunks(&[0u8; 0][..], &digest(b""), 0, bad_cs, &[]).is_err());
    }

    // expected_chunk_count(u64::MAX, CHUNK_SIZE_MIN): succeeds cleanly on 64-bit, errors on 32-bit without panic.
    let max_chunks = expected_chunk_count(u64::MAX, CHUNK_SIZE_MIN);
    #[cfg(target_pointer_width = "64")]
    assert_eq!(max_chunks.unwrap(), u64::MAX.div_ceil(u64::from(CHUNK_SIZE_MIN)) as usize);
    #[cfg(target_pointer_width = "32")]
    assert!(max_chunks.is_err());

    // 2. audit_extension_tree_symlinks & Composition::resolve exact 40-hop vs 41-hop chains.
    let build_chain = |hops: usize| -> Vec<(String, String)> {
        let mut links = Vec::with_capacity(hops);
        for i in 0..hops {
            let path = format!("/usr/share/hop/l{i}");
            let target = if i + 1 < hops {
                format!("l{}", i + 1)
            } else {
                "target".to_string()
            };
            links.push((path, target));
        }
        links
    };

    let chain_40 = build_chain(40);
    audit_extension_tree_symlinks(
        DdiKind::Sysext,
        chain_40.iter().map(|(a, b)| (a.as_str(), b.as_str())),
    )
    .unwrap();

    let chain_41 = build_chain(41);
    assert!(audit_extension_tree_symlinks(
        DdiKind::Sysext,
        chain_41.iter().map(|(a, b)| (a.as_str(), b.as_str()))
    )
    .is_err());

    // Composition::resolve exact 40-hop (ok) vs 41-hop (err).
    let target_file = make_entry(
        "/usr/share/hop/target",
        Node::File {
            sha384: digest(b"ok"),
            size: 2,
            chunk_size: CHUNK_SIZE_DEFAULT,
            chunks: chunk_digests(b"ok", CHUNK_SIZE_DEFAULT).unwrap(),
        },
    );
    let base_40 = make_base_with_links(
        chain_40
            .iter()
            .map(|(p, t)| make_entry(p, Node::Symlink { target: t.clone() }))
            .collect(),
        vec![target_file.clone()],
    );
    let comp_40 = Composition::new(&base_40, &[]).unwrap();
    assert_eq!(comp_40.resolve("/usr/share/hop/l0").unwrap(), "/usr/share/hop/target");

    let base_41 = make_base_with_links(
        chain_41
            .iter()
            .map(|(p, t)| make_entry(p, Node::Symlink { target: t.clone() }))
            .collect(),
        vec![target_file],
    );
    assert!(Composition::new(&base_41, &[]).is_err());

    // Symlink beneath symlink ancestor, duplicate symlink path, non-extension DdiKind, escape-and-return.
    assert!(audit_extension_tree_symlinks(
        DdiKind::Confext,
        [("/etc/dirlink", "/etc/real"), ("/etc/dirlink/child", "/etc/a")]
    )
    .is_err());
    assert!(audit_extension_tree_symlinks(
        DdiKind::Confext,
        [("/etc/a", "/etc/b"), ("/etc/a", "/etc/c")]
    )
    .is_err());
    assert!(audit_extension_tree_symlinks(DdiKind::Rootfs, [("/etc/a", "/etc/b")]).is_err());
    assert!(audit_extension_tree_symlinks(DdiKind::Home, [("/etc/a", "/etc/b")]).is_err());
    assert!(audit_extension_tree_symlinks(
        DdiKind::Confext,
        [("/etc/l1", "/var/x"), ("/etc/l2", "l1/../etc/ok")]
    )
    .is_err());
    assert!(audit_extension_tree_symlinks(
        DdiKind::Confext,
        [("/etc/a/l1", "/etc/x"), ("/etc/a/l2", "l1/../../var/../etc/ok")]
    )
    .is_err());

    // 200-iter PRNG symlink-graph fuzzer comparing audit_extension_tree_symlinks vs independent oracle.
    let confext_nodes = [
        "/etc/a",
        "/etc/b",
        "/etc/c",
        "/etc/d/l1",
        "/etc/d/l2",
        "/etc/os/sub",
    ];
    let confext_targets = [
        "a",
        "b",
        "c",
        "/etc/a",
        "/etc/b",
        "/etc/conf.d/x",
        "/etc/os-release",
        "/etc/os/sub",
        "l1/../homed-keys",
        "l1/../../var/evil",
        "../b",
        "/etc/d/l1",
        "/var/tmp/z",
        "/etc/conf.d/.wh.foo",
    ];
    let sysext_nodes = [
        "/usr/bin/a",
        "/usr/bin/b",
        "/usr/share/c",
        "/opt/app/l1",
        "/opt/app/l2",
    ];
    let sysext_targets = [
        "a",
        "b",
        "/usr/bin/tool",
        "/usr/lib/sub",
        "/usr/lib/os-release",
        "../lib/os-release",
        "l1/../../etc/passwd",
        "/opt/app/bin",
        "/usr/bin/a",
        "../../var/x",
    ];
    for trial in 0..200 {
        let (class, nodes, targets) = if trial % 2 == 0 {
            (DdiKind::Confext, &confext_nodes[..], &confext_targets[..])
        } else {
            (DdiKind::Sysext, &sysext_nodes[..], &sysext_targets[..])
        };
        let count = 1 + rng.gen_range(5);
        let mut used = BTreeSet::new();
        let mut graph: Vec<(&str, &str)> = Vec::with_capacity(count);
        for _ in 0..count {
            let lp = nodes[rng.gen_range(nodes.len())];
            if !used.insert(lp) {
                continue;
            }
            let tgt = targets[rng.gen_range(targets.len())];
            graph.push((lp, tgt));
        }
        let actual = audit_extension_tree_symlinks(class, graph.iter().copied()).is_ok();
        let expected = oracle_audit_symlinks(class, &graph);
        assert_eq!(
            actual, expected,
            "symlink audit disagreed with oracle on trial {trial} ({class}): {graph:?}"
        );
    }

    // 3. Release::verify_kernel_descriptor_binding_with_root negative & positive matrix.
    let kernel_sha = digest(b"\0asm\x01\0\0\0kernel");
    let initramfs_sha = digest(b"initramfs-manifest");
    let root_template_sha = digest(b"root-template-manifest");
    let cowfs_root_sha = digest(b"cowfs-merkle-root-head");

    let make_release = |kd_bytes: &[u8]| Release {
        format: "os.release".into(),
        version: RELEASE_VERSION,
        name: "test-rel".into(),
        loader: LoaderMeta {
            entry: "/index.html".into(),
            client_kernel_js: "/client-kernel.js".into(),
            client_kernel_wasm: "/client_kernel_bg.wasm".into(),
            client_kernel_sha384: kernel_sha.clone(),
            pqc_verify_js: "/pqc-verify.js".into(),
            pqc_verify_wasm: "/pqc_verify_bg.wasm".into(),
            pqc_verify_sha384: digest(b"pqc-verify"),
            host_adapter: Range {
                min: HOST_ADAPTER,
                max: HOST_ADAPTER,
            },
        },
        kernel_descriptor_sha384: digest(kd_bytes),
        initramfs_descriptor_sha384: digest(b"initramfs-desc"),
        boot: digest(b"boot"),
        initramfs: initramfs_sha.clone(),
        root_template: root_template_sha.clone(),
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
        release_seq: Some(1),
        provenance: BTreeMap::new(),
    };

    let check_kd = |val: serde_json::Value| -> Result<()> {
        let raw = serde_json::to_vec(&val).unwrap();
        let rel = make_release(&raw);
        rel.verify_kernel_descriptor_binding_with_root(
            &raw,
            &kernel_sha,
            Some(&initramfs_sha),
            &root_template_sha,
        )
    };

    // expected_root_kind == "os.cowfs.root.sha384": allows differing valid 96-hex root digest.
    check_kd(serde_json::json!({
        "kind": "os.wasm.uki",
        "architecture": "wasm32",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "expected_root_kind": "os.cowfs.root.sha384",
        "expected_root_sha384": cowfs_root_sha,
        "default_cmdline": "ro quiet"
    }))
    .unwrap();

    // os.cowfs.root.sha384 still rejects invalid hex in expected_root_sha384.
    assert!(check_kd(serde_json::json!({
        "kind": "os.wasm.uki",
        "architecture": "wasm32",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "expected_root_kind": "os.cowfs.root.sha384",
        "expected_root_sha384": "not-hex"
    }))
    .is_err());

    // expected_root_kind == "os.image.root_template.json.sha384": exact match ok, mismatch err.
    check_kd(serde_json::json!({
        "kind": "os.wasm.uki",
        "architecture": "wasm32",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "expected_root_kind": "os.image.root_template.json.sha384",
        "expected_root_sha384": root_template_sha
    }))
    .unwrap();
    assert!(check_kd(serde_json::json!({
        "kind": "os.wasm.uki",
        "architecture": "wasm32",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "expected_root_kind": "os.image.root_template.json.sha384",
        "expected_root_sha384": cowfs_root_sha
    }))
    .is_err());

    // Unsupported expected_root_kind rejected.
    assert!(check_kd(serde_json::json!({
        "kind": "os.wasm.uki",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "expected_root_kind": "os.unknown.root.sha384",
        "expected_root_sha384": root_template_sha
    }))
    .is_err());

    // expected_root_kind without expected_root_sha384 rejected.
    assert!(check_kd(serde_json::json!({
        "kind": "os.wasm.uki",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "expected_root_kind": "os.cowfs.root.sha384"
    }))
    .is_err());

    // default_cmdline exact 4096 B ok vs 4097 B err + NUL/control char rejected.
    check_kd(serde_json::json!({
        "kind": "os.wasm.kernel",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "default_cmdline": "a".repeat(MAX_KERNEL_CMDLINE_LEN)
    }))
    .unwrap();
    assert!(check_kd(serde_json::json!({
        "kind": "os.wasm.kernel",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "default_cmdline": "a".repeat(MAX_KERNEL_CMDLINE_LEN + 1)
    }))
    .is_err());
    assert!(check_kd(serde_json::json!({
        "kind": "os.wasm.kernel",
        "sha384": kernel_sha,
        "initramfs_sha384": initramfs_sha,
        "default_cmdline": "ro\nquiet"
    }))
    .is_err());

    // Non-string JSON types for optional fields rejected.
    for (field, bad_val) in [
        ("architecture", serde_json::json!(32)),
        ("initramfs_sha384", serde_json::json!(true)),
        ("default_cmdline", serde_json::json!(["ro"])),
        ("expected_root_kind", serde_json::json!(123)),
        ("expected_root_sha384", serde_json::json!({"hex": "00"})),
    ] {
        let mut obj = serde_json::json!({
            "kind": "os.wasm.kernel",
            "sha384": kernel_sha,
            "initramfs_sha384": initramfs_sha
        });
        obj.as_object_mut()
            .unwrap()
            .insert(field.into(), bad_val);
        assert!(
            check_kd(obj).is_err(),
            "non-string JSON type for {field} must be rejected"
        );
    }
}
