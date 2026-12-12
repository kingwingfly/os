use os_abi::boot::{
    BlsEntry, BlsEntrySource, ExtSelector, MAX_EXT_SELECTORS, bls_glob_match, compare_version_str,
    compare_vpick_version, parse_ext_selectors, sort_bls_entries, valid_vpick_version,
};
use os_abi::ext_ctl::parse_vpick_filename;
use std::cmp::Ordering;
use std::time::Instant;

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

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }
}

fn check_weak_order<F>(name: &str, corpus: &[String], rng: &mut SplitMix64, cmp: F)
where
    F: Fn(&str, &str) -> Ordering,
{
    let n = corpus.len();
    let mut eq_pairs = Vec::new();

    // Exhaustive reflexivity & antisymmetry over all N x N pairs.
    for (i, a) in corpus.iter().enumerate() {
        assert_eq!(
            cmp(a, a),
            Ordering::Equal,
            "{name}: reflexivity violated for {a:?}"
        );
        for (j, b) in corpus.iter().enumerate().skip(i + 1) {
            let ab = cmp(a, b);
            let ba = cmp(b, a);
            assert_eq!(
                ab,
                ba.reverse(),
                "{name}: antisymmetry violated for ({a:?}, {b:?}): {ab:?} vs {ba:?}"
            );
            if ab == Ordering::Equal {
                eq_pairs.push((i, j));
            }
        }
    }

    // Exhaustive equivalence congruence: whenever a == b, cmp(a, c) == cmp(b, c) for EVERY c.
    for &(i, j) in &eq_pairs {
        let a = &corpus[i];
        let b = &corpus[j];
        for c in corpus {
            assert_eq!(
                cmp(a, c),
                cmp(b, c),
                "{name}: equivalence congruence violated for a={a:?}, b={b:?}, c={c:?}"
            );
        }
    }

    // 50,000 PRNG triples verifying transitivity and equivalence congruence.
    for _ in 0..50_000 {
        let a = &corpus[rng.gen_range(n)];
        let b = &corpus[rng.gen_range(n)];
        let c = &corpus[rng.gen_range(n)];
        let ab = cmp(a, b);
        let bc = cmp(b, c);
        let ac = cmp(a, c);

        if ab != Ordering::Greater && bc != Ordering::Greater {
            assert_ne!(
                ac,
                Ordering::Greater,
                "{name}: weak transitivity violated for ({a:?}, {b:?}, {c:?}): {ab:?}, {bc:?}, {ac:?}"
            );
            if ab == Ordering::Less || bc == Ordering::Less {
                assert_eq!(
                    ac,
                    Ordering::Less,
                    "{name}: strict transitivity violated for ({a:?}, {b:?}, {c:?}): {ab:?}, {bc:?}, {ac:?}"
                );
            }
        }
        if ab == Ordering::Equal {
            assert_eq!(
                ac, bc,
                "{name}: triple equivalence congruence violated for ({a:?}, {b:?}, {c:?})"
            );
        }
    }
}

fn make_bls_entry(
    id: &str,
    sort_key: Option<&str>,
    version: Option<&str>,
    source: BlsEntrySource,
) -> BlsEntry {
    BlsEntry {
        id: id.to_string(),
        source,
        qualified_id: String::new(),
        title: format!("Title {id}"),
        version: version.map(str::to_string),
        machine_id: None,
        sort_key: sort_key.map(str::to_string),
        linux: "/boot/vmlinuz.wasm".to_string(),
        initrd: vec!["/boot/initrd.wasm".to_string()],
        options: vec!["ro".to_string()],
        architecture: Some("wasm32".to_string()),
    }
}

#[test]
fn vpick_and_bls_version_cmp_strict_weak_order_property_fuzz() {
    let mut rng = SplitMix64::new(0x5650_4943_4b5f_0001);

    // Build 120-element adversarial + PRNG corpus.
    let huge_a = format!("1.{}", "9".repeat(128));
    let huge_b = format!("1.1{}", "0".repeat(128));
    let huge_leading_zeros = format!("1.{}{}", "0".repeat(100), "42");
    let huge_plain = "1.42".to_string();
    let mut corpus: Vec<String> = vec![
        "",
        "0",
        "00",
        "000",
        "01",
        "1",
        "0001",
        "1.0",
        "1.0~",
        "1.0~~",
        "1.0~rc1",
        "1.0~rc02",
        "1.0~rc2",
        "1.0-1",
        "1.0-01",
        "1.0^",
        "1.0^1",
        "1.0^01",
        "1.0.0",
        "1.0.00",
        "1.0_1",
        "1.0+1",
        "1.0a",
        "1.0A",
        "1.00",
        "1.01",
        "1.1",
        "1.2",
        "1.10",
        "~",
        "-",
        "^",
        ".",
        "_",
        "+",
        "A",
        "Z",
        "a",
        "z",
        "1.0\u{00e9}",
        "1.0\u{2603}",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    corpus.push(huge_a);
    corpus.push(huge_b);
    corpus.push(huge_leading_zeros);
    corpus.push(huge_plain);

    const ALPHABET: &[u8] =
        b"0123456789000abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ~^._+-";
    while corpus.len() < 120 {
        let len = rng.gen_range(16);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = ALPHABET[rng.gen_range(ALPHABET.len())];
            s.push(b as char);
        }
        corpus.push(s);
    }
    assert_eq!(corpus.len(), 120);

    check_weak_order("compare_vpick_version", &corpus, &mut rng, compare_vpick_version);
    check_weak_order("compare_version_str", &corpus, &mut rng, compare_version_str);

    // Explicit systemd strverscmp rank chain:
    // ~ < End < - < ^ < . < _ < + < A..Z < a..z < 0..9
    // Use prefixes not ending in a digit and suffixes not starting with a digit so each
    // rank token forms an independent token boundary.
    let rank_tokens = ["~", "", "-", "^", ".", "_", "+", "A", "Z", "a", "z", "0", "9"];
    for (prefix, suffix) in [("", ""), ("1.", ""), ("1.0a", ""), ("", "x"), ("2.3-", "x4")] {
        // When suffix is non-empty, "" omits the token at this position so only include
        // End-of-string when suffix == "".
        let seq: Vec<String> = rank_tokens
            .iter()
            .filter(|t| suffix.is_empty() || !t.is_empty())
            .map(|t| format!("{prefix}{t}{suffix}"))
            .collect();
        for w in seq.windows(2) {
            assert_eq!(
                compare_vpick_version(&w[0], &w[1]),
                Ordering::Less,
                "rank chain violated: expected {:?} < {:?}",
                w[0],
                w[1]
            );
        }
    }

    // Leading-zero invariance and 200-digit > u128::MAX mathematical comparison.
    assert_eq!(compare_vpick_version("00042", "42"), Ordering::Equal);
    assert_eq!(compare_vpick_version("000", "0"), Ordering::Equal);
    assert_eq!(compare_version_str("00042", "42"), Ordering::Equal);
    assert_eq!(compare_version_str("000", "0"), Ordering::Equal);

    let big_200 = format!("9{}", "8".repeat(199));
    let big_200_plus_1 = format!("9{}9", "8".repeat(198));
    let big_200_zero_padded = format!("0000000{big_200}");
    assert_eq!(compare_vpick_version(&big_200, &big_200_zero_padded), Ordering::Equal);
    assert_eq!(compare_vpick_version(&big_200, &big_200_plus_1), Ordering::Less);
    assert_eq!(compare_version_str(&big_200, &big_200_zero_padded), Ordering::Equal);
    assert_eq!(compare_version_str(&big_200, &big_200_plus_1), Ordering::Less);

    // sort_bls_entries permutation invariance across 25 diverse records and 40 PRNG shuffles.
    let cloud_a = BlsEntrySource::Cloud {
        tenant: "acme".to_string(),
        volume_id: "vol-1".to_string(),
    };
    let cloud_b = BlsEntrySource::Cloud {
        tenant: "acme".to_string(),
        volume_id: "vol-2".to_string(),
    };
    let base_entries = vec![
        make_bls_entry("os-a.conf", Some("alpha"), Some("1.0"), BlsEntrySource::Local),
        make_bls_entry("os-a.conf", Some("alpha"), Some("1.0"), cloud_a.clone()),
        make_bls_entry("os-a.conf", Some("alpha"), Some("1.0"), cloud_b.clone()),
        make_bls_entry("os-b.conf", Some("alpha"), Some("1.01"), BlsEntrySource::Local),
        make_bls_entry("os-c.conf", Some("alpha"), Some("1.1"), BlsEntrySource::Local),
        make_bls_entry("os-d.conf", Some("alpha"), Some("1.10"), BlsEntrySource::Local),
        make_bls_entry("os-e.conf", Some("alpha"), Some("1.2"), BlsEntrySource::Local),
        make_bls_entry("os-f.conf", Some("alpha"), None, BlsEntrySource::Local),
        make_bls_entry("os-g.conf", Some("beta"), Some("2.0"), BlsEntrySource::Local),
        make_bls_entry("os-h.conf", Some("beta"), Some("2.0"), cloud_a.clone()),
        make_bls_entry("os-i.conf", Some("beta"), Some("2.00"), cloud_b.clone()),
        make_bls_entry("os-j.conf", Some("beta"), Some("10.0"), BlsEntrySource::Local),
        make_bls_entry("os-k.conf", Some("gamma"), Some("0.9"), BlsEntrySource::Local),
        make_bls_entry("os-l.conf", Some("gamma"), Some("0.09"), cloud_a.clone()),
        make_bls_entry("os-m.conf", None, Some("3.0"), BlsEntrySource::Local),
        make_bls_entry("os-n.conf", None, Some("3.00"), BlsEntrySource::Local),
        make_bls_entry("os-m.conf", None, Some("3.0"), cloud_a.clone()),
        make_bls_entry("os-o.conf", None, Some("2.9"), BlsEntrySource::Local),
        make_bls_entry("os-p.conf", None, Some("2.10"), BlsEntrySource::Local),
        make_bls_entry("os-q.conf", None, None, BlsEntrySource::Local),
        make_bls_entry("os-r.conf", None, None, cloud_b.clone()),
        make_bls_entry("os-s.conf", Some("alpha"), Some("1.000"), cloud_a),
        make_bls_entry("os-t.conf", Some("alpha"), Some("1.000"), BlsEntrySource::Local),
        make_bls_entry("os-u.conf", None, Some("01.02"), BlsEntrySource::Local),
        make_bls_entry("os-v.conf", None, Some("1.2"), cloud_b),
    ];
    assert_eq!(base_entries.len(), 25);

    let mut canonical = base_entries.clone();
    sort_bls_entries(&mut canonical);
    // Confirm entries with sort_key precede entries without sort_key.
    let first_none_idx = canonical
        .iter()
        .position(|e| e.sort_key.is_none())
        .expect("has entries without sort_key");
    assert!(canonical[..first_none_idx].iter().all(|e| e.sort_key.is_some()));
    assert!(canonical[first_none_idx..].iter().all(|e| e.sort_key.is_none()));
    // Confirm Local precedes Cloud on identical (sort_key, version, id).
    let pos_local = canonical
        .iter()
        .position(|e| e.id == "os-a.conf" && e.source == BlsEntrySource::Local)
        .unwrap();
    let pos_cloud = canonical
        .iter()
        .position(|e| e.id == "os-a.conf" && matches!(e.source, BlsEntrySource::Cloud { .. }))
        .unwrap();
    assert!(pos_local < pos_cloud);

    for trial in 0..40 {
        let mut perm = base_entries.clone();
        rng.shuffle(&mut perm);
        sort_bls_entries(&mut perm);
        assert_eq!(
            perm, canonical,
            "sort_bls_entries produced different order on permutation {trial}"
        );
    }
}

#[test]
fn vpick_filename_selector_and_validator_adversarial_fuzz() {
    // 1. All 34 UNSUPPORTED_VPICK_ARCHES rejected in all three forms.
    const ALL_UNSUPPORTED_ARCHES: &[&str] = &[
        "x86-64",
        "x86_64",
        "x86",
        "amd64",
        "i386",
        "i686",
        "arm64",
        "aarch64",
        "arm",
        "arm-be",
        "arm64-be",
        "riscv64",
        "riscv32",
        "s390x",
        "s390",
        "ppc64",
        "ppc64-le",
        "ppc64le",
        "ppc",
        "ppc-le",
        "loongarch64",
        "mips64",
        "mips64-le",
        "mips",
        "mips-le",
        "sparc64",
        "sparc",
        "ia64",
        "alpha",
        "m68k",
        "sh4",
        "parisc",
        "parisc64",
        "arc",
        "wasm64",
    ];
    assert_eq!(ALL_UNSUPPORTED_ARCHES.len(), 35);
    for arch in ALL_UNSUPPORTED_ARCHES {
        assert_eq!(
            parse_vpick_filename(&format!("demo_{arch}.raw"), "demo"),
            None,
            "bare unsupported arch {arch} must be rejected"
        );
        assert_eq!(
            parse_vpick_filename(&format!("demo_1.0_{arch}.raw"), "demo"),
            None,
            "versioned unsupported arch {arch} must be rejected"
        );
        assert_eq!(
            parse_vpick_filename(&format!("demo_1.0_{arch}_wasm32.raw"), "demo"),
            None,
            "trailing _wasm32 after unsupported arch {arch} must be rejected"
        );
    }

    // 2. Malformed vpick filenames, boundary lengths, and complex valid roundtrips.
    for bad in [
        "demo_1.0_wasm32_wasm32.raw",
        "demo_wasm32.raw",
        "demo_1.0_wasm32_2.raw",
        "demo_1.0_.raw",
        "demo_1__0.raw",
        ".demo_1.0.raw",
        "demo_1..0.raw",
        "../demo_1.0.raw",
        "sub/demo_1.0.raw",
        "sub\\demo_1.0.raw",
        "demo_1.0\0.raw",
        "demo_1.0 .raw",
        "demo_1.0\n.raw",
        "other_1.0.raw",
        "demo_.raw",
        "demo_-1.0.raw",
        "demo_+1.0.raw",
        "demo_~1.0.raw",
        "demo_^1.0.raw",
        "demo_.1.0.raw",
        "demo__1.0.raw",
        "demo_1.0.img",
    ] {
        assert_eq!(
            parse_vpick_filename(bad, "demo"),
            None,
            "malformed filename {bad:?} must be rejected"
        );
    }
    assert_eq!(parse_vpick_filename("demo.raw", "demo"), Some(String::new()));
    assert_eq!(parse_vpick_filename("demo_1.0.raw", "BAD_SLUG"), None);

    // Exact 128 vs 129 byte version length.
    let v128 = "1".repeat(128);
    let v129 = "1".repeat(129);
    assert_eq!(
        parse_vpick_filename(&format!("demo_{v128}.raw"), "demo"),
        Some(v128.clone())
    );
    assert_eq!(
        parse_vpick_filename(&format!("demo_{v128}_wasm32.raw"), "demo"),
        Some(v128.clone())
    );
    assert_eq!(
        parse_vpick_filename(&format!("demo_{v129}.raw"), "demo"),
        None
    );

    // Exact 255 vs 256 byte filename length (using 64-char slug + 128-char version? 64+1+128+11 = 204 <= 255;
    // test exact 255 vs 256 by padding slug to 64 and checking stem.len() == 255 vs 256).
    // Note: max valid slug is 64 and max valid version is 128, so max valid stem is 64+1+128+11 = 204;
    // still verify > 255 is strictly rejected before stripping.
    let stem_256 = format!("demo_{}.raw", "1".repeat(247));
    assert_eq!(stem_256.len(), 256);
    assert_eq!(parse_vpick_filename(&stem_256, "demo"), None);

    // Complex valid vpick versions roundtrip cleanly with and without _wasm32.raw.
    for ver in [
        "1.0~rc1+git2^patch3_4",
        "0.1-alpha+20261212",
        "2026.12.12_rev1~pre0^hotfix9",
        "a0-b1.c2_d3+e4~f5^g6",
    ] {
        assert!(valid_vpick_version(ver), "expected valid version {ver}");
        assert_eq!(
            parse_vpick_filename(&format!("demo-ext_{ver}.raw"), "demo-ext"),
            Some(ver.to_string())
        );
        assert_eq!(
            parse_vpick_filename(&format!("demo-ext_{ver}_wasm32.raw"), "demo-ext"),
            Some(ver.to_string())
        );
    }

    // 3. Contract consistency for valid_vpick_version (parity with os_image::valid_catalog_version).
    for bad_ver in [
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
        "1.0\u{00e9}",
        &v129,
    ] {
        assert!(
            !valid_vpick_version(bad_ver),
            "valid_vpick_version must reject {bad_ver:?}"
        );
    }
    assert!(valid_vpick_version(&v128));

    // 4. ExtSelector::parse & parse_ext_selectors adversarial matrix.
    let valid_selectors = [
        ExtSelector::None,
        ExtSelector::Include("devtools".to_string()),
        ExtSelector::Exclude("legacy-tools".to_string()),
        ExtSelector::PinVersion {
            name: "netcfg".to_string(),
            version: "1.0~rc1+git2^patch3_4".to_string(),
        },
    ];
    for sel in &valid_selectors {
        let tok = sel.to_token();
        assert_eq!(ExtSelector::parse(&tok), Ok(sel.clone()));
    }

    for bad_tok in [
        "",
        "-none",
        "none@1.0",
        "foo@-1.0",
        "foo@+1.0",
        "foo@_1.0",
        "foo@.1.0",
        "foo@~1.0",
        "foo@^1.0",
        "foo@1..0",
        "foo@",
        "@1.0",
        "-",
        "-foo@1.0",
        "foo\0bar",
        "foo bar",
        "foo\nbar",
        "UPPER",
        "-bad_slug",
        "bad_slug",
    ] {
        assert!(
            ExtSelector::parse(bad_tok).is_err(),
            "ExtSelector::parse must reject {bad_tok:?}"
        );
    }

    // Exact MAX_EXT_SELECTORS (256 ok vs 257 err).
    let list_256 = (0..MAX_EXT_SELECTORS)
        .map(|i| format!("ext-{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let parsed_256 = parse_ext_selectors(&format!("os.sysext={list_256}"), "os.sysext").unwrap();
    assert_eq!(parsed_256.len(), MAX_EXT_SELECTORS);

    let list_257 = (0..=MAX_EXT_SELECTORS)
        .map(|i| format!("ext-{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(parse_ext_selectors(&format!("os.sysext={list_257}"), "os.sysext").is_err());

    for bad_cmdline in [
        "os.sysext",
        "os.sysext=",
        "os.sysext=a,,b",
        "os.sysext=,a",
        "os.sysext=a,",
        "os.sysext=-none",
        "os.sysext=none@1.0",
        "os.sysext=foo@-1.0",
        "os.sysext=foo\0bar",
    ] {
        assert!(
            parse_ext_selectors(bad_cmdline, "os.sysext").is_err(),
            "parse_ext_selectors must reject {bad_cmdline:?}"
        );
    }
    assert!(parse_ext_selectors("os.sysext=foo", "").is_err());
    assert!(parse_ext_selectors("os.sysext=foo", "a=b").is_err());

    // 5. Pathological ReDoS resistance on bls_glob_match (500 stars vs 500-char non-match < 5ms).
    let stars_500 = format!("{}z", "*".repeat(500));
    let text_500 = "a".repeat(500);
    let t0 = Instant::now();
    assert!(!bls_glob_match(&stars_500, &text_500));
    assert!(
        t0.elapsed().as_millis() < 5,
        "bls_glob_match 500-star ReDoS took {:?}",
        t0.elapsed()
    );

    let alt_pat = format!("{}z", "*a".repeat(250));
    let t1 = Instant::now();
    assert!(!bls_glob_match(&alt_pat, &text_500));
    assert!(
        t1.elapsed().as_millis() < 5,
        "bls_glob_match alternating *a ReDoS took {:?}",
        t1.elapsed()
    );

    assert!(bls_glob_match(&"*".repeat(500), &text_500));
    assert!(bls_glob_match("os-?.?.conf", "os-1.2.conf"));
    assert!(!bls_glob_match("os-?.?.conf", "os-10.2.conf"));

    // 6. 500-iter PRNG byte/ASCII mutation fuzz over all parsers (panic-free + invariants).
    let mut rng = SplitMix64::new(0x5650_4943_4b5f_0002);
    const FUZZ_CHARS: &[u8] = b"0123456789abcXYZ-_+.^~@=,*/?\\\0\n\t :";
    for _ in 0..500 {
        let len = rng.gen_range(96);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            s.push(FUZZ_CHARS[rng.gen_range(FUZZ_CHARS.len())] as char);
        }
        if let Some(ver) = parse_vpick_filename(&s, "demo")
            && !ver.is_empty()
        {
            assert!(
                valid_vpick_version(&ver),
                "parse_vpick_filename returned invalid version {ver:?} from {s:?}"
            );
        }
        if let Ok(sel) = ExtSelector::parse(&s) {
            assert_eq!(ExtSelector::parse(&sel.to_token()), Ok(sel));
        }
        let cmdline = format!("quiet os.sysext={s} rw");
        if let Ok(sels) = parse_ext_selectors(&cmdline, "os.sysext") {
            assert!(sels.len() <= MAX_EXT_SELECTORS);
            for sel in sels {
                assert_eq!(ExtSelector::parse(&sel.to_token()), Ok(sel));
            }
        }
        let pat_len = rng.gen_range(32);
        let mut pat = String::with_capacity(pat_len);
        for _ in 0..pat_len {
            pat.push(FUZZ_CHARS[rng.gen_range(FUZZ_CHARS.len())] as char);
        }
        let _ = bls_glob_match(&pat, &s);
    }
}
