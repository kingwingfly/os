//! Adversarial & deterministic property/fuzz integration tests for `os-varlink`:
//! 1. `varlink_idl_depth_cycles_socket_path_and_prng_fuzz` (including H10 16k-type linear chain & MAX_IDL_MEMBERS)
//! 2. `varlink_framing_4mib_boundary_nul_and_chunked_reader_fuzz` (including L12 post-FrameTooLarge poisoning & traversal rejection)
//! 3. `varlink_authz_exhaustive_45_method_matrix_and_dispatch_fuzz` (including H7 OSCR/OSTC1 unit-scoped decrypt oracle & M10 fail-closed checks)
//! 4. `varlink_openapi_determinism_and_ref_closure`

use abi::socket::UNIX_PATH_MAX;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ml_dsa::Keypair;
use os_cloud_iam::iam::{
    CustomRoleRecord, IamBindingRecord, IamDenyPolicyRecord, IamDenyRule, PERM_VARLINK_BOOT_FACTORY_RESET,
    PERM_VARLINK_BOOT_MANAGE, PERM_VARLINK_BOOT_READ, PERM_VARLINK_CREDS_MANAGE,
    PERM_VARLINK_CREDS_READ, PERM_VARLINK_EXT_MANAGE, PERM_VARLINK_EXT_READ,
    PERM_VARLINK_HOME_MANAGE, PERM_VARLINK_HOME_READ, PERM_VARLINK_INTROSPECT,
    PERM_VARLINK_MANAGER_MANAGE, PERM_VARLINK_MANAGER_READ, PERM_VARLINK_REPART_MANAGE,
    PERM_VARLINK_REPART_READ, PERM_VARLINK_SYSUPDATE_MANAGE, PERM_VARLINK_SYSUPDATE_READ,
    ROLE_OWNER,
};
use os_cloud_iam::identity::{JWT_ALG_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LEN};
use os_varlink::authz::{
    AUTHZ_MATRIX, LocalRule, ML_DSA_87_SIGNATURE_LEN, PeerCred, RemoteAuthContext, SaKeyEntry,
    authorize_local, authorize_remote, verify_jws_ml_dsa_87,
};
use os_varlink::dispatch::{ServiceMeta, VarlinkService};
use os_varlink::framing::{
    ERR_INVALID_PARAMETER, ERR_PERMISSION_DENIED, FrameError, MAX_BEARER_JWT_BYTES,
    MAX_VARLINK_FRAME_BYTES, REMOTE_AUTH_PARAM_KEY, RemoteAuthEnvelope, RemoteTransportPreamble,
    VarlinkCall, VarlinkError, VarlinkFrameReader, VarlinkReply, VarlinkResponse,
    attach_remote_auth, decode_call_frame, decode_frame, decode_frame_bytes, decode_response_frame,
    drain_wire_frames, encode_frame, encode_frame_bytes, read_frame_raw, split_qualified_method,
};
use os_varlink::idl::{
    MAX_IDL_BYTES, MAX_IDL_MEMBERS, MAX_IDL_NESTING_DEPTH, ORG_VARLINK_SERVICE_INTERFACE,
    VARLINK_SOCKET_DIR, all_builtin_interfaces, builtin_idl_source, parse_idl, valid_interface_name,
    validate_interface, validated_socket_path_for_interface,
};
use os_varlink::openapi::generate_openapi_3_1;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader, Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Shared Pure-Rust Deterministic PRNG & Mutator Harness (SplitMix64)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn mutate_bytes(&mut self, seed_corpus: &[u8]) -> Vec<u8> {
        const INTERESTING_U32: [u32; 8] = [
            0,
            1,
            0x7f,
            0xff,
            0xffff,
            0x7fff_ffff,
            0xffff_fffe,
            u32::MAX,
        ];
        let mut buf = seed_corpus.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] ^= 1u8 << self.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let i = self.next_usize(buf.len());
                    buf[i] = self.next_u8();
                }
                2 if buf.len() >= 4 => {
                    let i = self.next_usize(buf.len() - 3);
                    let v = INTERESTING_U32[self.next_usize(INTERESTING_U32.len())];
                    let bytes = if self.next_usize(2) == 0 {
                        v.to_be_bytes()
                    } else {
                        v.to_le_bytes()
                    };
                    buf[i..i + 4].copy_from_slice(&bytes);
                }
                3 if !buf.is_empty() => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                4 => {
                    let extra = 1 + self.next_usize(32);
                    let start = buf.len();
                    buf.resize(start + extra, 0);
                    self.fill_bytes(&mut buf[start..]);
                }
                _ if buf.len() >= 2 => {
                    let a = self.next_usize(buf.len());
                    let b = self.next_usize(buf.len());
                    buf.swap(a, b);
                }
                _ => {}
            }
        }
        buf
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

// ---------------------------------------------------------------------------
// Suite 1: IDL Depth, Cycles, H10 Linear Chains, Socket Path & PRNG Fuzzer
// ---------------------------------------------------------------------------

#[test]
fn varlink_idl_depth_cycles_socket_path_and_prng_fuzz() {
    assert_eq!(MAX_IDL_NESTING_DEPTH, 32);
    assert_eq!(MAX_IDL_BYTES, 262_144);
    assert_eq!(MAX_IDL_MEMBERS, 2048);

    // 1. Exact MAX_IDL_NESTING_DEPTH == 32 boundary across all 4 recursive wrappers.
    //    `parse_struct_or_enum_body(0)` -> `parse_type_expr(1)` -> ... -> leaf at depth 32 (Ok) vs 33 (Err).
    let arr_ok = format!(
        "interface org.example.Arr\ntype T (v: {}string)\n",
        "[]".repeat(MAX_IDL_NESTING_DEPTH - 1)
    );
    let arr_err = format!(
        "interface org.example.Arr\ntype T (v: {}string)\n",
        "[]".repeat(MAX_IDL_NESTING_DEPTH)
    );
    assert!(parse_idl(&arr_ok).is_ok(), "array nesting depth 32 must succeed");
    assert!(parse_idl(&arr_err).is_err(), "array nesting depth 33 must fail");

    let map_ok = format!(
        "interface org.example.Map\ntype T (v: {}int)\n",
        "[string]".repeat(MAX_IDL_NESTING_DEPTH - 1)
    );
    let map_err = format!(
        "interface org.example.Map\ntype T (v: {}int)\n",
        "[string]".repeat(MAX_IDL_NESTING_DEPTH)
    );
    assert!(parse_idl(&map_ok).is_ok(), "map nesting depth 32 must succeed");
    assert!(parse_idl(&map_err).is_err(), "map nesting depth 33 must fail");

    // Alternating `?[string][]` (3 wrappers per cycle; 10 cycles = 30 + `?` = 31 wrappers -> leaf at 32).
    let alt_ok = format!(
        "interface org.example.Alt\ntype T (v: {}?bool)\n",
        "?[string][]".repeat(10)
    );
    let alt_err = format!(
        "interface org.example.Alt\ntype T (v: {}?[]bool)\n",
        "?[string][]".repeat(10)
    );
    assert!(parse_idl(&alt_ok).is_ok(), "alternating nesting depth 32 must succeed");
    assert!(parse_idl(&alt_err).is_err(), "alternating nesting depth 33 must fail");

    // Inline structs increment depth by 2 per level (`parse_type_expr` + `parse_struct_or_enum_body`):
    // 15 inline structs + 1 `[]` puts `string` at depth 1 + 15*2 + 1 = 32 (Ok); + 2 `[]` puts it at 33 (Err).
    let open_15 = "(a: ".repeat(15);
    let close_15 = ")".repeat(15);
    let struct_ok = format!("interface org.example.St\ntype T (a: {open_15}[]string{close_15})\n");
    let struct_err = format!("interface org.example.St\ntype T (a: {open_15}[][]string{close_15})\n");
    assert!(parse_idl(&struct_ok).is_ok(), "inline struct nesting depth 32 must succeed");
    assert!(parse_idl(&struct_err).is_err(), "inline struct nesting depth 33 must fail");

    // 2. Exact MAX_IDL_BYTES boundary (262_144 Ok vs 262_145 Err).
    let base = "interface org.example.Size\nmethod Ping() -> ()\n# ";
    let pad_ok = format!("{base}{}", "a".repeat(MAX_IDL_BYTES - base.len()));
    assert_eq!(pad_ok.len(), MAX_IDL_BYTES);
    assert!(parse_idl(&pad_ok).is_ok(), "exact MAX_IDL_BYTES must succeed");
    let pad_err = format!("{pad_ok}a");
    assert_eq!(pad_err.len(), MAX_IDL_BYTES + 1);
    assert!(parse_idl(&pad_err).is_err(), "MAX_IDL_BYTES + 1 must fail");

    // 3. Embedded NUL at byte 0, mid-identifier, inside `# comment`, and at EOF.
    for (label, src) in [
        ("nul_byte_0", "\0interface org.example.Nul\nmethod Ping() -> ()"),
        ("nul_mid_ident", "interface org.example.Nul\nmethod Pi\0ng() -> ()"),
        ("nul_in_comment", "interface org.example.Nul\n# hi\0there\nmethod Ping() -> ()"),
        ("nul_at_eof", "interface org.example.Nul\nmethod Ping() -> ()\0"),
    ] {
        assert!(parse_idl(src).is_err(), "embedded NUL ({label}) must fail");
    }

    // 4. Type-cycle matrix (direct self-cycle, 3-node mutual cycle, cycle through inline struct)
    //    AND legal recursive types (`?A`, `[]A`, `[string]A`) through `generate_openapi_3_1`.
    for (label, src) in [
        ("self_cycle", "interface org.example.Cyc\ntype A (a: A)\n"),
        (
            "three_node_cycle",
            "interface org.example.Cyc\ntype A (b: B)\ntype B (c: C)\ntype C (a: A)\n",
        ),
        (
            "inline_struct_cycle",
            "interface org.example.Cyc\ntype A (x: (y: B))\ntype B (a: A)\n",
        ),
    ] {
        assert!(parse_idl(src).is_err(), "cyclic type ({label}) must fail");
    }

    let legal_rec = parse_idl(
        "interface org.example.Rec\n\
         type Node (self_opt: ?Node, kids: []Node, by_key: [string]Node)\n\
         method Walk(root: Node) -> (out: ?Node)\n",
    )
    .expect("nullable/array/map recursive type must parse and validate");
    validate_interface(&legal_rec).expect("validate_interface must pass on legal recursion");
    let rec_spec = generate_openapi_3_1(&[&legal_rec], "Rec", "1.0.0");
    assert!(
        rec_spec["components"]["schemas"]["org.example.Rec.Node"].is_object(),
        "OpenAPI generation must terminate and emit recursive schema"
    );

    // 5. H10: Adversarial 16,000-type linear chain (< 256 KiB using compact base-36 names) MUST
    //    fail cleanly via MAX_IDL_MEMBERS with ZERO stack overflow; exact MAX_IDL_MEMBERS (2048)
    //    acyclic chain MUST succeed with iterative DFS; 2048-node cyclic chain MUST fail cycle
    //    detection; 2049 members MUST fail.
    fn compact_type_name(n: usize) -> String {
        const FIRST: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const REST: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        if n < 26 {
            return (FIRST[n] as char).to_string();
        }
        let n2 = n - 26;
        if n2 < 26 * 62 {
            return format!("{}{}", FIRST[n2 / 62] as char, REST[n2 % 62] as char);
        }
        let n3 = n2 - 26 * 62;
        format!(
            "{}{}{}",
            FIRST[n3 / (62 * 62)] as char,
            REST[(n3 / 62) % 62] as char,
            REST[n3 % 62] as char,
        )
    }
    let mut chain_16k = String::from("interface org.example.Chain16k\n");
    for i in 0..16_000usize {
        if i + 1 < 16_000 {
            chain_16k.push_str(&format!(
                "type {}(a:{})\n",
                compact_type_name(i),
                compact_type_name(i + 1)
            ));
        } else {
            chain_16k.push_str(&format!("type {}(a:int)\n", compact_type_name(i)));
        }
    }
    assert!(
        chain_16k.len() <= MAX_IDL_BYTES,
        "16k chain fixture fits within MAX_IDL_BYTES ({})",
        chain_16k.len()
    );
    assert!(
        parse_idl(&chain_16k).is_err(),
        "16k-type chain must be rejected cleanly without stack overflow"
    );

    let mut chain_exact = String::from("interface org.example.ChainExact\n");
    for i in 0..MAX_IDL_MEMBERS {
        if i + 1 < MAX_IDL_MEMBERS {
            chain_exact.push_str(&format!("type T{i}(a:T{})\n", i + 1));
        } else {
            chain_exact.push_str(&format!("type T{i}(a:int)\n"));
        }
    }
    let parsed_exact = parse_idl(&chain_exact)
        .expect("exact MAX_IDL_MEMBERS acyclic linear chain must parse & validate iteratively");
    assert_eq!(parsed_exact.types.len(), MAX_IDL_MEMBERS);

    let mut chain_exact_cycle = String::from("interface org.example.ChainCycle\n");
    for i in 0..MAX_IDL_MEMBERS {
        let next = (i + 1) % MAX_IDL_MEMBERS;
        chain_exact_cycle.push_str(&format!("type T{i}(a:T{next})\n"));
    }
    assert!(
        parse_idl(&chain_exact_cycle).is_err(),
        "2048-node direct cycle must fail iteratively without stack overflow"
    );

    let chain_over = format!("{chain_exact}method Extra() -> ()\n");
    assert!(
        parse_idl(&chain_over).is_err(),
        "MAX_IDL_MEMBERS + 1 must be rejected"
    );

    // 6. Lexical/comment edge cases: CRLF, EOF without newline, blank line detaching doc comments,
    //    contextual keywords as field/enum names vs rejected as type/method/error names.
    let lex_src = "# detached comment\r\n\r\n# attached iface doc\r\ninterface org.example.Lex\r\n\
                   # detached member\r\n\r\n# attached enum\r\n\
                   type KwEnum (type, method, error, interface, bool, int, float, string, object)\r\n\
                   type KwStruct (type: string, method: int, error: bool, interface: float, object: object)\r\n\
                   method Check(string: string) -> (bool: bool)";
    let lex_def = parse_idl(lex_src).expect("CRLF, no trailing newline, and contextual keywords must parse");
    assert_eq!(lex_def.doc.as_deref(), Some("attached iface doc"));
    assert_eq!(
        lex_def.find_type("KwEnum").unwrap().doc.as_deref(),
        Some("attached enum")
    );
    for kw in ["type", "method", "error", "interface", "bool", "int", "float", "string", "object"] {
        assert!(
            parse_idl(&format!("interface org.example.Bad\ntype {kw} (x: int)\n")).is_err(),
            "reserved keyword '{kw}' must be rejected as type name"
        );
        assert!(
            parse_idl(&format!("interface org.example.Bad\nmethod {kw}() -> ()\n")).is_err(),
            "reserved keyword '{kw}' must be rejected as method name"
        );
        assert!(
            parse_idl(&format!("interface org.example.Bad\nerror {kw}()\n")).is_err(),
            "reserved keyword '{kw}' must be rejected as error name"
        );
    }
    // Comment between field name and `:` must not panic (fails deterministically as unexpected `#`).
    assert!(
        parse_idl("interface org.example.Cmt\ntype A (x # cmt\n: int)\n").is_err(),
        "comment between field name and ':' must fail cleanly"
    );

    // 7. `valid_interface_name` & `validated_socket_path_for_interface` UNIX_PATH_MAX boundary.
    //    Prefix is `"/run/systemd/"` (13 bytes). Max valid socket path length is `UNIX_PATH_MAX` (108 bytes).
    let prefix_len = VARLINK_SOCKET_DIR.len() + 1;
    let exact_iface_len = UNIX_PATH_MAX - prefix_len;
    let ok_iface = format!("org.{}", "a".repeat(exact_iface_len - 4));
    assert_eq!(format!("{VARLINK_SOCKET_DIR}/{ok_iface}").len(), UNIX_PATH_MAX);
    assert!(valid_interface_name(&ok_iface));
    assert!(
        validated_socket_path_for_interface(&ok_iface).is_ok(),
        "exact UNIX_PATH_MAX socket path must succeed"
    );

    let too_long_sock_iface = format!("org.{}", "a".repeat(exact_iface_len - 3));
    assert_eq!(
        format!("{VARLINK_SOCKET_DIR}/{too_long_sock_iface}").len(),
        UNIX_PATH_MAX + 1
    );
    assert!(valid_interface_name(&too_long_sock_iface));
    assert!(
        validated_socket_path_for_interface(&too_long_sock_iface).is_err(),
        "UNIX_PATH_MAX + 1 socket path must fail"
    );

    let valid_255 = format!("org.{}", "b".repeat(251));
    assert_eq!(valid_255.len(), 255);
    assert!(valid_interface_name(&valid_255));
    assert!(validated_socket_path_for_interface(&valid_255).is_err());

    for bad in [
        "",
        "single",
        ".org.foo",
        "org.foo.",
        "-org.foo",
        "org.-foo",
        "org.foo-",
        "Org.foo",
        "org..foo",
        "org.a--b",
        "org.foo/bar",
        "../etc.passwd",
    ] {
        assert!(!valid_interface_name(bad), "invalid interface name '{bad}' must be rejected");
        assert!(validated_socket_path_for_interface(bad).is_err());
    }

    // 8. 500-iter deterministic PRNG grammar + byte-mutation fuzzer over `parse_idl`.
    let seed = 0x5641_524c_0001u64;
    let mut rng = Rng::new(seed);
    let builtin_sources: Vec<&str> = all_builtin_interfaces()
        .iter()
        .map(|d| builtin_idl_source(&d.name).unwrap())
        .collect();
    let prims = ["bool", "int", "float", "string", "object"];

    for iter in 0..500usize {
        let candidate = if iter % 2 == 0 {
            // Byte-mutated builtin IDL.
            let base_src = builtin_sources[rng.next_usize(builtin_sources.len())];
            let mutated = rng.mutate_bytes(base_src.as_bytes());
            String::from_utf8_lossy(&mutated).into_owned()
        } else {
            // Random grammar production.
            let mut s = format!("interface org.fuzz.I{iter}\n");
            let n_types = rng.next_usize(4);
            for t in 0..n_types {
                let mut f_ty = prims[rng.next_usize(prims.len())].to_owned();
                for _ in 0..rng.next_usize(4) {
                    f_ty = match rng.next_usize(3) {
                        0 => format!("[]{f_ty}"),
                        1 => format!("[string]{f_ty}"),
                        _ => format!("?{f_ty}"),
                    };
                }
                s.push_str(&format!("type T{t} (f0: {f_ty})\n"));
            }
            let ret_ty = if n_types > 0 && rng.next_usize(2) == 0 {
                format!("?T{}", rng.next_usize(n_types))
            } else {
                prims[rng.next_usize(prims.len())].to_owned()
            };
            s.push_str(&format!("method M0(x: string) -> (y: {ret_ty})\n"));
            s.push_str("error E0(msg: string)\n");
            if rng.next_usize(3) == 0 {
                let mutated = rng.mutate_bytes(s.as_bytes());
                String::from_utf8_lossy(&mutated).into_owned()
            } else {
                s
            }
        };

        if let Ok(iface) = parse_idl(&candidate) {
            validate_interface(&iface).unwrap_or_else(|e| {
                panic!("seed={seed:#x} iter={iter}: parsed IDL failed validate_interface: {e}")
            });
            let oas = generate_openapi_3_1(&[&iface], "Fuzz", "0.0.1");
            assert_eq!(
                oas["openapi"], "3.1.0",
                "seed={seed:#x} iter={iter}: OpenAPI projection must emit 3.1.0"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Suite 2: 4 MiB Framing Boundary, Embedded NUL, Chunked Reader & L12 Poison
// ---------------------------------------------------------------------------

struct AdversarialChunkReader {
    data: Vec<u8>,
    pos: usize,
    mode: ChunkMode,
    rng: Rng,
    calls: usize,
}

enum ChunkMode {
    OneByte,
    PrngWithInterrupts,
}

impl Read for AdversarialChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        if matches!(self.mode, ChunkMode::PrngWithInterrupts) && self.calls.is_multiple_of(5) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
        }
        let max_take = match self.mode {
            ChunkMode::OneByte => 1,
            ChunkMode::PrngWithInterrupts => 1 + self.rng.next_usize(17),
        };
        let n = max_take.min(buf.len()).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn varlink_framing_4mib_boundary_nul_and_chunked_reader_fuzz() {
    assert_eq!(MAX_VARLINK_FRAME_BYTES, 4 * 1024 * 1024);

    // 1. Exact 4 MiB boundary: 4_194_303 payload + NUL (4_194_304 total) Ok vs +1 byte Err across ALL 4 APIs.
    let ok_payload = vec![b'a'; MAX_VARLINK_FRAME_BYTES - 1];
    let ok_wire = encode_frame_bytes(&ok_payload).expect("4_194_303 payload must encode");
    assert_eq!(ok_wire.len(), MAX_VARLINK_FRAME_BYTES);
    assert_eq!(decode_frame_bytes(&ok_wire).unwrap().len(), ok_payload.len());

    let mut br_ok = BufReader::new(Cursor::new(ok_wire.clone()));
    assert_eq!(read_frame_raw(&mut br_ok).unwrap().unwrap().len(), ok_payload.len());
    assert_eq!(read_frame_raw(&mut br_ok).unwrap(), None);

    let mut acc_ok = ok_wire.clone();
    let drained_ok = drain_wire_frames(&mut acc_ok).unwrap();
    assert_eq!(drained_ok.len(), 1);
    assert_eq!(drained_ok[0].len(), MAX_VARLINK_FRAME_BYTES);
    assert!(acc_ok.is_empty());

    let too_big_payload = vec![b'a'; MAX_VARLINK_FRAME_BYTES];
    assert!(matches!(
        encode_frame_bytes(&too_big_payload),
        Err(FrameError::FrameTooLarge { max }) if max == MAX_VARLINK_FRAME_BYTES
    ));
    let mut too_big_wire = too_big_payload.clone();
    too_big_wire.push(0);
    assert_eq!(too_big_wire.len(), MAX_VARLINK_FRAME_BYTES + 1);
    assert!(matches!(
        decode_frame_bytes(&too_big_wire),
        Err(FrameError::FrameTooLarge { max }) if max == MAX_VARLINK_FRAME_BYTES
    ));
    let mut br_big = BufReader::new(Cursor::new(too_big_wire.clone()));
    assert!(matches!(
        read_frame_raw(&mut br_big),
        Err(FrameError::FrameTooLarge { max }) if max == MAX_VARLINK_FRAME_BYTES
    ));
    let mut acc_big = too_big_wire.clone();
    assert!(matches!(
        drain_wire_frames(&mut acc_big),
        Err(FrameError::FrameTooLarge { max }) if max == MAX_VARLINK_FRAME_BYTES
    ));
    assert!(acc_big.is_empty(), "drain_wire_frames must clear oversized buffer");

    // 2. Incremental `drain_wire_frames`: 4_194_303 non-NUL -> Ok(vec![]); +1 non-NUL -> Err & cleared;
    //    vs +NUL -> Ok(1 frame); valid frame + bare NUL -> Err(EmptyFrame).
    let mut inc_err = vec![b'b'; MAX_VARLINK_FRAME_BYTES - 1];
    assert!(drain_wire_frames(&mut inc_err).unwrap().is_empty());
    assert_eq!(inc_err.len(), MAX_VARLINK_FRAME_BYTES - 1);
    inc_err.push(b'b');
    assert!(matches!(
        drain_wire_frames(&mut inc_err),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(inc_err.is_empty());

    let mut inc_ok = vec![b'b'; MAX_VARLINK_FRAME_BYTES - 1];
    assert!(drain_wire_frames(&mut inc_ok).unwrap().is_empty());
    inc_ok.push(0);
    assert_eq!(drain_wire_frames(&mut inc_ok).unwrap().len(), 1);
    assert!(inc_ok.is_empty());

    let mut valid_plus_bare_nul = encode_frame(&VarlinkCall::empty("org.varlink.service.GetInfo")).unwrap();
    valid_plus_bare_nul.push(0);
    assert!(matches!(
        drain_wire_frames(&mut valid_plus_bare_nul),
        Err(FrameError::EmptyFrame)
    ));

    // 3. L12: Post-`FrameTooLarge` poisoning on `VarlinkFrameReader` + `split_qualified_method` traversal check.
    let mut poisoned_stream = vec![b'z'; MAX_VARLINK_FRAME_BYTES + 128];
    poisoned_stream.push(0);
    poisoned_stream.extend_from_slice(
        &encode_frame(&VarlinkCall::empty("org.varlink.service.GetInfo")).unwrap(),
    );
    let mut frame_reader = VarlinkFrameReader::new(Cursor::new(poisoned_stream));
    assert!(!frame_reader.is_poisoned());
    assert!(matches!(
        frame_reader.read_call(),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(frame_reader.is_poisoned(), "reader must latch poisoned state after FrameTooLarge");
    // Subsequent reads MUST continue failing closed with FrameTooLarge instead of parsing tail bytes!
    assert!(matches!(
        frame_reader.read_call(),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        frame_reader.read_next::<Value>(),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        frame_reader.read_response(),
        Err(FrameError::FrameTooLarge { .. })
    ));

    for bad_method in [
        "../../etc/foo.Bar",
        "io.systemd..Manager.ListUnits",
        "IO.systemd.Manager.ListUnits",
        "systemd.ListUnits",
        "io.systemd.Manager.listUnits",
        "io.systemd.Manager.",
        "io.systemd.Manager.List Units",
        "io.systemd.Manager.List\0Units",
    ] {
        assert!(
            split_qualified_method(bad_method).is_none(),
            "invalid/traversal qualified method '{bad_method}' must be rejected"
        );
    }

    // 4. `read_frame_raw` with 1-byte chunks & PRNG chunks + EINTR retries.
    let calls = vec![
        VarlinkCall::empty("org.varlink.service.GetInfo"),
        VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "nginx.service" })),
        VarlinkCall::new("io.systemd.Home.Inspect", json!({ "user": "alice" })),
    ];
    let mut pipelined = Vec::new();
    for c in &calls {
        pipelined.extend_from_slice(&encode_frame(c).unwrap());
    }

    for (label, mode) in [
        ("1-byte", ChunkMode::OneByte),
        ("prng+eintr", ChunkMode::PrngWithInterrupts),
    ] {
        let mut r = VarlinkFrameReader::new(AdversarialChunkReader {
            data: pipelined.clone(),
            pos: 0,
            mode,
            rng: Rng::new(0xF8A1_0002),
            calls: 0,
        });
        let mut decoded = Vec::new();
        while let Some(c) = r.read_call().unwrap_or_else(|e| panic!("{label}: {e}")) {
            decoded.push(c);
        }
        assert_eq!(decoded, calls, "chunked decode mismatch for {label}");
    }

    // 5. Embedded NUL, invalid UTF-8 (overlong, truncated multi-byte, UTF-16 surrogate),
    //    and `deny_unknown_fields` on all 5 wire structs.
    assert!(matches!(
        decode_frame_bytes(b"{\"a\":1}\0{\"b\":2}\0"),
        Err(FrameError::EmbeddedNul)
    ));
    for (label, bad_utf8) in [
        ("overlong", b"\xc0\xaf\0".as_slice()),
        ("truncated_multibyte", b"\xe2\x82\0".as_slice()),
        ("utf16_surrogate", b"\xed\xa0\x80\0".as_slice()),
    ] {
        assert!(
            matches!(decode_frame_bytes(bad_utf8), Err(FrameError::InvalidUtf8(_))),
            "invalid UTF-8 ({label}) must fail"
        );
    }

    assert!(decode_call_frame(b"{\"method\":\"org.varlink.service.GetInfo\",\"extra\":1}\0").is_err());
    assert!(decode_response_frame(b"{\"parameters\":{},\"extra\":1}\0").is_err());
    assert!(decode_response_frame(b"{\"error\":\"io.systemd.Error\",\"parameters\":{},\"extra\":1}\0").is_err());
    assert!(decode_frame::<RemoteAuthEnvelope>(b"{\"bearer_jwt\":\"a.b.c\",\"extra\":1}\0").is_err());
    assert!(decode_frame::<RemoteTransportPreamble>(b"{\"auth\":{\"bearer_jwt\":\"a.b.c\"},\"extra\":1}\0").is_err());

    // 6. All 8 combinations of `(more, oneway, upgrade)` flags.
    for mask in 0u8..8 {
        let more = (mask & 1) != 0;
        let oneway = (mask & 2) != 0;
        let upgrade = (mask & 4) != 0;
        let mut call = VarlinkCall::empty("org.varlink.service.GetInfo");
        call.more = more;
        call.oneway = oneway;
        call.upgrade = upgrade;
        let wire = encode_frame(&call).unwrap();
        let expected_ok = u8::from(more) + u8::from(oneway) + u8::from(upgrade) <= 1;
        assert_eq!(
            decode_call_frame(&wire).is_ok(),
            expected_ok,
            "flag combo (more={more}, oneway={oneway}, upgrade={upgrade})"
        );
    }

    // Non-object parameters / response; response containing BOTH `"error"` and `"continues": true`.
    assert!(decode_call_frame(b"{\"method\":\"org.varlink.service.GetInfo\",\"parameters\":[1,2]}\0").is_err());
    assert!(decode_response_frame(b"[1,2,3]\0").is_err());
    assert!(decode_response_frame(b"{\"parameters\":42}\0").is_err());
    assert!(decode_response_frame(b"{\"error\":\"io.systemd.Error\",\"parameters\":42}\0").is_err());
    assert!(
        decode_response_frame(
            b"{\"error\":\"io.systemd.Error\",\"parameters\":{},\"continues\":true}\0"
        )
        .is_err(),
        "response with both error and continues:true must be rejected"
    );

    // 7. `RemoteAuthEnvelope` exact length boundaries and control/whitespace rejection.
    let ok_env = RemoteAuthEnvelope {
        bearer_jwt: "a".repeat(MAX_BEARER_JWT_BYTES),
        org_id: Some("o".repeat(128)),
        target_host: Some("h".repeat(256)),
    };
    assert!(ok_env.validate().is_ok());

    for (label, bad_env) in [
        (
            "jwt_too_long",
            RemoteAuthEnvelope {
                bearer_jwt: "a".repeat(MAX_BEARER_JWT_BYTES + 1),
                org_id: None,
                target_host: None,
            },
        ),
        (
            "jwt_whitespace",
            RemoteAuthEnvelope {
                bearer_jwt: "a.b c".into(),
                org_id: None,
                target_host: None,
            },
        ),
        (
            "jwt_nul",
            RemoteAuthEnvelope {
                bearer_jwt: "a\0b".into(),
                org_id: None,
                target_host: None,
            },
        ),
        (
            "org_too_long",
            RemoteAuthEnvelope {
                bearer_jwt: "a.b.c".into(),
                org_id: Some("o".repeat(129)),
                target_host: None,
            },
        ),
        (
            "org_space",
            RemoteAuthEnvelope {
                bearer_jwt: "a.b.c".into(),
                org_id: Some("org:a b".into()),
                target_host: None,
            },
        ),
        (
            "host_too_long",
            RemoteAuthEnvelope {
                bearer_jwt: "a.b.c".into(),
                org_id: None,
                target_host: Some("h".repeat(257)),
            },
        ),
        (
            "host_ctrl",
            RemoteAuthEnvelope {
                bearer_jwt: "a.b.c".into(),
                org_id: None,
                target_host: Some("node\n1".into()),
            },
        ),
    ] {
        assert!(
            bad_env.validate().is_err(),
            "RemoteAuthEnvelope ({label}) must fail validation"
        );
    }

    // 8. 200-iter PRNG decode fuzz loop (zero panics).
    let seed = 0xF8A1_0009u64;
    let mut rng = Rng::new(seed);
    let seed_frames = [
        encode_frame(&VarlinkCall::empty("org.varlink.service.GetInfo")).unwrap(),
        VarlinkResponse::Reply(VarlinkReply::ok(json!({ "ok": true }))).encode_frame().unwrap(),
        VarlinkResponse::Error(VarlinkError::permission_denied("no")).encode_frame().unwrap(),
    ];
    for iter in 0..200usize {
        let seed_idx = rng.next_usize(seed_frames.len());
        let mutated = rng.mutate_bytes(&seed_frames[seed_idx]);
        let _ = decode_frame_bytes(&mutated);
        let _ = decode_call_frame(&mutated);
        let _ = decode_response_frame(&mutated);
        let mut buf = mutated.clone();
        let _ = drain_wire_frames(&mut buf);
        let mut reader = VarlinkFrameReader::new(Cursor::new(mutated));
        let _ = reader.read_call();
        assert!(iter < 200, "seed={seed:#x} iter={iter}");
    }
}

// ---------------------------------------------------------------------------
// Suite 3: Exhaustive 45-Method AuthZ Matrix, H7 Decrypt Oracle, M10 & Dispatch
// ---------------------------------------------------------------------------

struct FastSaFixture {
    sk: ml_dsa::SigningKey<ml_dsa::MlDsa87>,
    entry: SaKeyEntry,
}

impl FastSaFixture {
    fn new(seed_byte: u8, org_slug: &str, sa_slug: &str, kid: &str) -> Self {
        let dsa_seed = ml_dsa::Seed::from([seed_byte; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk_bytes = sk.verifying_key().encode();
        assert_eq!(pk_bytes.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        let pub_b64 = URL_SAFE_NO_PAD.encode(pk_bytes.as_slice());
        let entry = SaKeyEntry {
            kid: kid.to_owned(),
            sa_id: format!("sa:{org_slug}:{sa_slug}"),
            sa_email: format!("{sa_slug}@{org_slug}.sa.os"),
            principal: format!("serviceAccount:{org_slug}:{sa_slug}"),
            org_id: format!("org:{org_slug}"),
            ml_dsa_87_pub_b64: pub_b64,
            extra_principals: Vec::new(),
            revoked: false,
            expires_at: None,
            sa_disabled: false,
        };
        Self { sk, entry }
    }

    fn sign_with_typ(&self, typ: &str, claims: &Value) -> String {
        let header = json!({
            "alg": JWT_ALG_ML_DSA_87,
            "typ": typ,
            "kid": self.entry.kid,
        });
        let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{hdr_b64}.{pay_b64}");
        let sig = self
            .sk
            .expanded_key()
            .sign_deterministic(signing_input.as_bytes(), b"")
            .expect("deterministic ML-DSA-87 sign");
        let sig_bytes = sig.encode();
        assert_eq!(sig_bytes.len(), ML_DSA_87_SIGNATURE_LEN);
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig_bytes.as_slice()))
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_with_typ("JWT", claims)
    }
}

fn build_synthetic_oscr_v1_b64(unit_name: Option<&str>) -> String {
    let mut blob = vec![0u8; 80];
    blob[0..4].copy_from_slice(b"OSCR");
    blob[4..6].copy_from_slice(&1u16.to_be_bytes());
    let flags: u16 = if unit_name.is_some() { 1 << 1 } else { 0 };
    blob[6..8].copy_from_slice(&flags.to_be_bytes());
    blob[8] = 1; // ML-KEM-1024
    blob[9] = 1; // HKDF-SHA-384
    blob[10] = 1; // AES-256-GCM
    blob[11] = 1; // Host scope
    if let Some(u) = unit_name {
        let len = u16::try_from(u.len()).unwrap();
        blob[76..78].copy_from_slice(&len.to_be_bytes());
        blob.extend_from_slice(u.as_bytes());
    }
    STANDARD.encode(&blob)
}

fn build_synthetic_ostc1_b64(unit_name: Option<&str>) -> String {
    let mut blob = Vec::from(b"OSTC1\0".as_slice());
    let env = json!({
        "format": "os-cred-tpm2-v1",
        "scope": "host",
        "unit_name": unit_name,
        "created_unix_s": 1_750_000_000u64,
        "plaintext_len": 16,
        "bank": "sha384",
        "pcrs": [11, 12],
        "policy_hash_hex": "00",
        "pcrlock": false,
        "blob_b64": "AAAA",
    });
    blob.extend_from_slice(&serde_json::to_vec(&env).unwrap());
    STANDARD.encode(&blob)
}

#[test]
fn varlink_authz_exhaustive_45_method_matrix_and_dispatch_fuzz() {
    assert_eq!(AUTHZ_MATRIX.len(), 45, "AUTHZ_MATRIX must cover all 45 canonical methods");

    // 1. Exhaustive local `SO_PEERCRED` matrix across all 45 methods x UIDs x adversarial params.
    let resolver = |user: &str| match user {
        "alice" => Some(1000),
        "bob" => Some(2000),
        _ => None,
    };
    let uids = [0u32, 1000, 2000, u32::MAX];
    let long_user = "u".repeat(257);
    let user_param_states: Vec<(&str, Value, Option<u32>)> = vec![
        ("self_alice", json!({ "user": "alice" }), Some(1000)),
        ("other_bob", json!({ "user": "bob" }), Some(2000)),
        ("unknown", json!({ "user": "ghost" }), None),
        ("empty", json!({ "user": "" }), None),
        ("whitespace", json!({ "user": "   " }), None),
        ("nul", json!({ "user": "root\0" }), None),
        ("newline", json!({ "user": "a\nb" }), None),
        ("too_long_257", json!({ "user": long_user }), None),
        ("non_string", json!({ "user": 1000 }), None),
        ("missing", json!({}), None),
    ];

    for policy in AUTHZ_MATRIX {
        for &uid in &uids {
            let cred = PeerCred { pid: 100, uid, gid: uid };
            match policy.local {
                LocalRule::AnyUid => {
                    assert!(
                        authorize_local(cred, policy.method, &json!({}), resolver).is_ok(),
                        "AnyUid method {} must allow uid={uid}",
                        policy.method
                    );
                }
                LocalRule::RootOnly => {
                    let res = authorize_local(cred, policy.method, &json!({}), resolver);
                    assert_eq!(
                        res.is_ok(),
                        uid == 0,
                        "RootOnly method {} unexpected result for uid={uid}",
                        policy.method
                    );
                }
                LocalRule::RootOrTargetUser { .. } => {
                    for (label, params, target_uid) in &user_param_states {
                        let res = authorize_local(cred, policy.method, params, resolver);
                        let expected_ok = uid == 0 || *target_uid == Some(uid);
                        assert_eq!(
                            res.is_ok(),
                            expected_ok,
                            "RootOrTargetUser {} uid={uid} case={label}",
                            policy.method
                        );
                    }
                }
            }
        }
    }

    // Fuzz unknown method mutations -> always fail closed ERR_PERMISSION_DENIED even for root.
    let root = PeerCred { pid: 1, uid: 0, gid: 0 };
    for policy in AUTHZ_MATRIX {
        for mutated in [
            policy.method.to_ascii_uppercase(),
            format!("{} ", policy.method),
            policy.method.replace('.', "_"),
            format!("io.evil.{}", policy.method.rsplit('.').next().unwrap()),
        ] {
            let err = authorize_local(root, &mutated, &json!({}), resolver).unwrap_err();
            assert_eq!(err.error, ERR_PERMISSION_DENIED, "mutated method '{mutated}' must fail closed");
        }
    }

    // 2. Remote ML-DSA-87 JWT + IAM RBAC exhaustive 45-method matrix.
    let now = 1_750_000_000u64;
    let sa = FastSaFixture::new(91, "acme", "bot", "kid-adv-1");
    let mut keys = BTreeMap::new();
    keys.insert(sa.entry.kid.clone(), sa.entry.clone());

    let base_claims = json!({
        "iss": sa.entry.sa_email,
        "sub": sa.entry.sa_email,
        "aud": "varlink.os.example",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": "jti-adv-matrix",
        "org_id": "org:acme",
    });
    let base_jwt = sa.sign(&base_claims);
    let base_env = RemoteAuthEnvelope {
        bearer_jwt: base_jwt.clone(),
        org_id: Some("org:acme".into()),
        target_host: Some("node-1".into()),
    };

    const ALL_VARLINK_PERMS: &[&str] = &[
        PERM_VARLINK_INTROSPECT,
        PERM_VARLINK_MANAGER_READ,
        PERM_VARLINK_MANAGER_MANAGE,
        PERM_VARLINK_BOOT_READ,
        PERM_VARLINK_BOOT_MANAGE,
        PERM_VARLINK_BOOT_FACTORY_RESET,
        PERM_VARLINK_SYSUPDATE_READ,
        PERM_VARLINK_SYSUPDATE_MANAGE,
        PERM_VARLINK_EXT_READ,
        PERM_VARLINK_EXT_MANAGE,
        PERM_VARLINK_HOME_READ,
        PERM_VARLINK_HOME_MANAGE,
        PERM_VARLINK_CREDS_READ,
        PERM_VARLINK_CREDS_MANAGE,
        PERM_VARLINK_REPART_READ,
        PERM_VARLINK_REPART_MANAGE,
    ];

    let owner_bindings = vec![IamBindingRecord {
        id: "b-owner".into(),
        org_id: "org:acme".into(),
        resource_id: "org:acme".into(),
        role: ROLE_OWNER.into(),
        principal: sa.entry.principal.clone(),
        condition: None,
        synthetic: false,
        created_by: 1,
        created_at: 1000,
    }];

    for policy in AUTHZ_MATRIX {
        let params = match policy.remote.target_param {
            Some(p) => json!({ p: "target-a" }),
            None => json!({}),
        };

        // 2a. Exact required permission succeeds; every OTHER PERM_VARLINK_* permission fails closed.
        for &perm in ALL_VARLINK_PERMS {
            let role_id = format!("custom:acme:only-{}", perm.replace('.', "-"));
            let custom_roles = vec![CustomRoleRecord {
                id: role_id.clone(),
                org_id: "org:acme".into(),
                slug: "only".into(),
                title: "Only".into(),
                description: String::new(),
                permissions: vec![perm.to_owned()],
                created_by: 1,
                created_at: 1000,
            }];
            let bindings = vec![IamBindingRecord {
                id: "b-custom".into(),
                org_id: "org:acme".into(),
                resource_id: "org:acme".into(),
                role: role_id,
                principal: sa.entry.principal.clone(),
                condition: None,
                synthetic: false,
                created_by: 1,
                created_at: 1000,
            }];
            let ctx = RemoteAuthContext {
                envelope: &base_env,
                expected_audience: "varlink.os.example",
                expected_issuer: None,
                resource_id: "org:acme",
                host_org_id: "org:acme",
                host_id: Some("node-1"),
                resource_kind: None,
                now_sec: now,
                policy_epoch: 1,
                key_lookup: &keys,
                bindings: &bindings,
                deny_policies: &[],
                custom_roles: &custom_roles,
                tag_bindings: &[],
            };
            let res = authorize_remote(&ctx, policy.method, &params);
            assert_eq!(
                res.is_ok(),
                perm == policy.remote.permission,
                "method={} granted={perm} required={}",
                policy.method,
                policy.remote.permission
            );
        }

        // 2b. Explicit deny (exact permission AND wildcard) overrides ROLE_OWNER allow.
        for deny_pat in [policy.remote.permission, "varlink.*", "*"] {
            let denies = vec![IamDenyPolicyRecord {
                id: "d-1".into(),
                org_id: "org:acme".into(),
                resource_id: "org:acme".into(),
                display_name: "Deny".into(),
                rules: vec![IamDenyRule {
                    denied_principals: vec![sa.entry.principal.clone()],
                    exception_principals: vec![],
                    denied_permissions: vec![deny_pat.to_owned()],
                    condition: None,
                }],
                created_by: 1,
                created_at: 1000,
            }];
            let ctx = RemoteAuthContext {
                envelope: &base_env,
                expected_audience: "varlink.os.example",
                expected_issuer: None,
                resource_id: "org:acme",
                host_org_id: "org:acme",
                host_id: Some("node-1"),
                resource_kind: None,
                now_sec: now,
                policy_epoch: 1,
                key_lookup: &keys,
                bindings: &owner_bindings,
                deny_policies: &denies,
                custom_roles: &[],
                tag_bindings: &[],
            };
            assert_eq!(
                authorize_remote(&ctx, policy.method, &params).unwrap_err().error,
                ERR_PERMISSION_DENIED,
                "deny pattern '{deny_pat}' must override ROLE_OWNER on {}",
                policy.method
            );
        }
    }

    // 3. Multi-claim scope intersection (`varlink_scopes` + `scopes` + `scope`).
    let mut multi_scope_claims = base_claims.clone();
    multi_scope_claims["varlink_scopes"] = json!(["varlink.manager.read", "varlink.boot.read"]);
    multi_scope_claims["scopes"] = json!(["varlink.boot.*"]);
    multi_scope_claims["scope"] = json!("varlink.boot.read varlink.introspect");
    let multi_scope_env = RemoteAuthEnvelope {
        bearer_jwt: sa.sign(&multi_scope_claims),
        org_id: Some("org:acme".into()),
        target_host: Some("node-1".into()),
    };
    let multi_ctx = RemoteAuthContext {
        envelope: &multi_scope_env,
        expected_audience: "varlink.os.example",
        expected_issuer: None,
        resource_id: "org:acme",
        host_org_id: "org:acme",
        host_id: Some("node-1"),
        resource_kind: None,
        now_sec: now,
        policy_epoch: 1,
        key_lookup: &keys,
        bindings: &owner_bindings,
        deny_policies: &[],
        custom_roles: &[],
        tag_bindings: &[],
    };
    assert!(authorize_remote(&multi_ctx, "io.systemd.Boot.GetStatus", &json!({})).is_ok());
    assert_eq!(
        authorize_remote(&multi_ctx, "io.systemd.Manager.ListUnits", &json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED,
        "intersection of varlink_scopes/scopes/scope must reject Manager.ListUnits"
    );
    assert_eq!(
        authorize_remote(&multi_ctx, "org.varlink.service.GetInfo", &json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );

    // 4. M10 & `varlink_targets` adversarial cases (empty `{}`, unknown key, empty `[]`, `methods`,
    //    `hosts` when `host_id == None`, cross-kind restriction, omitted optional target).
    let run_targets_case = |targets_val: Value, host_id: Option<&str>, method: &str, params: Value| {
        let mut c = base_claims.clone();
        c["varlink_targets"] = targets_val;
        let env = RemoteAuthEnvelope {
            bearer_jwt: sa.sign(&c),
            org_id: Some("org:acme".into()),
            target_host: host_id.map(str::to_owned),
        };
        let ctx = RemoteAuthContext {
            envelope: &env,
            expected_audience: "varlink.os.example",
            expected_issuer: None,
            resource_id: "org:acme",
            host_org_id: "org:acme",
            host_id,
            resource_kind: None,
            now_sec: now,
            policy_epoch: 1,
            key_lookup: &keys,
            bindings: &owner_bindings,
            deny_policies: &[],
            custom_roles: &[],
            tag_bindings: &[],
        };
        authorize_remote(&ctx, method, &params)
    };

    // M10: Empty `"varlink_targets": {}` MUST fail closed!
    assert_eq!(
        run_targets_case(json!({}), Some("node-1"), "io.systemd.Boot.GetStatus", json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED,
        "empty varlink_targets object must fail closed (M10)"
    );
    // Unknown key & empty allowlist `[]` fail closed.
    assert_eq!(
        run_targets_case(json!({ "bogus": ["x"] }), Some("node-1"), "io.systemd.Boot.GetStatus", json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );
    assert_eq!(
        run_targets_case(json!({ "units": [] }), Some("node-1"), "io.systemd.Manager.RestartUnit", json!({ "unit": "a" }))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );
    // `methods` filter.
    assert!(
        run_targets_case(
            json!({ "methods": ["io.systemd.Boot.GetStatus"] }),
            Some("node-1"),
            "io.systemd.Boot.GetStatus",
            json!({})
        )
        .is_ok()
    );
    assert_eq!(
        run_targets_case(
            json!({ "methods": ["io.systemd.Boot.GetStatus"] }),
            Some("node-1"),
            "io.systemd.Manager.ListUnits",
            json!({})
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED
    );
    // `hosts` filter with `ctx.host_id == None` fails closed.
    assert_eq!(
        run_targets_case(json!({ "hosts": ["node-1"] }), None, "io.systemd.Boot.GetStatus", json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );
    // Cross-kind restriction (`units` on a `users` method) fails closed.
    assert_eq!(
        run_targets_case(
            json!({ "units": ["app.service"] }),
            Some("node-1"),
            "io.systemd.Home.Inspect",
            json!({ "user": "alice" })
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED
    );

    // 5. H7: `io.systemd.Credentials.Decrypt` unit-scoped JWT decrypt oracle hardening!
    let unbound_oscr = build_synthetic_oscr_v1_b64(None);
    let other_unit_oscr = build_synthetic_oscr_v1_b64(Some("db.service"));
    let matching_oscr = build_synthetic_oscr_v1_b64(Some("app.service"));
    let unbound_ostc1 = build_synthetic_ostc1_b64(None);
    let other_unit_ostc1 = build_synthetic_ostc1_b64(Some("db.service"));
    let matching_ostc1 = build_synthetic_ostc1_b64(Some("app.service"));

    // Omitted unit -> PermissionDenied; empty/whitespace unit -> InvalidParameter.
    assert_eq!(
        run_targets_case(
            json!({ "units": ["app.service"] }),
            Some("node-1"),
            "io.systemd.Credentials.Decrypt",
            json!({ "ciphertext_b64": matching_oscr })
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED
    );
    assert_eq!(
        run_targets_case(
            json!({ "units": ["app.service"] }),
            Some("node-1"),
            "io.systemd.Credentials.Decrypt",
            json!({ "ciphertext_b64": matching_oscr, "unit": "" })
        )
        .unwrap_err()
        .error,
        ERR_INVALID_PARAMETER
    );
    assert_eq!(
        run_targets_case(
            json!({ "units": ["app.service"] }),
            Some("node-1"),
            "io.systemd.Credentials.Decrypt",
            json!({ "ciphertext_b64": matching_oscr, "unit": "   " })
        )
        .unwrap_err()
        .error,
        ERR_INVALID_PARAMETER
    );
    // Unbound host OSCR/OSTC1 & cross-unit OSCR/OSTC1 MUST be rejected even when `unit == "app.service"`!
    for (label, blob) in [
        ("unbound_oscr", &unbound_oscr),
        ("other_unit_oscr", &other_unit_oscr),
        ("unbound_ostc1", &unbound_ostc1),
        ("other_unit_ostc1", &other_unit_ostc1),
    ] {
        assert_eq!(
            run_targets_case(
                json!({ "units": ["app.service"] }),
                Some("node-1"),
                "io.systemd.Credentials.Decrypt",
                json!({ "ciphertext_b64": blob, "unit": "app.service" })
            )
            .unwrap_err()
            .error,
            ERR_PERMISSION_DENIED,
            "H7 unit-scoped JWT must NOT decrypt {label}"
        );
    }
    // Matching unit-bound OSCR & OSTC1 succeed!
    assert!(
        run_targets_case(
            json!({ "units": ["app.service"] }),
            Some("node-1"),
            "io.systemd.Credentials.Decrypt",
            json!({ "ciphertext_b64": matching_oscr, "unit": "app.service" })
        )
        .is_ok()
    );
    assert!(
        run_targets_case(
            json!({ "units": ["app.service"] }),
            Some("node-1"),
            "io.systemd.Credentials.Decrypt",
            json!({ "ciphertext_b64": matching_ostc1, "unit": "app.service" })
        )
        .is_ok()
    );

    // 6. M10: inline `_auth` mismatch in `authorize_remote` when `envelope.org_id`/`target_host` is `None`.
    let bare_env = RemoteAuthEnvelope {
        bearer_jwt: base_jwt.clone(),
        org_id: None,
        target_host: None,
    };
    let bare_ctx = RemoteAuthContext {
        envelope: &bare_env,
        expected_audience: "varlink.os.example",
        expected_issuer: None,
        resource_id: "org:acme",
        host_org_id: "org:acme",
        host_id: Some("node-1"),
        resource_kind: None,
        now_sec: now,
        policy_epoch: 1,
        key_lookup: &keys,
        bindings: &owner_bindings,
        deny_policies: &[],
        custom_roles: &[],
        tag_bindings: &[],
    };
    assert_eq!(
        authorize_remote(
            &bare_ctx,
            "io.systemd.Boot.GetStatus",
            &json!({
                REMOTE_AUTH_PARAM_KEY: {
                    "bearer_jwt": base_jwt,
                    "org_id": "org:evil",
                }
            })
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED,
        "mismatched inline _auth.org_id must fail closed even when envelope.org_id is None"
    );
    assert_eq!(
        authorize_remote(
            &bare_ctx,
            "io.systemd.Boot.GetStatus",
            &json!({
                REMOTE_AUTH_PARAM_KEY: {
                    "bearer_jwt": base_jwt,
                    "target_host": "node-other",
                }
            })
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED,
        "mismatched inline _auth.target_host must fail closed even when envelope.target_host is None"
    );

    // 7. Key lifecycle matrix & unsupported `typ` & M13 pre-decode base64 size rejection.
    let mut expired_key_map = keys.clone();
    expired_key_map.get_mut(&sa.entry.kid).unwrap().expires_at = Some(now);
    let expired_key_ctx = RemoteAuthContext {
        key_lookup: &expired_key_map,
        ..bare_ctx
    };
    assert_eq!(
        authorize_remote(&expired_key_ctx, "io.systemd.Boot.GetStatus", &json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED,
        "expires_at == now_sec must be treated as expired"
    );
    let mut valid_key_map = keys.clone();
    valid_key_map.get_mut(&sa.entry.kid).unwrap().expires_at = Some(now + 1);
    let valid_key_ctx = RemoteAuthContext {
        key_lookup: &valid_key_map,
        ..bare_ctx
    };
    assert!(authorize_remote(&valid_key_ctx, "io.systemd.Boot.GetStatus", &json!({})).is_ok());

    let mut disabled_map = keys.clone();
    disabled_map.get_mut(&sa.entry.kid).unwrap().sa_disabled = true;
    let disabled_ctx = RemoteAuthContext {
        key_lookup: &disabled_map,
        ..bare_ctx
    };
    assert_eq!(
        authorize_remote(&disabled_ctx, "io.systemd.Boot.GetStatus", &json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );

    let mut revoked_map = keys.clone();
    revoked_map.get_mut(&sa.entry.kid).unwrap().revoked = true;
    let revoked_ctx = RemoteAuthContext {
        key_lookup: &revoked_map,
        ..bare_ctx
    };
    assert_eq!(
        authorize_remote(&revoked_ctx, "io.systemd.Boot.GetStatus", &json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );

    // `typ: "varlink+jwt"` accepted; `typ: "at+jwt"` rejected!
    let varlink_typ_env = RemoteAuthEnvelope {
        bearer_jwt: sa.sign_with_typ("varlink+jwt", &base_claims),
        org_id: Some("org:acme".into()),
        target_host: Some("node-1".into()),
    };
    assert!(
        authorize_remote(
            &RemoteAuthContext {
                envelope: &varlink_typ_env,
                ..bare_ctx
            },
            "io.systemd.Boot.GetStatus",
            &json!({})
        )
        .is_ok()
    );
    let bad_typ_env = RemoteAuthEnvelope {
        bearer_jwt: sa.sign_with_typ("at+jwt", &base_claims),
        org_id: Some("org:acme".into()),
        target_host: Some("node-1".into()),
    };
    assert_eq!(
        authorize_remote(
            &RemoteAuthContext {
                envelope: &bad_typ_env,
                ..bare_ctx
            },
            "io.systemd.Boot.GetStatus",
            &json!({})
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED
    );

    // M13: oversized base64 rejected in O(1) before decoding.
    let huge_b64 = "A".repeat(1024 * 1024);
    assert!(!verify_jws_ml_dsa_87(&huge_b64, "hdr.pay", "BBBB"));
    assert!(!verify_jws_ml_dsa_87(&sa.entry.ml_dsa_87_pub_b64, "hdr.pay", &huge_b64));

    // 8. `VarlinkService::dispatch_remote` rejects conflicting `_auth` BEFORE invoking handler.
    let mut svc = VarlinkService::new(ServiceMeta::default());
    svc.register_all_systemd_interfaces();
    let calls_seen = Arc::new(AtomicUsize::new(0));
    {
        let calls_seen = Arc::clone(&calls_seen);
        svc.register_method_handler("io.systemd.Boot.GetStatus", move |_, _, _| {
            calls_seen.fetch_add(1, Ordering::SeqCst);
            Ok(VarlinkReply::ok(json!({ "ok": true })))
        });
    }
    let ctx_env = RemoteAuthContext {
        envelope: &base_env,
        ..bare_ctx
    };
    for conflict in [
        RemoteAuthEnvelope {
            bearer_jwt: "other.jwt.sig".into(),
            org_id: Some("org:acme".into()),
            target_host: Some("node-1".into()),
        },
        RemoteAuthEnvelope {
            bearer_jwt: base_jwt.clone(),
            org_id: Some("org:evil".into()),
            target_host: Some("node-1".into()),
        },
        RemoteAuthEnvelope {
            bearer_jwt: base_jwt,
            org_id: Some("org:acme".into()),
            target_host: Some("node-2".into()),
        },
    ] {
        let mut call = VarlinkCall::empty("io.systemd.Boot.GetStatus");
        attach_remote_auth(&mut call, conflict).unwrap();
        let err = svc.dispatch_remote(&ctx_env, &call).unwrap_err();
        assert_eq!(err.error, ERR_PERMISSION_DENIED);
    }
    assert_eq!(
        calls_seen.load(Ordering::SeqCst),
        0,
        "handler must NEVER execute on conflicting inline _auth"
    );
}

// ---------------------------------------------------------------------------
// Suite 4: OpenAPI 3.1.0 Shuffle Determinism & `$ref` Closure
// ---------------------------------------------------------------------------

fn check_no_nullable_and_collect_refs(val: &Value, refs: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            assert!(
                !map.contains_key("nullable"),
                "OpenAPI 3.1.0 MUST NOT emit OpenAPI 3.0 'nullable' keyword: {val}"
            );
            if let Some(Value::String(r)) = map.get("$ref") {
                refs.insert(r.clone());
            }
            for v in map.values() {
                check_no_nullable_and_collect_refs(v, refs);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                check_no_nullable_and_collect_refs(v, refs);
            }
        }
        _ => {}
    }
}

#[test]
fn varlink_openapi_determinism_and_ref_closure() {
    let all = all_builtin_interfaces();
    let baseline_refs: Vec<&_> = all.iter().collect();
    let baseline_json =
        serde_json::to_string(&generate_openapi_3_1(&baseline_refs, "OS Varlink", "1.0.0"))
            .unwrap();

    // 1. 30 PRNG shuffles (including duplicate entries) -> byte-for-byte identical JSON!
    let seed = 0x0A31_0004u64;
    let mut rng = Rng::new(seed);
    for iter in 0..30usize {
        let mut perm: Vec<&_> = all.iter().collect();
        // Inject 1..=3 duplicates to verify dedup determinism too.
        let dups = 1 + rng.next_usize(3);
        for _ in 0..dups {
            perm.push(&all[rng.next_usize(all.len())]);
        }
        rng.shuffle(&mut perm);
        let doc = generate_openapi_3_1(&perm, "OS Varlink", "1.0.0");
        let rendered = serde_json::to_string(&doc).unwrap();
        assert_eq!(
            rendered, baseline_json,
            "seed={seed:#x} iter={iter}: OpenAPI output diverged under permutation"
        );
    }

    // 2. Synthetic IDL covering every TypeExpr variant + recursive `?Node`/`[]Node` + unregistered interface.
    let synth_idl = r#"
# Synthetic full-coverage interface
interface org.example.Synthetic

type Color (red, green, blue)

type Node (
  b: bool,
  i: int,
  f: float,
  s: string,
  o: object,
  opt_s: ?string,
  arr_i: []int,
  map_f: [string]float,
  inline_enum: (alpha, beta),
  inline_struct: (x: int, y: ?string),
  color: Color,
  opt_color: ?Color,
  parent: ?Node,
  children: []Node
)

method Inspect(root: Node, flag: ?bool) -> (node: ?Node, color: Color)
error Boom(reason: string)
"#;
    let synth_def = parse_idl(synth_idl).unwrap();
    let introspect = all
        .iter()
        .find(|d| d.name == ORG_VARLINK_SERVICE_INTERFACE)
        .unwrap();
    let combined_doc = generate_openapi_3_1(&[&synth_def, introspect], "Combined", "2.0.0");
    assert_eq!(combined_doc["openapi"], "3.1.0");

    // Zero `"nullable"` keys anywhere and 100% `$ref` closure in `components.schemas`!
    let mut refs = BTreeSet::new();
    check_no_nullable_and_collect_refs(&combined_doc, &mut refs);
    assert!(!refs.is_empty(), "expected $ref links in generated OpenAPI doc");

    let schemas = combined_doc["components"]["schemas"]
        .as_object()
        .expect("components.schemas must be an object");
    for r in &refs {
        let key = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unexpected non-component $ref: {r}"));
        assert!(
            schemas.contains_key(key),
            "dangling OpenAPI $ref '{r}' (schema '{key}' missing from components.schemas)"
        );
    }

    // Unregistered interface gets explicit fail-closed `x-varlink-authz` and `x-varlink-socket`.
    let synth_op = &combined_doc["paths"]["/v1/org.example.Synthetic/Inspect"]["post"];
    assert_eq!(
        synth_op["x-varlink-authz"],
        json!({
            "fail_closed": true,
            "policy": "unregistered_fail_closed"
        })
    );
    assert_eq!(
        synth_op["x-varlink-socket"],
        "/run/systemd/org.example.Synthetic"
    );

    // `org.varlink.service` has no dedicated socket path (`x-varlink-socket` omitted).
    let info_op = &combined_doc["paths"]["/v1/org.varlink.service/GetInfo"]["post"];
    assert!(info_op.get("x-varlink-socket").is_none());
}
