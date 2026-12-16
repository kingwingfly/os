use crate::authz::{
    AUTHZ_MATRIX, LocalRule, ML_DSA_87_SIGNATURE_LEN, PeerCred, RemoteAuthContext, SaKeyEntry,
    TargetKind, authorize_local, authorize_remote, lookup_method_policy, verify_jws_ml_dsa_87,
};
use crate::dispatch::{CallerIdentity, ServiceMeta, VarlinkService};
use crate::framing::{
    ERR_INTERFACE_NOT_FOUND, ERR_INVALID_PARAMETER, ERR_METHOD_NOT_IMPLEMENTED,
    ERR_PERMISSION_DENIED, ERR_SYSTEMD_ERROR, FrameError, MAX_VARLINK_FRAME_BYTES,
    REMOTE_AUTH_PARAM_KEY, RemoteAuthEnvelope, RemoteTransportPreamble, VarlinkCall, VarlinkError,
    VarlinkFrameReader, VarlinkReply, VarlinkResponse, attach_remote_auth, decode_call_frame,
    decode_frame, decode_frame_bytes, decode_response_frame, drain_wire_frames, encode_frame,
    encode_frame_bytes, extract_and_strip_remote_auth, write_frame,
};
use crate::idl::{
    ALL_SYSTEMD_INTERFACES, ORG_VARLINK_SERVICE_INTERFACE, PrimitiveType, TypeBody, TypeExpr,
    all_builtin_interfaces, all_systemd_interfaces, builtin_idl_source, parse_builtin_interface,
    parse_idl, socket_path_for_interface, validated_socket_path_for_interface,
};
use crate::openapi::generate_openapi_3_1;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ml_dsa::Keypair;
use os_cloud_iam::iam::{
    ALL_PERMISSIONS, IamBindingRecord, IamDenyPolicyRecord, IamDenyRule,
    PERM_VARLINK_BOOT_FACTORY_RESET, PERM_VARLINK_MANAGER_MANAGE, PERM_VARLINK_MANAGER_READ,
    ROLE_CLUSTER_OPERATOR, ROLE_OWNER, ROLE_SYSROOT_READER,
};
use os_cloud_iam::identity::{JWT_ALG_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LEN};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Test Crypto Helpers (RFC 9964 ML-DSA-87 JWS with empty context b"")
// ---------------------------------------------------------------------------

struct TestSaKeypair {
    seed: [u8; 32],
    pub_b64: String,
    entry: SaKeyEntry,
}

impl TestSaKeypair {
    fn from_seed(seed_byte: u8, org_slug: &str, sa_slug: &str, kid: &str) -> Self {
        let seed = [seed_byte; 32];
        let dsa_seed = ml_dsa::Seed::from(seed);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk_bytes = sk.verifying_key().encode();
        assert_eq!(pk_bytes.len(), ML_DSA_87_PUBLIC_KEY_LEN);
        let pub_b64 = URL_SAFE_NO_PAD.encode(pk_bytes.as_slice());

        let org_id = format!("org:{org_slug}");
        let sa_id = format!("sa:{org_slug}:{sa_slug}");
        let sa_email = format!("{sa_slug}@{org_slug}.sa.os");
        let principal = format!("serviceAccount:{org_slug}:{sa_slug}");

        let entry = SaKeyEntry {
            kid: kid.to_owned(),
            sa_id,
            sa_email,
            principal,
            org_id,
            ml_dsa_87_pub_b64: pub_b64.clone(),
            extra_principals: Vec::new(),
            revoked: false,
            expires_at: None,
            sa_disabled: false,
        };
        Self {
            seed,
            pub_b64,
            entry,
        }
    }

    fn sign_jwt(&self, claims: &Value) -> String {
        self.sign_jwt_with_ctx(JWT_ALG_ML_DSA_87, Some(&self.entry.kid), claims, b"")
    }

    fn sign_jwt_with_ctx(
        &self,
        alg: &str,
        kid: Option<&str>,
        claims: &Value,
        ctx: &[u8],
    ) -> String {
        let mut header = json!({
            "alg": alg,
            "typ": "JWT",
        });
        if let Some(k) = kid {
            header["kid"] = Value::String(k.to_owned());
        }
        let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{hdr_b64}.{pay_b64}");

        let dsa_seed = ml_dsa::Seed::from(self.seed);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let sig = sk
            .expanded_key()
            .sign_deterministic(signing_input.as_bytes(), ctx)
            .expect("deterministic ML-DSA-87 signing");
        let sig_bytes = sig.encode();
        assert_eq!(sig_bytes.len(), ML_DSA_87_SIGNATURE_LEN);
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes.as_slice());

        format!("{signing_input}.{sig_b64}")
    }
}

fn allow_binding(org_slug: &str, principal: &str, role: &str) -> IamBindingRecord {
    let org_id = format!("org:{org_slug}");
    IamBindingRecord {
        id: format!("bind-{role}-{principal}"),
        org_id: org_id.clone(),
        resource_id: org_id,
        role: role.to_owned(),
        principal: principal.to_owned(),
        condition: None,
        synthetic: false,
        created_by: 1,
        created_at: 1000,
    }
}

fn default_claims(sa: &TestSaKeypair, now: u64) -> Value {
    json!({
        "iss": sa.entry.sa_email,
        "sub": sa.entry.sa_email,
        "aud": "varlink.os.example",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": "jti-test-1",
        "org_id": sa.entry.org_id,
    })
}

// ---------------------------------------------------------------------------
// 1. Framing Tests
// ---------------------------------------------------------------------------

#[test]
fn framing_roundtrip_call_reply_error_and_flags() {
    let mut call = VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "web.service" }));
    call.more = true;
    let frame = encode_frame(&call).unwrap();
    assert_eq!(frame.last(), Some(&0));
    assert!(!frame[..frame.len() - 1].contains(&0));
    let decoded = decode_call_frame(&frame).unwrap();
    assert_eq!(decoded, call);

    let reply = VarlinkReply::continuing(json!({ "status": { "state": "active" } }));
    let reply_frame = VarlinkResponse::Reply(reply.clone()).encode_frame().unwrap();
    assert_eq!(
        decode_response_frame(&reply_frame).unwrap(),
        VarlinkResponse::Reply(reply)
    );

    let errors = [
        (VarlinkError::interface_not_found("io.systemd.Foo"), ERR_INTERFACE_NOT_FOUND),
        (VarlinkError::method_not_found("io.systemd.Manager.Nope"), "org.varlink.service.MethodNotFound"),
        (VarlinkError::method_not_implemented("io.systemd.Manager.StartUnit"), ERR_METHOD_NOT_IMPLEMENTED),
        (VarlinkError::invalid_parameter("unit"), ERR_INVALID_PARAMETER),
        (VarlinkError::permission_denied("root required"), ERR_PERMISSION_DENIED),
        (VarlinkError::systemd_error("EIO", "disk error"), ERR_SYSTEMD_ERROR),
    ];
    for (err, expected_name) in errors {
        assert_eq!(err.error, expected_name);
        let err_frame = VarlinkResponse::Error(err.clone()).encode_frame().unwrap();
        assert_eq!(
            decode_response_frame(&err_frame).unwrap(),
            VarlinkResponse::Error(err)
        );
    }
}

#[test]
fn framing_rejects_embedded_nul_oversized_empty_and_bad_flags() {
    assert!(matches!(encode_frame_bytes(b""), Err(FrameError::EmptyFrame)));
    assert!(matches!(
        encode_frame_bytes(b"{\"a\":\x001}"),
        Err(FrameError::EmbeddedNul)
    ));
    assert!(matches!(
        decode_frame_bytes(b""),
        Err(FrameError::EmptyFrame)
    ));
    assert!(matches!(
        decode_frame_bytes(b"\0"),
        Err(FrameError::EmptyFrame)
    ));
    assert!(matches!(
        decode_frame_bytes(b"{\"a\":1}"),
        Err(FrameError::MissingNulTerminator)
    ));
    assert!(matches!(
        decode_frame_bytes(b"{\"a\":1}\0{\"b\":2}\0"),
        Err(FrameError::EmbeddedNul)
    ));

    // Exact boundary check: payload of MAX_VARLINK_FRAME_BYTES - 1 + trailing NUL = MAX_VARLINK_FRAME_BYTES.
    let exact_ok = vec![b'a'; MAX_VARLINK_FRAME_BYTES - 1];
    let framed = encode_frame_bytes(&exact_ok).unwrap();
    assert_eq!(framed.len(), MAX_VARLINK_FRAME_BYTES);
    assert_eq!(decode_frame_bytes(&framed).unwrap().len(), MAX_VARLINK_FRAME_BYTES - 1);

    // 1 byte over MAX_VARLINK_FRAME_BYTES must be rejected cleanly on encode, decode, and streaming read.
    let too_big_payload = vec![b'a'; MAX_VARLINK_FRAME_BYTES];
    assert!(matches!(
        encode_frame_bytes(&too_big_payload),
        Err(FrameError::FrameTooLarge { max }) if max == MAX_VARLINK_FRAME_BYTES
    ));

    let mut oversized_wire = vec![b'a'; MAX_VARLINK_FRAME_BYTES];
    oversized_wire.push(0);
    assert!(matches!(
        decode_frame_bytes(&oversized_wire),
        Err(FrameError::FrameTooLarge { .. })
    ));

    let mut reader = VarlinkFrameReader::new(Cursor::new(oversized_wire));
    assert!(matches!(
        reader.read_next::<Value>(),
        Err(FrameError::FrameTooLarge { .. })
    ));

    // Unterminated oversized stream without NUL must also fail immediately without OOM.
    let unterminated_big = vec![b'x'; MAX_VARLINK_FRAME_BYTES + 16];
    let mut reader2 = VarlinkFrameReader::new(Cursor::new(unterminated_big));
    assert!(matches!(
        reader2.read_next::<Value>(),
        Err(FrameError::FrameTooLarge { .. })
    ));

    // Conflicting call flags rejected.
    let mut bad_call = VarlinkCall::empty("io.systemd.Manager.ListUnits");
    bad_call.oneway = true;
    bad_call.more = true;
    let raw = encode_frame(&bad_call).unwrap();
    assert!(matches!(
        decode_call_frame(&raw),
        Err(FrameError::InvalidMessage(_))
    ));
}

#[test]
fn framing_pipelined_stream_reader_and_incremental_drain() {
    let mut wire = Vec::new();
    let c1 = VarlinkCall::empty("org.varlink.service.GetInfo");
    let c2 = VarlinkCall::new("io.systemd.Manager.GetUnitStatus", json!({ "unit": "sshd.service" }));
    write_frame(&mut wire, &c1).unwrap();
    write_frame(&mut wire, &c2).unwrap();

    // Streaming reader decodes both pipelined frames then returns Ok(None) on clean EOF.
    let mut reader = VarlinkFrameReader::new(Cursor::new(wire.clone()));
    assert_eq!(reader.read_call().unwrap(), Some(c1.clone()));
    assert_eq!(reader.read_call().unwrap(), Some(c2.clone()));
    assert_eq!(reader.read_call().unwrap(), None);

    // Incremental buffer draining handles partial frame tails cleanly.
    let split_at = wire.len() - 5;
    let mut acc = wire[..split_at].to_vec();
    let first_batch = drain_wire_frames(&mut acc).unwrap();
    assert_eq!(first_batch.len(), 1);
    assert_eq!(decode_call_frame(&first_batch[0]).unwrap(), c1);
    assert!(!acc.is_empty());

    acc.extend_from_slice(&wire[split_at..]);
    let second_batch = drain_wire_frames(&mut acc).unwrap();
    assert_eq!(second_batch.len(), 1);
    assert_eq!(decode_call_frame(&second_batch[0]).unwrap(), c2);
    assert!(acc.is_empty());
}

#[test]
fn framing_remote_auth_envelope_preamble_and_param_strip() {
    let env = RemoteAuthEnvelope {
        bearer_jwt: "aaa.bbb.ccc".to_owned(),
        org_id: Some("org:acme".to_owned()),
        target_host: Some("node-1".to_owned()),
    };

    // Transport preamble roundtrip.
    let preamble = RemoteTransportPreamble { auth: env.clone() };
    let frame = encode_frame(&preamble).unwrap();
    let decoded: RemoteTransportPreamble = decode_frame(&frame).unwrap();
    assert_eq!(decoded, preamble);

    // `_auth` attached to call parameters and stripped cleanly before handler sees params.
    let mut call = VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "api.service" }));
    attach_remote_auth(&mut call, env.clone()).unwrap();
    assert!(call.parameters.get(REMOTE_AUTH_PARAM_KEY).is_some());

    let extracted = extract_and_strip_remote_auth(&mut call).unwrap();
    assert_eq!(extracted, Some(env));
    assert!(call.parameters.get(REMOTE_AUTH_PARAM_KEY).is_none());
    assert_eq!(call.parameters, json!({ "unit": "api.service" }));

    // Malformed `_auth` fails closed.
    let mut bad_call = VarlinkCall::new(
        "io.systemd.Manager.StartUnit",
        json!({ "unit": "api.service", "_auth": { "bearer_jwt": "" } }),
    );
    let err = extract_and_strip_remote_auth(&mut bad_call).unwrap_err();
    assert_eq!(err.error, ERR_PERMISSION_DENIED);
    // Even on error, `_auth` was removed from parameters.
    assert!(bad_call.parameters.get(REMOTE_AUTH_PARAM_KEY).is_none());
}

// ---------------------------------------------------------------------------
// 2. IDL Parser & All 8 Canonical `io.systemd.*` IDLs Tests
// ---------------------------------------------------------------------------

#[test]
fn all_eight_systemd_idls_and_introspection_parse_and_match_contract() {
    assert_eq!(ALL_SYSTEMD_INTERFACES.len(), 8);

    let introspect = parse_builtin_interface(ORG_VARLINK_SERVICE_INTERFACE).unwrap();
    assert_eq!(introspect.name, ORG_VARLINK_SERVICE_INTERFACE);
    let introspect_methods: Vec<&str> = introspect.methods.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(introspect_methods, vec!["GetInfo", "GetInterfaceDescription"]);

    let expected_methods: BTreeMap<&str, &[&str]> = BTreeMap::from([
        (
            "io.systemd.Manager",
            &[
                "ListUnits",
                "GetUnitStatus",
                "StartUnit",
                "StopUnit",
                "RestartUnit",
                "ReloadUnit",
                "SoftReboot",
                "Describe",
            ][..],
        ),
        (
            "io.systemd.Boot",
            &[
                "GetStatus",
                "Bless",
                "GetSecurityState",
                "SyncSecurityState",
                "FactoryReset",
                "SoftRebootCheck",
                "SoftRebootPrepare",
            ][..],
        ),
        (
            "io.systemd.SysUpdate",
            &["List", "Check", "Update", "Vacuum"][..],
        ),
        (
            "io.systemd.Sysext",
            &["Status", "List", "Merge", "Unmerge", "Refresh"][..],
        ),
        (
            "io.systemd.Confext",
            &["Status", "List", "Merge", "Unmerge", "Refresh"][..],
        ),
        (
            "io.systemd.Home",
            &["List", "Inspect", "Activate", "Deactivate", "Create", "Remove"][..],
        ),
        (
            "io.systemd.Credentials",
            &["HasTpm2", "List", "Encrypt", "Decrypt", "Setup"][..],
        ),
        ("io.systemd.Repart", &["List", "Inspect", "Grow"][..]),
    ]);

    let parsed_all = all_systemd_interfaces();
    assert_eq!(parsed_all.len(), 8);

    for def in &parsed_all {
        let raw = builtin_idl_source(&def.name).expect("embedded IDL source exists");
        let reparsed = parse_idl(raw).expect("embedded IDL must parse cleanly");
        assert_eq!(&reparsed, def);

        let actual: Vec<&str> = def.methods.iter().map(|m| m.name.as_str()).collect();
        let expected = expected_methods
            .get(def.name.as_str())
            .expect("interface in expected set");
        assert_eq!(actual.as_slice(), *expected, "method mismatch in {}", def.name);

        let sock = socket_path_for_interface(&def.name);
        assert_eq!(sock, format!("/run/systemd/{}", def.name));
        assert_eq!(validated_socket_path_for_interface(&def.name).unwrap(), sock);
    }
}

#[test]
fn idl_parser_handles_full_syntax_and_inline_types() {
    let src = r#"
# Example full-featured interface
interface org.example.Rich

# Recursive tree with nullable parent and array children
type TreeNode (
  # Node label
  label: string,
  weight: float,
  flag: bool,
  count: int,
  extra: ?object,
  attrs: [string]string,
  # Inline enum
  color: (red, green, blue),
  # Inline struct
  pos: (x: int, y: ?int),
  parent: ?TreeNode,
  children: []TreeNode
)

method Inspect(id: string) -> (node: ?TreeNode)
error Failed(reason: string)
"#;
    let def = parse_idl(src).unwrap();
    assert_eq!(def.name, "org.example.Rich");
    assert_eq!(def.doc.as_deref(), Some("Example full-featured interface"));
    let tree = def.find_type("TreeNode").unwrap();
    let TypeBody::Struct(fields) = &tree.body else {
        panic!("expected struct");
    };
    assert_eq!(fields.len(), 10);
    assert_eq!(fields[0].doc.as_deref(), Some("Node label"));
    assert_eq!(fields[1].ty, TypeExpr::Primitive(PrimitiveType::Float));
    assert_eq!(fields[2].ty, TypeExpr::Primitive(PrimitiveType::Bool));
    assert_eq!(fields[3].ty, TypeExpr::Primitive(PrimitiveType::Int));
    assert!(matches!(fields[4].ty, TypeExpr::Nullable(_)));
    assert!(matches!(fields[5].ty, TypeExpr::Map(_)));
    assert!(matches!(fields[6].ty, TypeExpr::Enum(_)));
    assert!(matches!(fields[7].ty, TypeExpr::Struct(_)));
    assert!(matches!(fields[8].ty, TypeExpr::Nullable(_)));
    assert!(matches!(fields[9].ty, TypeExpr::Array(_)));
}

#[test]
fn idl_parser_rejects_invalid_and_malicious_inputs() {
    let invalid_cases: &[(&str, &str)] = &[
        ("missing header", "method Ping() -> ()"),
        ("single segment interface", "interface systemd\nmethod Ping() -> ()"),
        ("uppercase tld", "interface Io.systemd.Bad\nmethod Ping() -> ()"),
        (
            "duplicate interface",
            "interface io.a.One\ninterface io.a.Two\n",
        ),
        (
            "undefined type in method",
            "interface io.a.One\nmethod Foo(x: MissingType) -> ()",
        ),
        (
            "undefined type in struct",
            "interface io.a.One\ntype Box (item: Nope)",
        ),
        (
            "duplicate type name",
            "interface io.a.One\ntype A (x: int)\ntype A (y: string)",
        ),
        (
            "duplicate member across type and method",
            "interface io.a.One\ntype Ping (x: int)\nmethod Ping() -> ()",
        ),
        (
            "duplicate struct field",
            "interface io.a.One\ntype A (x: int, x: string)",
        ),
        (
            "duplicate enum variant",
            "interface io.a.One\ntype Color (red, green, red)",
        ),
        (
            "double nullable",
            "interface io.a.One\ntype A (x: ??string)",
        ),
        (
            "non-string map key",
            "interface io.a.One\ntype A (m: [int]string)",
        ),
        (
            "mixed enum and struct",
            "interface io.a.One\ntype Bad (a, b: int)",
        ),
        (
            "trailing comma",
            "interface io.a.One\ntype Bad (a: int,)",
        ),
        (
            "direct non-nullable cycle",
            "interface io.a.One\ntype A (b: B)\ntype B (a: A)",
        ),
        (
            "embedded nul",
            "interface io.a.One\0\nmethod Ping() -> ()",
        ),
        (
            "lowercase method name",
            "interface io.a.One\nmethod ping() -> ()",
        ),
        (
            "missing arrow in method",
            "interface io.a.One\nmethod Ping() ()",
        ),
    ];

    for (label, src) in invalid_cases {
        assert!(
            parse_idl(src).is_err(),
            "expected IDL parse/validate failure for case: {label}"
        );
    }

    // Excessive nesting depth must fail cleanly without stack overflow.
    let deep = format!(
        "interface io.a.Deep\ntype Deep (v: {}string)",
        "[]".repeat(40)
    );
    assert!(parse_idl(&deep).is_err());
}

// ---------------------------------------------------------------------------
// 3. OpenAPI 3.1.0 Projection Tests
// ---------------------------------------------------------------------------

#[test]
fn openapi_3_1_projection_is_deterministic_valid_and_annotated() {
    let all = all_builtin_interfaces();
    let refs_fwd: Vec<&crate::idl::InterfaceDef> = all.iter().collect();
    let refs_rev: Vec<&crate::idl::InterfaceDef> = all.iter().rev().collect();

    let doc_fwd = generate_openapi_3_1(&refs_fwd, "OS Varlink API", "1.0.0");
    let doc_rev = generate_openapi_3_1(&refs_rev, "OS Varlink API", "1.0.0");

    // Byte-for-byte deterministic regardless of interface slice order.
    let json_fwd = serde_json::to_string(&doc_fwd).unwrap();
    let json_rev = serde_json::to_string(&doc_rev).unwrap();
    assert_eq!(json_fwd, json_rev);

    // OpenAPI 3.1.0 top-level requirements.
    assert_eq!(doc_fwd["openapi"], "3.1.0");
    assert_eq!(doc_fwd["info"]["title"], "OS Varlink API");
    assert_eq!(doc_fwd["info"]["version"], "1.0.0");
    assert_eq!(
        doc_fwd["components"]["securitySchemes"]["BearerAuth"]["type"],
        "http"
    );
    assert_eq!(
        doc_fwd["components"]["securitySchemes"]["BearerAuth"]["scheme"],
        "bearer"
    );

    // Never emit OpenAPI 3.0 `"nullable": true`.
    assert!(
        !json_fwd.contains("\"nullable\""),
        "OpenAPI 3.1 must use JSON Schema 2020-12 type arrays, never 'nullable'"
    );

    // Verify all 45 paths exist.
    let paths = doc_fwd["paths"].as_object().unwrap();
    assert_eq!(paths.len(), AUTHZ_MATRIX.len());
    for policy in AUTHZ_MATRIX {
        let (iface, method) = crate::framing::split_qualified_method(policy.method).unwrap();
        let path_key = format!("/v1/{iface}/{method}");
        let op = &paths[&path_key]["post"];
        assert_eq!(op["operationId"], policy.method);
        assert_eq!(op["x-varlink-authz"]["fail_closed"], true);
        assert_eq!(
            op["x-varlink-authz"]["remote"]["permission"],
            policy.remote.permission
        );
    }

    // Verify JSON Schema 2020-12 nullable arrays `["<type>", "null"]`.
    let schemas = doc_fwd["components"]["schemas"].as_object().unwrap();
    let unit_status = &schemas["io.systemd.Manager.UnitStatus"];
    assert_eq!(
        unit_status["properties"]["pid"]["type"],
        json!(["integer", "null"])
    );
    assert_eq!(
        unit_status["properties"]["status_text"]["type"],
        json!(["string", "null"])
    );
    // Required fields exclude nullable ones.
    let required: Vec<&str> = unit_status["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(required.contains(&"name"));
    assert!(!required.contains(&"pid"));

    // Verify nullable `$ref` uses `anyOf` with `{"type": "null"}`.
    let sysupdate_req_schema =
        &paths["/v1/io.systemd.SysUpdate/Update"]["post"]["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(
        sysupdate_req_schema["properties"]["reboot_mode"],
        json!({
            "anyOf": [
                { "$ref": "#/components/schemas/io.systemd.SysUpdate.RebootMode" },
                { "type": "null" }
            ]
        })
    );

    // Verify collision-free identically-named types across Sysext and Confext.
    assert!(schemas.contains_key("io.systemd.Sysext.ExtensionStatus"));
    assert!(schemas.contains_key("io.systemd.Confext.ExtensionStatus"));
    assert!(schemas.contains_key("VarlinkError"));
}

// ---------------------------------------------------------------------------
// 4. Authz Matrix Completeness & Local `SO_PEERCRED` Tests
// ---------------------------------------------------------------------------

#[test]
fn authz_matrix_bijects_all_builtin_idl_methods_and_valid_iam_permissions() {
    let mut idl_methods = BTreeSet::new();
    for iface in all_builtin_interfaces() {
        for qm in iface.qualified_method_names() {
            assert!(idl_methods.insert(qm), "duplicate qualified method in IDLs");
        }
    }

    let mut matrix_methods = BTreeSet::new();
    for policy in AUTHZ_MATRIX {
        assert!(
            matrix_methods.insert(policy.method.to_owned()),
            "duplicate policy in AUTHZ_MATRIX: {}",
            policy.method
        );
        assert!(
            ALL_PERMISSIONS.contains(&policy.remote.permission),
            "policy {} references unknown IAM permission {}",
            policy.method,
            policy.remote.permission
        );
    }

    assert_eq!(idl_methods, matrix_methods);
    assert!(lookup_method_policy("io.systemd.Unknown.Method").is_none());
}

#[test]
fn local_peercred_matrix_enforces_root_nonroot_self_home_and_fail_closed() {
    let root = PeerCred {
        pid: 10,
        uid: 0,
        gid: 0,
    };
    let unpriv = PeerCred {
        pid: 20,
        uid: 1000,
        gid: 1000,
    };
    let alice = PeerCred {
        pid: 30,
        uid: 60001,
        gid: 60001,
    };
    let bob = PeerCred {
        pid: 31,
        uid: 60002,
        gid: 60002,
    };

    let resolver = |user: &str| match user {
        "alice" => Some(60001),
        "bob" => Some(60002),
        _ => None,
    };

    // Unknown method always fails closed even for root.
    let err = authorize_local(root, "io.systemd.Unknown.Boom", &json!({}), resolver).unwrap_err();
    assert_eq!(err.error, ERR_PERMISSION_DENIED);

    // Exhaustively check every policy entry for root vs non-root.
    for policy in AUTHZ_MATRIX {
        let params = match policy.remote.target_param {
            Some("user") => json!({ "user": "alice" }),
            Some(p) => json!({ p: "example-target" }),
            None => json!({}),
        };

        // Root is allowed on every defined method.
        assert!(
            authorize_local(root, policy.method, &params, resolver).is_ok(),
            "root should be allowed on {}",
            policy.method
        );

        match policy.local {
            LocalRule::AnyUid => {
                assert!(
                    authorize_local(unpriv, policy.method, &params, resolver).is_ok(),
                    "non-root should be allowed on read-only {}",
                    policy.method
                );
            }
            LocalRule::RootOnly => {
                let err = authorize_local(unpriv, policy.method, &params, resolver).unwrap_err();
                assert_eq!(
                    err.error, ERR_PERMISSION_DENIED,
                    "non-root must be denied on root-only {}",
                    policy.method
                );
            }
            LocalRule::RootOrTargetUser { .. } => {
                // Alice allowed for alice; denied for bob, unknown, or missing user.
                assert!(authorize_local(alice, policy.method, &json!({ "user": "alice" }), resolver).is_ok());
                assert_eq!(
                    authorize_local(alice, policy.method, &json!({ "user": "bob" }), resolver)
                        .unwrap_err()
                        .error,
                    ERR_PERMISSION_DENIED
                );
                assert_eq!(
                    authorize_local(bob, policy.method, &json!({ "user": "alice" }), resolver)
                        .unwrap_err()
                        .error,
                    ERR_PERMISSION_DENIED
                );
                assert_eq!(
                    authorize_local(alice, policy.method, &json!({ "user": "ghost" }), resolver)
                        .unwrap_err()
                        .error,
                    ERR_PERMISSION_DENIED
                );
                assert_eq!(
                    authorize_local(alice, policy.method, &json!({}), resolver)
                        .unwrap_err()
                        .error,
                    ERR_PERMISSION_DENIED
                );
                // Root allowed even when resolver returns None (handler returns NoSuchHome).
                assert!(
                    authorize_local(root, policy.method, &json!({ "user": "ghost" }), resolver)
                        .is_ok()
                );
            }
        }
    }

    // Home.Create and Home.Remove remain strictly RootOnly even for self.
    for m in ["io.systemd.Home.Create", "io.systemd.Home.Remove"] {
        assert_eq!(
            authorize_local(alice, m, &json!({ "user": "alice" }), resolver)
                .unwrap_err()
                .error,
            ERR_PERMISSION_DENIED
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Remote Cloud IAM `ML-DSA-87` SA JWT + Org RBAC Tests
// ---------------------------------------------------------------------------

#[test]
fn remote_authz_allows_valid_ml_dsa_87_jwt_and_enforces_rbac_roles() {
    let now = 1_750_000_000u64;
    let op_sa = TestSaKeypair::from_seed(11, "acme", "ops", "kid-ops-1");
    let reader_sa = TestSaKeypair::from_seed(12, "acme", "ro", "kid-ro-1");
    let owner_sa = TestSaKeypair::from_seed(13, "acme", "owner", "kid-owner-1");

    let mut keys = BTreeMap::new();
    keys.insert(op_sa.entry.kid.clone(), op_sa.entry.clone());
    keys.insert(reader_sa.entry.kid.clone(), reader_sa.entry.clone());
    keys.insert(owner_sa.entry.kid.clone(), owner_sa.entry.clone());

    let bindings = vec![
        allow_binding("acme", &op_sa.entry.principal, ROLE_CLUSTER_OPERATOR),
        allow_binding("acme", &reader_sa.entry.principal, ROLE_SYSROOT_READER),
        allow_binding("acme", &owner_sa.entry.principal, ROLE_OWNER),
    ];

    // Cluster Operator allowed on Manager.StartUnit (unit-scoped).
    let op_jwt = op_sa.sign_jwt(&default_claims(&op_sa, now));
    let op_env = RemoteAuthEnvelope {
        bearer_jwt: op_jwt,
        org_id: Some("org:acme".to_owned()),
        target_host: Some("node-1".to_owned()),
    };
    let op_ctx = RemoteAuthContext {
        envelope: &op_env,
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
        custom_roles: &[],
        tag_bindings: &[],
    };
    let verified = authorize_remote(
        &op_ctx,
        "io.systemd.Manager.StartUnit",
        &json!({ "unit": "nginx.service" }),
    )
    .unwrap();
    assert_eq!(verified.principal, op_sa.entry.principal);
    assert_eq!(verified.permission, PERM_VARLINK_MANAGER_MANAGE);
    assert_eq!(verified.target.kind, TargetKind::Unit);
    assert_eq!(verified.target.value.as_deref(), Some("nginx.service"));

    // Cluster Operator DENIED on FactoryReset, Home.Create, Credentials.Encrypt, Repart.Grow.
    for (method, params) in [
        ("io.systemd.Boot.FactoryReset", json!({ "confirm": "FACTORY-RESET" })),
        ("io.systemd.Home.Create", json!({ "user": "alice" })),
        ("io.systemd.Credentials.Encrypt", json!({ "plaintext_b64": "QQ==" })),
        ("io.systemd.Repart.Grow", json!({ "volume": "var", "target_bytes": 4096 })),
    ] {
        let err = authorize_remote(&op_ctx, method, &params).unwrap_err();
        assert_eq!(err.error, ERR_PERMISSION_DENIED, "operator must be denied on {method}");
    }

    // Sysroot Reader allowed on read-only, denied on manage.
    let ro_jwt = reader_sa.sign_jwt(&default_claims(&reader_sa, now));
    let ro_env = RemoteAuthEnvelope {
        bearer_jwt: ro_jwt,
        org_id: Some("org:acme".to_owned()),
        target_host: None,
    };
    let ro_ctx = RemoteAuthContext {
        envelope: &ro_env,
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
        custom_roles: &[],
        tag_bindings: &[],
    };
    let ro_ok = authorize_remote(&ro_ctx, "io.systemd.Manager.ListUnits", &json!({})).unwrap();
    assert_eq!(ro_ok.permission, PERM_VARLINK_MANAGER_READ);
    assert_eq!(
        authorize_remote(
            &ro_ctx,
            "io.systemd.Manager.StartUnit",
            &json!({ "unit": "nginx.service" })
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED
    );

    // Owner allowed on Boot.FactoryReset.
    let owner_jwt = owner_sa.sign_jwt(&default_claims(&owner_sa, now));
    let owner_env = RemoteAuthEnvelope {
        bearer_jwt: owner_jwt,
        org_id: Some("org:acme".to_owned()),
        target_host: None,
    };
    let owner_ctx = RemoteAuthContext {
        envelope: &owner_env,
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
        custom_roles: &[],
        tag_bindings: &[],
    };
    let reset_ok = authorize_remote(
        &owner_ctx,
        "io.systemd.Boot.FactoryReset",
        &json!({ "confirm": "FACTORY-RESET", "volume": "var" }),
    )
    .unwrap();
    assert_eq!(reset_ok.permission, PERM_VARLINK_BOOT_FACTORY_RESET);
    assert_eq!(reset_ok.target.kind, TargetKind::Host);
    assert_eq!(reset_ok.target.value.as_deref(), Some("node-1"));
}

#[test]
fn remote_authz_enforces_explicit_deny_override_and_token_scopes_and_targets() {
    let now = 1_750_000_000u64;
    let owner_sa = TestSaKeypair::from_seed(21, "acme", "owner", "kid-owner-2");
    let mut keys = BTreeMap::new();
    keys.insert(owner_sa.entry.kid.clone(), owner_sa.entry.clone());
    let bindings = vec![allow_binding("acme", &owner_sa.entry.principal, ROLE_OWNER)];

    // Explicit Deny overrides Owner Allow.
    let deny_policies = vec![IamDenyPolicyRecord {
        id: "deny-factory-reset".to_owned(),
        org_id: "org:acme".to_owned(),
        resource_id: "org:acme".to_owned(),
        display_name: "Block remote factory reset".to_owned(),
        rules: vec![IamDenyRule {
            denied_principals: vec![owner_sa.entry.principal.clone()],
            exception_principals: vec![],
            denied_permissions: vec![PERM_VARLINK_BOOT_FACTORY_RESET.to_owned()],
            condition: None,
        }],
        created_by: 1,
        created_at: 1000,
    }];

    let jwt = owner_sa.sign_jwt(&default_claims(&owner_sa, now));
    let env = RemoteAuthEnvelope {
        bearer_jwt: jwt,
        org_id: Some("org:acme".to_owned()),
        target_host: Some("node-1".to_owned()),
    };
    let ctx = RemoteAuthContext {
        envelope: &env,
        expected_audience: "varlink.os.example",
        expected_issuer: None,
        resource_id: "org:acme",
        host_org_id: "org:acme",
        host_id: Some("node-1"),
        resource_kind: None,
        now_sec: now,
        policy_epoch: 2,
        key_lookup: &keys,
        bindings: &bindings,
        deny_policies: &deny_policies,
        custom_roles: &[],
        tag_bindings: &[],
    };
    assert_eq!(
        authorize_remote(
            &ctx,
            "io.systemd.Boot.FactoryReset",
            &json!({ "confirm": "FACTORY-RESET" })
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED
    );
    // Un-denied method still succeeds for Owner.
    assert!(authorize_remote(&ctx, "io.systemd.Boot.GetStatus", &json!({})).is_ok());

    // Scoped token with explicit `varlink_scopes` + `varlink_targets` attenuation.
    let mut scoped_claims = default_claims(&owner_sa, now);
    scoped_claims["varlink_scopes"] = json!(["varlink.manager.manage"]);
    scoped_claims["varlink_targets"] = json!({
        "hosts": ["node-1"],
        "units": ["nginx.service"]
    });
    let scoped_env = RemoteAuthEnvelope {
        bearer_jwt: owner_sa.sign_jwt(&scoped_claims),
        org_id: Some("org:acme".to_owned()),
        target_host: Some("node-1".to_owned()),
    };
    let scoped_ctx = RemoteAuthContext {
        envelope: &scoped_env,
        deny_policies: &[],
        ..ctx
    };
    // Exact permitted unit + method succeeds.
    assert!(
        authorize_remote(
            &scoped_ctx,
            "io.systemd.Manager.RestartUnit",
            &json!({ "unit": "nginx.service" })
        )
        .is_ok()
    );
    // Different unit rejected by token target allowlist.
    assert_eq!(
        authorize_remote(
            &scoped_ctx,
            "io.systemd.Manager.RestartUnit",
            &json!({ "unit": "sshd.service" })
        )
        .unwrap_err()
        .error,
        ERR_PERMISSION_DENIED
    );
    // Different permission rejected by token scope allowlist even though SA has ROLE_OWNER.
    assert_eq!(
        authorize_remote(&scoped_ctx, "io.systemd.Boot.GetStatus", &json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );
}

#[test]
fn remote_authz_rejects_tampered_sig_expired_wrong_org_wrong_context_and_downgrade() {
    let now = 1_750_000_000u64;
    let acme_sa = TestSaKeypair::from_seed(31, "acme", "ops", "kid-acme");
    let evil_sa = TestSaKeypair::from_seed(32, "evil", "ops", "kid-evil");
    let mut revoked_sa = TestSaKeypair::from_seed(33, "acme", "revoked", "kid-revoked");
    revoked_sa.entry.revoked = true;

    let mut keys = BTreeMap::new();
    keys.insert(acme_sa.entry.kid.clone(), acme_sa.entry.clone());
    keys.insert(evil_sa.entry.kid.clone(), evil_sa.entry.clone());
    keys.insert(revoked_sa.entry.kid.clone(), revoked_sa.entry.clone());

    let bindings = vec![
        allow_binding("acme", &acme_sa.entry.principal, ROLE_OWNER),
        allow_binding("acme", &revoked_sa.entry.principal, ROLE_OWNER),
        allow_binding("evil", &evil_sa.entry.principal, ROLE_OWNER),
    ];

    let check_denied = |env: &RemoteAuthEnvelope, host_org: &str, resource_id: &str| {
        let ctx = RemoteAuthContext {
            envelope: env,
            expected_audience: "varlink.os.example",
            expected_issuer: None,
            resource_id,
            host_org_id: host_org,
            host_id: Some("node-1"),
            resource_kind: None,
            now_sec: now,
            policy_epoch: 1,
            key_lookup: &keys,
            bindings: &bindings,
            deny_policies: &[],
            custom_roles: &[],
            tag_bindings: &[],
        };
        let err = authorize_remote(&ctx, "io.systemd.Manager.ListUnits", &json!({})).unwrap_err();
        assert_eq!(err.error, ERR_PERMISSION_DENIED);
    };

    // 1. Tampered signature byte.
    let valid_jwt = acme_sa.sign_jwt(&default_claims(&acme_sa, now));
    let mut parts: Vec<&str> = valid_jwt.split('.').collect();
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    sig_bytes[0] ^= 0xff;
    let bad_sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
    parts[2] = &bad_sig_b64;
    let tampered_sig_jwt = parts.join(".");
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: tampered_sig_jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 2. Non-empty FIPS 204 context fails RFC 9964 empty-context verification.
    let wrong_ctx_jwt = acme_sa.sign_jwt_with_ctx(
        JWT_ALG_ML_DSA_87,
        Some(&acme_sa.entry.kid),
        &default_claims(&acme_sa, now),
        b"non-empty-ctx",
    );
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: wrong_ctx_jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 3. Algorithm downgrade (RS256) rejected.
    let rs256_jwt = acme_sa.sign_jwt_with_ctx(
        "RS256",
        Some(&acme_sa.entry.kid),
        &default_claims(&acme_sa, now),
        b"",
    );
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: rs256_jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 4. Expired token rejected.
    let mut expired = default_claims(&acme_sa, now);
    expired["exp"] = json!(now - 120);
    expired["iat"] = json!(now - 300);
    expired["nbf"] = json!(now - 300);
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: acme_sa.sign_jwt(&expired),
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 5. Future `nbf` rejected.
    let mut not_yet = default_claims(&acme_sa, now);
    not_yet["nbf"] = json!(now + 120);
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: acme_sa.sign_jwt(&not_yet),
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 6. Wrong audience rejected.
    let mut wrong_aud = default_claims(&acme_sa, now);
    wrong_aud["aud"] = json!("https://other.example");
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: acme_sa.sign_jwt(&wrong_aud),
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 7. Cross-org SA key (`evil` SA targeting `acme` host) rejected.
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: evil_sa.sign_jwt(&default_claims(&evil_sa, now)),
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 8. Cross-org envelope `org_id` mismatch rejected.
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: valid_jwt.clone(),
            org_id: Some("org:evil".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // 9. Target host mismatch rejected.
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: valid_jwt,
            org_id: Some("org:acme".to_owned()),
            target_host: Some("node-other".to_owned()),
        },
        "org:acme",
        "org:acme",
    );

    // 10. Revoked SA key rejected.
    check_denied(
        &RemoteAuthEnvelope {
            bearer_jwt: revoked_sa.sign_jwt(&default_claims(&revoked_sa, now)),
            org_id: Some("org:acme".to_owned()),
            target_host: None,
        },
        "org:acme",
        "org:acme",
    );

    // Direct verify_jws_ml_dsa_87 negative check on short key.
    assert!(!verify_jws_ml_dsa_87("AAAA", "hdr.pay", "BBBB"));
    assert!(!verify_jws_ml_dsa_87(&acme_sa.pub_b64, "", "BBBB"));
}

// ---------------------------------------------------------------------------
// 6. Dispatcher Introspection, Authz-Before-Handler, and `_auth` Strip Tests
// ---------------------------------------------------------------------------

#[test]
fn dispatcher_handles_introspection_and_enforces_authz_before_handlers() {
    let mut svc = VarlinkService::new(ServiceMeta::new(
        "os-project",
        "os-varlinkd",
        "0.6.0",
        "https://os.example",
    ));
    svc.register_all_systemd_interfaces();

    let handler_calls = Arc::new(AtomicUsize::new(0));
    let seen_auth_key = Arc::new(AtomicUsize::new(0));

    {
        let handler_calls = Arc::clone(&handler_calls);
        let seen_auth_key = Arc::clone(&seen_auth_key);
        svc.register_method_handler("io.systemd.Manager.StartUnit", move |_m, params, caller| {
            handler_calls.fetch_add(1, Ordering::SeqCst);
            if params.get(REMOTE_AUTH_PARAM_KEY).is_some() {
                seen_auth_key.fetch_add(1, Ordering::SeqCst);
            }
            let unit = params["unit"].as_str().unwrap_or("");
            let caller_kind = match caller {
                CallerIdentity::Local(_) => "local",
                CallerIdentity::Remote(_) => "remote",
            };
            Ok(VarlinkReply::ok(json!({
                "status": {
                    "name": unit,
                    "caller": caller_kind,
                }
            })))
        });
    }

    let root = PeerCred { pid: 1, uid: 0, gid: 0 };
    let unpriv = PeerCred { pid: 99, uid: 1000, gid: 1000 };

    // 1. Local GetInfo succeeds for non-root and lists org.varlink.service + 8 systemd interfaces.
    let info = svc
        .dispatch_local(unpriv, &VarlinkCall::empty("org.varlink.service.GetInfo"), |_| None)
        .unwrap();
    assert_eq!(info.parameters["product"], "os-varlinkd");
    let ifaces = info.parameters["interfaces"].as_array().unwrap();
    assert_eq!(ifaces.len(), 9);
    assert!(ifaces.iter().any(|v| v == "io.systemd.Manager"));
    assert!(ifaces.iter().any(|v| v == ORG_VARLINK_SERVICE_INTERFACE));

    // 2. Local GetInterfaceDescription returns parseable IDL, or InterfaceNotFound for unknown.
    let desc = svc
        .dispatch_local(
            unpriv,
            &VarlinkCall::new(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": "io.systemd.Repart" }),
            ),
            |_| None,
        )
        .unwrap();
    let parsed = parse_idl(desc.parameters["description"].as_str().unwrap()).unwrap();
    assert_eq!(parsed.name, "io.systemd.Repart");

    let missing_desc = svc
        .dispatch_local(
            unpriv,
            &VarlinkCall::new(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": "io.systemd.DoesNotExist" }),
            ),
            |_| None,
        )
        .unwrap_err();
    assert_eq!(missing_desc.error, ERR_INTERFACE_NOT_FOUND);

    // 3. Non-root calling root-only StartUnit is blocked BEFORE handler executes.
    let denied = svc
        .dispatch_local(
            unpriv,
            &VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "web.service" })),
            |_| None,
        )
        .unwrap_err();
    assert_eq!(denied.error, ERR_PERMISSION_DENIED);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);

    // 4. Root calling StartUnit invokes handler.
    let ok_local = svc
        .dispatch_local(
            root,
            &VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "web.service" })),
            |_| None,
        )
        .unwrap();
    assert_eq!(ok_local.parameters["status"]["caller"], "local");
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);

    // 5. Authorized method without registered handler returns MethodNotImplemented.
    let not_impl = svc
        .dispatch_local(root, &VarlinkCall::empty("io.systemd.Manager.ListUnits"), |_| None)
        .unwrap_err();
    assert_eq!(not_impl.error, ERR_METHOD_NOT_IMPLEMENTED);

    // 6. Remote dispatch strips `_auth` BEFORE invoking handler and verifies JWT + RBAC.
    let now = 1_750_000_000u64;
    let sa = TestSaKeypair::from_seed(41, "acme", "ops", "kid-disp-1");
    let mut keys = BTreeMap::new();
    keys.insert(sa.entry.kid.clone(), sa.entry.clone());
    let bindings = vec![allow_binding("acme", &sa.entry.principal, ROLE_CLUSTER_OPERATOR)];
    let jwt = sa.sign_jwt(&default_claims(&sa, now));
    let env = RemoteAuthEnvelope {
        bearer_jwt: jwt,
        org_id: Some("org:acme".to_owned()),
        target_host: Some("node-1".to_owned()),
    };
    let mut remote_call =
        VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "web.service" }));
    attach_remote_auth(&mut remote_call, env.clone()).unwrap();

    let ctx = RemoteAuthContext {
        envelope: &env,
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
        custom_roles: &[],
        tag_bindings: &[],
    };
    let ok_remote = svc.dispatch_remote(&ctx, &remote_call).unwrap();
    assert_eq!(ok_remote.parameters["status"]["caller"], "remote");
    assert_eq!(handler_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        seen_auth_key.load(Ordering::SeqCst),
        0,
        "_auth metadata must ALWAYS be stripped before reaching method handlers"
    );

    // 7. Remote call with conflicting `_auth.bearer_jwt` fails closed before handler runs.
    let mut conflicting_call =
        VarlinkCall::new("io.systemd.Manager.StartUnit", json!({ "unit": "web.service" }));
    attach_remote_auth(
        &mut conflicting_call,
        RemoteAuthEnvelope {
            bearer_jwt: "other.jwt.token".to_owned(),
            org_id: Some("org:acme".to_owned()),
            target_host: Some("node-1".to_owned()),
        },
    )
    .unwrap();
    let conflict_err = svc.dispatch_remote(&ctx, &conflicting_call).unwrap_err();
    assert_eq!(conflict_err.error, ERR_PERMISSION_DENIED);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 2);

    // 8. Remote service-level OpenAPI 3.1 helper works cleanly.
    let spec = svc.openapi_3_1("Varlinkd", "0.6.0");
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(spec["paths"].as_object().unwrap().len(), AUTHZ_MATRIX.len());
}

#[test]
fn remote_authz_and_dispatcher_edge_cases_cover_missing_targets_partial_service_and_oauth_scope() {
    let now = 1_750_000_000u64;
    let sa = TestSaKeypair::from_seed(55, "acme", "ops", "kid-edge-1");
    let mut keys = BTreeMap::new();
    keys.insert(sa.entry.kid.clone(), sa.entry.clone());
    let bindings = vec![allow_binding("acme", &sa.entry.principal, ROLE_CLUSTER_OPERATOR)];

    // Space-separated OAuth2 `scope` claim with prefix wildcard `varlink.boot.*` + `varlink.introspect`.
    let mut claims = default_claims(&sa, now);
    claims["scope"] = json!("varlink.introspect varlink.boot.*");
    let env = RemoteAuthEnvelope {
        bearer_jwt: sa.sign_jwt(&claims),
        org_id: Some("org:acme".to_owned()),
        target_host: Some("node-1".to_owned()),
    };
    let ctx = RemoteAuthContext {
        envelope: &env,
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
        custom_roles: &[],
        tag_bindings: &[],
    };

    // Allowed by `varlink.boot.*` scope and ROLE_CLUSTER_OPERATOR.
    assert!(authorize_remote(&ctx, "io.systemd.Boot.Bless", &json!({})).is_ok());
    // Denied by scope (Manager not listed in space-separated `scope`).
    assert_eq!(
        authorize_remote(&ctx, "io.systemd.Manager.ListUnits", &json!({}))
            .unwrap_err()
            .error,
        ERR_PERMISSION_DENIED
    );

    // Missing required target parameter returns InvalidParameter.
    let full_env = RemoteAuthEnvelope {
        bearer_jwt: sa.sign_jwt(&default_claims(&sa, now)),
        org_id: Some("org:acme".to_owned()),
        target_host: Some("node-1".to_owned()),
    };
    let full_ctx = RemoteAuthContext {
        envelope: &full_env,
        ..ctx
    };
    let missing_unit =
        authorize_remote(&full_ctx, "io.systemd.Manager.StartUnit", &json!({})).unwrap_err();
    assert_eq!(missing_unit.error, ERR_INVALID_PARAMETER);
    assert_eq!(missing_unit.parameters["parameter"], "unit");

    // Partial VarlinkService hosting only Manager returns InterfaceNotFound for authorized Boot.GetStatus,
    // and allows remote GetInfo via PERM_VARLINK_INTROSPECT.
    let mut partial = VarlinkService::new(ServiceMeta::default());
    partial.register_builtin_interface("io.systemd.Manager").unwrap();
    let info_remote = partial
        .dispatch_remote(&ctx, &VarlinkCall::empty("org.varlink.service.GetInfo"))
        .unwrap();
    assert_eq!(
        info_remote.parameters["interfaces"],
        json!(["io.systemd.Manager", "org.varlink.service"])
    );
    let not_hosted = partial
        .dispatch_remote(&ctx, &VarlinkCall::empty("io.systemd.Boot.GetStatus"))
        .unwrap_err();
    assert_eq!(not_hosted.error, ERR_INTERFACE_NOT_FOUND);
}
