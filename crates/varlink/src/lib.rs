#![forbid(unsafe_code)]

//! Varlink IPC protocol, `.varlink` IDL parser/validator, 8 canonical `io.systemd.*`
//! interfaces, `org.varlink.service` introspection, deterministic OpenAPI 3.1.0
//! projection, and fail-closed local (`SO_PEERCRED`) + remote (Cloud IAM `ML-DSA-87`
//! SA JWT + org RBAC) authorization.
//!
//! Compiles cleanly on both native Linux and `wasm32-wasip1` with zero `unsafe`,
//! zero `ml-kem`, zero `aws-lc-sys`, zero `wasm-bindgen`, and zero `tokio` dependencies.

pub mod authz;
pub mod dispatch;
pub mod framing;
pub mod idl;
pub mod openapi;

#[cfg(test)]
mod tests;

pub use authz::{
    AUTHZ_MATRIX, AuthorizedTarget, LocalRule, ML_DSA_87_SIGNATURE_LEN, MethodPolicy, PeerCred,
    RemoteAuthContext, RemoteRule, SaKeyEntry, SaKeyLookup, TargetKind, VerifiedRemotePrincipal,
    authorize_local, authorize_remote, lookup_method_policy, verify_jws_ml_dsa_87,
};
pub use dispatch::{CallerIdentity, MethodHandler, ServiceMeta, VarlinkService};
pub use framing::{
    ERR_INTERFACE_NOT_FOUND, ERR_INVALID_PARAMETER, ERR_METHOD_NOT_FOUND,
    ERR_METHOD_NOT_IMPLEMENTED, ERR_PERMISSION_DENIED, ERR_SYSTEMD_ERROR, FrameError,
    MAX_VARLINK_FRAME_BYTES, REMOTE_AUTH_PARAM_KEY, RemoteAuthEnvelope, RemoteTransportPreamble,
    VarlinkCall, VarlinkError, VarlinkFrameReader, VarlinkReply, VarlinkResponse,
    attach_remote_auth, decode_call_frame, decode_frame, decode_frame_bytes, decode_response_frame,
    drain_wire_frames, encode_frame, encode_frame_bytes, extract_and_strip_remote_auth, read_frame,
    read_frame_raw, split_qualified_method, strip_remote_auth_from_params, write_frame,
};
pub use idl::{
    ALL_SYSTEMD_INTERFACES, EnumVariant, ErrorDef, FieldDef, IdlError, InterfaceDef, MethodDef,
    ORG_VARLINK_SERVICE_INTERFACE, PrimitiveType, TypeBody, TypeDef, TypeExpr, VARLINK_SOCKET_DIR,
    all_builtin_interfaces, all_systemd_interfaces, builtin_idl_source, parse_builtin_interface,
    parse_idl, socket_path_for_interface, valid_field_name, valid_interface_name,
    valid_member_name, validate_interface, validated_socket_path_for_interface,
};
pub use openapi::generate_openapi_3_1;
