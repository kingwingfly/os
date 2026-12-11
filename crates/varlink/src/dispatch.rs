//! Varlink service dispatcher implementing built-in `org.varlink.service` introspection
//! (`GetInfo`, `GetInterfaceDescription`) and strictly enforcing `authorize_local` /
//! `authorize_remote` BEFORE invoking any method handler.

use crate::authz::{
    PeerCred, RemoteAuthContext, VerifiedRemotePrincipal, authorize_local, authorize_remote,
};
use crate::framing::{
    VarlinkCall, VarlinkError, VarlinkReply, strip_remote_auth_from_params,
};
use crate::idl::{
    ALL_SYSTEMD_INTERFACES, IdlError, InterfaceDef, ORG_VARLINK_SERVICE_INTERFACE,
    builtin_idl_source, parse_idl,
};
use crate::openapi::generate_openapi_3_1;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Metadata reported by `org.varlink.service.GetInfo`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceMeta {
    pub vendor: String,
    pub product: String,
    pub version: String,
    pub url: String,
}

impl ServiceMeta {
    pub fn new(
        vendor: impl Into<String>,
        product: impl Into<String>,
        version: impl Into<String>,
        url: impl Into<String>,
    ) -> Self {
        Self {
            vendor: vendor.into(),
            product: product.into(),
            version: version.into(),
            url: url.into(),
        }
    }
}

impl Default for ServiceMeta {
    fn default() -> Self {
        Self {
            vendor: "os".to_owned(),
            product: "os-varlinkd".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            url: "https://varlink.org".to_owned(),
        }
    }
}

/// Authenticated caller identity passed to method handlers AFTER authorization succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallerIdentity {
    /// Local Unix-domain peer authenticated via kernel `SO_PEERCRED`.
    Local(PeerCred),
    /// Remote Cloud IAM Service Account authenticated via RFC 9964 `ML-DSA-87` JWT + org RBAC.
    Remote(Box<VerifiedRemotePrincipal>),
}

/// Boxed handler callback invoked after authorization and IDL routing checks pass.
pub type MethodHandler =
    Box<dyn Fn(&str, &Value, &CallerIdentity) -> Result<VarlinkReply, VarlinkError> + Send + Sync>;

struct RegisteredInterface {
    source: String,
    def: InterfaceDef,
}

/// Varlink service registry and fail-closed local/remote method dispatcher.
pub struct VarlinkService {
    meta: ServiceMeta,
    interfaces: BTreeMap<String, RegisteredInterface>,
    method_handlers: BTreeMap<String, MethodHandler>,
    interface_handlers: BTreeMap<String, MethodHandler>,
}

impl VarlinkService {
    /// Construct a new [`VarlinkService`] with built-in `org.varlink.service` registered.
    pub fn new(meta: ServiceMeta) -> Self {
        let mut service = Self {
            meta,
            interfaces: BTreeMap::new(),
            method_handlers: BTreeMap::new(),
            interface_handlers: BTreeMap::new(),
        };
        service
            .register_builtin_interface(ORG_VARLINK_SERVICE_INTERFACE)
            .expect("built-in org.varlink.service IDL must always parse");
        service
    }

    /// Return the service metadata reported by `org.varlink.service.GetInfo`.
    pub fn meta(&self) -> &ServiceMeta {
        &self.meta
    }

    /// Parse, validate, and register a `.varlink` interface definition.
    pub fn register_interface(&mut self, idl_source: &str) -> Result<&InterfaceDef, IdlError> {
        let def = parse_idl(idl_source)?;
        let name = def.name.clone();
        self.interfaces.insert(
            name.clone(),
            RegisteredInterface {
                source: idl_source.to_owned(),
                def,
            },
        );
        Ok(&self.interfaces[&name].def)
    }

    /// Register one of the embedded built-in Varlink interfaces (`org.varlink.service`
    /// or any of the 8 `io.systemd.*` interfaces).
    pub fn register_builtin_interface(&mut self, iface: &str) -> Result<&InterfaceDef, IdlError> {
        let Some(src) = builtin_idl_source(iface) else {
            return Err(IdlError::new(
                1,
                1,
                format!("unknown built-in Varlink interface '{iface}'"),
            ));
        };
        self.register_interface(src)
    }

    /// Register all 8 canonical `io.systemd.*` Varlink interfaces on this service.
    pub fn register_all_systemd_interfaces(&mut self) -> &mut Self {
        for iface in ALL_SYSTEMD_INTERFACES {
            self.register_builtin_interface(iface)
                .expect("built-in systemd IDL must always parse");
        }
        self
    }

    /// Return deterministically sorted names of all registered interfaces.
    pub fn interface_names(&self) -> Vec<String> {
        self.interfaces.keys().cloned().collect()
    }

    /// Look up the parsed AST of a registered interface.
    pub fn interface_def(&self, iface: &str) -> Option<&InterfaceDef> {
        self.interfaces.get(iface).map(|entry| &entry.def)
    }

    /// Look up the raw `.varlink` IDL text of a registered interface.
    pub fn interface_description(&self, iface: &str) -> Option<&str> {
        self.interfaces.get(iface).map(|entry| entry.source.as_str())
    }

    /// Register a handler for a specific fully-qualified method (`<interface>.<Method>`).
    pub fn register_method_handler<F>(
        &mut self,
        qualified_method: impl Into<String>,
        handler: F,
    ) -> &mut Self
    where
        F: Fn(&str, &Value, &CallerIdentity) -> Result<VarlinkReply, VarlinkError>
            + Send
            + Sync
            + 'static,
    {
        self.method_handlers
            .insert(qualified_method.into(), Box::new(handler));
        self
    }

    /// Register a fallback handler invoked for any method belonging to `interface`
    /// that does not have a more specific per-method handler.
    pub fn register_interface_handler<F>(
        &mut self,
        interface: impl Into<String>,
        handler: F,
    ) -> &mut Self
    where
        F: Fn(&str, &Value, &CallerIdentity) -> Result<VarlinkReply, VarlinkError>
            + Send
            + Sync
            + 'static,
    {
        self.interface_handlers
            .insert(interface.into(), Box::new(handler));
        self
    }

    /// Generate a deterministic OpenAPI 3.1.0 JSON projection for all interfaces
    /// currently registered on this service.
    pub fn openapi_3_1(&self, title: &str, version: &str) -> Value {
        let defs: Vec<&InterfaceDef> = self.interfaces.values().map(|e| &e.def).collect();
        generate_openapi_3_1(&defs, title, version)
    }

    /// Dispatch a local Unix-domain Varlink call, strictly enforcing [`authorize_local`]
    /// BEFORE invoking `org.varlink.service` introspection or any registered handler.
    pub fn dispatch_local(
        &self,
        cred: PeerCred,
        call: &VarlinkCall,
        target_uid_resolver: impl Fn(&str) -> Option<u32>,
    ) -> Result<VarlinkReply, VarlinkError> {
        call.validate()?;
        authorize_local(cred, &call.method, &call.parameters, target_uid_resolver)?;
        let caller = CallerIdentity::Local(cred);
        self.invoke_authorized(&call.method, &call.parameters, &caller)
    }

    /// Dispatch a remote Varlink call, strictly stripping any `_auth` metadata from
    /// `call.parameters` and enforcing [`authorize_remote`] BEFORE invoking any handler.
    pub fn dispatch_remote(
        &self,
        ctx: &RemoteAuthContext<'_>,
        call: &VarlinkCall,
    ) -> Result<VarlinkReply, VarlinkError> {
        call.validate()?;
        let mut clean_params = call.parameters.clone();
        if let Some(inline_auth) = strip_remote_auth_from_params(&mut clean_params)? {
            if inline_auth.bearer_jwt != ctx.envelope.bearer_jwt {
                return Err(VarlinkError::permission_denied(
                    "conflicting bearer_jwt between transport auth envelope and _auth parameter",
                ));
            }
            if let (Some(inline_org), Some(env_org)) =
                (inline_auth.org_id.as_deref(), ctx.envelope.org_id.as_deref())
                && inline_org != env_org
            {
                return Err(VarlinkError::permission_denied(
                    "conflicting org_id between transport auth envelope and _auth parameter",
                ));
            }
            if let (Some(inline_host), Some(env_host)) = (
                inline_auth.target_host.as_deref(),
                ctx.envelope.target_host.as_deref(),
            ) && inline_host != env_host
            {
                return Err(VarlinkError::permission_denied(
                    "conflicting target_host between transport auth envelope and _auth parameter",
                ));
            }
        }
        let principal = authorize_remote(ctx, &call.method, &clean_params)?;
        let caller = CallerIdentity::Remote(Box::new(principal));
        self.invoke_authorized(&call.method, &clean_params, &caller)
    }

    fn invoke_authorized(
        &self,
        qualified_method: &str,
        params: &Value,
        caller: &CallerIdentity,
    ) -> Result<VarlinkReply, VarlinkError> {
        match qualified_method {
            "org.varlink.service.GetInfo" => return Ok(self.handle_get_info()),
            "org.varlink.service.GetInterfaceDescription" => {
                return self.handle_get_interface_description(params);
            }
            _ => {}
        }

        let Some((iface, method_name)) = crate::framing::split_qualified_method(qualified_method)
        else {
            return Err(VarlinkError::invalid_parameter("method"));
        };
        let Some(registered) = self.interfaces.get(iface) else {
            return Err(VarlinkError::interface_not_found(iface));
        };
        if registered.def.find_method(method_name).is_none() {
            return Err(VarlinkError::method_not_found(qualified_method));
        }

        if let Some(handler) = self.method_handlers.get(qualified_method) {
            return handler(qualified_method, params, caller);
        }
        if let Some(handler) = self.interface_handlers.get(iface) {
            return handler(qualified_method, params, caller);
        }
        Err(VarlinkError::method_not_implemented(qualified_method))
    }

    fn handle_get_info(&self) -> VarlinkReply {
        VarlinkReply::ok(json!({
            "vendor": self.meta.vendor,
            "product": self.meta.product,
            "version": self.meta.version,
            "url": self.meta.url,
            "interfaces": self.interface_names(),
        }))
    }

    fn handle_get_interface_description(&self, params: &Value) -> Result<VarlinkReply, VarlinkError> {
        let Some(iface) = params
            .get("interface")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Err(VarlinkError::invalid_parameter("interface"));
        };
        let Some(desc) = self.interface_description(iface) else {
            return Err(VarlinkError::interface_not_found(iface));
        };
        Ok(VarlinkReply::ok(json!({ "description": desc })))
    }
}
