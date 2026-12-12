//! `.varlink` Interface Definition Language (IDL) parser, validator, AST,
//! built-in `org.varlink.service` introspection IDL, and the 8 canonical
//! embedded `io.systemd.*` IDLs.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Canonical runtime directory hosting local `AF_UNIX` Varlink sockets.
pub const VARLINK_SOCKET_DIR: &str = "/run/systemd";

/// Built-in Varlink introspection interface name.
pub const ORG_VARLINK_SERVICE_INTERFACE: &str = "org.varlink.service";

/// Maximum permitted byte length of a `.varlink` IDL source document (`256 KiB`).
pub const MAX_IDL_BYTES: usize = 256 * 1024;

/// Maximum permitted nesting depth for composite types (nullable/array/map/inline struct).
pub const MAX_IDL_NESTING_DEPTH: usize = 32;

/// Maximum permitted total top-level declarations (`types + methods + errors`) in a single IDL.
pub const MAX_IDL_MEMBERS: usize = 2048;

/// Canonical list of all 8 `io.systemd.*` control-plane Varlink interfaces.
pub const ALL_SYSTEMD_INTERFACES: &[&str] = &[
    "io.systemd.Manager",
    "io.systemd.Boot",
    "io.systemd.SysUpdate",
    "io.systemd.Sysext",
    "io.systemd.Confext",
    "io.systemd.Home",
    "io.systemd.Credentials",
    "io.systemd.Repart",
];

pub const IDL_ORG_VARLINK_SERVICE: &str = include_str!("../idl/org.varlink.service.varlink");
pub const IDL_IO_SYSTEMD_MANAGER: &str = include_str!("../idl/io.systemd.Manager.varlink");
pub const IDL_IO_SYSTEMD_BOOT: &str = include_str!("../idl/io.systemd.Boot.varlink");
pub const IDL_IO_SYSTEMD_SYSUPDATE: &str = include_str!("../idl/io.systemd.SysUpdate.varlink");
pub const IDL_IO_SYSTEMD_SYSEXT: &str = include_str!("../idl/io.systemd.Sysext.varlink");
pub const IDL_IO_SYSTEMD_CONFEXT: &str = include_str!("../idl/io.systemd.Confext.varlink");
pub const IDL_IO_SYSTEMD_HOME: &str = include_str!("../idl/io.systemd.Home.varlink");
pub const IDL_IO_SYSTEMD_CREDENTIALS: &str = include_str!("../idl/io.systemd.Credentials.varlink");
pub const IDL_IO_SYSTEMD_REPART: &str = include_str!("../idl/io.systemd.Repart.varlink");

/// Compute the canonical local `AF_UNIX` Varlink socket path (`/run/systemd/<iface>`).
pub fn socket_path_for_interface(iface: &str) -> String {
    format!("{VARLINK_SOCKET_DIR}/{iface}")
}

/// Validate `iface` as a reverse-domain Varlink interface name and return its
/// validated `/run/systemd/<iface>` Unix socket path (checked against `UNIX_PATH_MAX`).
pub fn validated_socket_path_for_interface(iface: &str) -> Result<String, IdlError> {
    if !valid_interface_name(iface) {
        return Err(IdlError::new(
            1,
            1,
            format!("invalid Varlink interface name '{iface}'"),
        ));
    }
    let path = socket_path_for_interface(iface);
    abi::socket::validate_unix_path(&path).map_err(|errno| {
        IdlError::new(
            1,
            1,
            format!("invalid Varlink socket path '{path}' ({errno:?})"),
        )
    })?;
    Ok(path)
}

/// Return the embedded canonical `.varlink` IDL source text for `org.varlink.service`
/// or any of the 8 `io.systemd.*` interfaces.
pub fn builtin_idl_source(iface: &str) -> Option<&'static str> {
    match iface {
        ORG_VARLINK_SERVICE_INTERFACE => Some(IDL_ORG_VARLINK_SERVICE),
        "io.systemd.Manager" => Some(IDL_IO_SYSTEMD_MANAGER),
        "io.systemd.Boot" => Some(IDL_IO_SYSTEMD_BOOT),
        "io.systemd.SysUpdate" => Some(IDL_IO_SYSTEMD_SYSUPDATE),
        "io.systemd.Sysext" => Some(IDL_IO_SYSTEMD_SYSEXT),
        "io.systemd.Confext" => Some(IDL_IO_SYSTEMD_CONFEXT),
        "io.systemd.Home" => Some(IDL_IO_SYSTEMD_HOME),
        "io.systemd.Credentials" => Some(IDL_IO_SYSTEMD_CREDENTIALS),
        "io.systemd.Repart" => Some(IDL_IO_SYSTEMD_REPART),
        _ => None,
    }
}

/// Parse and validate a built-in embedded Varlink interface by name.
pub fn parse_builtin_interface(iface: &str) -> Option<InterfaceDef> {
    let src = builtin_idl_source(iface)?;
    Some(parse_idl(src).expect("embedded built-in Varlink IDL must always be valid"))
}

/// Return parsed [`InterfaceDef`]s for all 8 canonical `io.systemd.*` interfaces.
pub fn all_systemd_interfaces() -> Vec<InterfaceDef> {
    ALL_SYSTEMD_INTERFACES
        .iter()
        .map(|iface| parse_builtin_interface(iface).expect("all systemd interfaces embedded"))
        .collect()
}

/// Return parsed [`InterfaceDef`]s for `org.varlink.service` plus all 8 `io.systemd.*` interfaces.
pub fn all_builtin_interfaces() -> Vec<InterfaceDef> {
    let mut out = Vec::with_capacity(1 + ALL_SYSTEMD_INTERFACES.len());
    out.push(
        parse_builtin_interface(ORG_VARLINK_SERVICE_INTERFACE)
            .expect("org.varlink.service embedded"),
    );
    out.extend(all_systemd_interfaces());
    out
}

// ---------------------------------------------------------------------------
// AST Types
// ---------------------------------------------------------------------------

/// Primitive Varlink value types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrimitiveType {
    Bool,
    Int,
    Float,
    String,
    Object,
}

impl PrimitiveType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Float => "float",
            Self::String => "string",
            Self::Object => "object",
        }
    }
}

/// Varlink type expression.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeExpr {
    Primitive(PrimitiveType),
    Nullable(Box<TypeExpr>),
    Array(Box<TypeExpr>),
    Map(Box<TypeExpr>),
    Named(String),
    Enum(Vec<EnumVariant>),
    Struct(Vec<FieldDef>),
}

/// Enum variant inside a named or inline Varlink enum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumVariant {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

/// Field inside a Varlink struct, method parameter list, or error parameter list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDef {
    pub name: String,
    pub ty: TypeExpr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

/// Body of a named `type <Name> (...)` definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeBody {
    Struct(Vec<FieldDef>),
    Enum(Vec<EnumVariant>),
}

/// Named type declaration (`type <Name> (...)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeDef {
    pub name: String,
    pub body: TypeBody,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

/// Method declaration (`method <Name>(...) -> (...)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodDef {
    pub name: String,
    pub input: Vec<FieldDef>,
    pub output: Vec<FieldDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

/// Error declaration (`error <Name>(...)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDef {
    pub name: String,
    pub fields: Vec<FieldDef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

/// Validated Varlink interface AST.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    pub types: Vec<TypeDef>,
    pub methods: Vec<MethodDef>,
    pub errors: Vec<ErrorDef>,
}

impl InterfaceDef {
    pub fn find_type(&self, name: &str) -> Option<&TypeDef> {
        self.types.iter().find(|t| t.name == name)
    }

    pub fn find_method(&self, name: &str) -> Option<&MethodDef> {
        self.methods.iter().find(|m| m.name == name)
    }

    pub fn find_error(&self, name: &str) -> Option<&ErrorDef> {
        self.errors.iter().find(|e| e.name == name)
    }

    /// Return fully-qualified method names (`<interface>.<Method>`).
    pub fn qualified_method_names(&self) -> Vec<String> {
        self.methods
            .iter()
            .map(|m| format!("{}.{}", self.name, m.name))
            .collect()
    }
}

/// Error returned while parsing or validating a `.varlink` IDL document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdlError {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

impl IdlError {
    pub fn new(line: usize, col: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            col,
            message: message.into(),
        }
    }
}

impl fmt::Display for IdlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IDL error at {}:{}: {}", self.line, self.col, self.message)
    }
}

impl std::error::Error for IdlError {}

// ---------------------------------------------------------------------------
// Identifier Validators
// ---------------------------------------------------------------------------

/// Validate a reverse-domain Varlink interface name (e.g. `io.systemd.Manager`,
/// `org.varlink.service`).
pub fn valid_interface_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || !name.is_ascii() {
        return false;
    }
    let segments: Vec<&str> = name.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    // First segment (reverse-domain TLD) must start with lowercase letter and contain
    // only lowercase letters, digits, or internal single hyphens.
    let first = segments[0];
    if !valid_tld_segment(first) {
        return false;
    }
    segments[1..].iter().all(|seg| valid_interface_segment(seg))
}

fn valid_tld_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty()
        || !bytes[0].is_ascii_lowercase()
        || bytes[bytes.len() - 1] == b'-'
    {
        return false;
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

fn valid_interface_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty()
        || !bytes[0].is_ascii_alphanumeric()
        || bytes[bytes.len() - 1] == b'-'
    {
        return false;
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_alphanumeric() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

/// Validate a Varlink member identifier (`type`, `method`, or `error` name): `[A-Z][A-Za-z0-9]*`.
pub fn valid_member_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_uppercase()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric())
        && !is_reserved_keyword(name)
}

/// Validate a Varlink field or enum variant name: `[A-Za-z]([_]?[A-Za-z0-9])*`.
///
/// Per the Varlink specification, keywords (`interface`, `method`, `type`, `error`, etc.)
/// are contextual and valid as field or enum variant names (for example, `org.varlink.service`
/// itself defines `GetInterfaceDescription(interface: string)` and `MethodNotFound(method: string)`).
pub fn valid_field_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() || bytes[bytes.len() - 1] == b'_' {
        return false;
    }
    let mut prev_underscore = false;
    for &b in bytes {
        if b == b'_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else if b.is_ascii_alphanumeric() {
            prev_underscore = false;
        } else {
            return false;
        }
    }
    true
}

fn is_reserved_keyword(word: &str) -> bool {
    matches!(
        word,
        "interface" | "type" | "method" | "error" | "bool" | "int" | "float" | "string" | "object"
    )
}

// ---------------------------------------------------------------------------
// Recursive-Descent Parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn err(&self, message: impl Into<String>) -> IdlError {
        IdlError::new(self.line, self.col, message)
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_byte_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance_byte(&mut self) -> Option<u8> {
        let b = self.peek_byte()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    /// Skip whitespace and collect immediately preceding `#` doc comment lines.
    /// A blank line clears previously accumulated comments so stray file-top comments
    /// do not attach across blank lines unless directly preceding a declaration.
    fn skip_ws_and_collect_doc(&mut self) -> Option<String> {
        let mut docs: Vec<String> = Vec::new();
        let mut newlines_since_token = 0usize;
        loop {
            match self.peek_byte() {
                Some(b' ' | b'\t' | b'\r') => {
                    self.advance_byte();
                }
                Some(b'\n') => {
                    self.advance_byte();
                    newlines_since_token += 1;
                    if newlines_since_token >= 2 {
                        docs.clear();
                    }
                }
                Some(b'#') => {
                    self.advance_byte(); // consume '#'
                    let start = self.pos;
                    while let Some(b) = self.peek_byte() {
                        if b == b'\n' {
                            break;
                        }
                        self.advance_byte();
                    }
                    let raw = &self.src[start..self.pos];
                    let cleaned = raw
                        .strip_suffix('\r')
                        .unwrap_or(raw)
                        .strip_prefix(' ')
                        .unwrap_or(raw.strip_suffix('\r').unwrap_or(raw));
                    docs.push(cleaned.to_owned());
                    newlines_since_token = 0;
                }
                _ => break,
            }
        }
        if docs.is_empty() {
            None
        } else {
            Some(docs.join("\n"))
        }
    }

    fn skip_ws_only(&mut self) {
        while let Some(b' ' | b'\t' | b'\r' | b'\n') = self.peek_byte() {
            self.advance_byte();
        }
    }

    fn skip_ws_and_discard_comments(&mut self) {
        loop {
            match self.peek_byte() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => {
                    self.advance_byte();
                }
                Some(b'#') => {
                    while let Some(b) = self.peek_byte() {
                        self.advance_byte();
                        if b == b'\n' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn consume_char(&mut self, expected: u8) -> Result<(), IdlError> {
        self.skip_ws_only();
        match self.peek_byte() {
            Some(b) if b == expected => {
                self.advance_byte();
                Ok(())
            }
            Some(b) => Err(self.err(format!(
                "expected '{}', found '{}'",
                expected as char, b as char
            ))),
            None => Err(self.err(format!(
                "unexpected EOF; expected '{}'",
                expected as char
            ))),
        }
    }

    fn consume_arrow(&mut self) -> Result<(), IdlError> {
        self.skip_ws_only();
        if self.peek_byte() == Some(b'-') && self.peek_byte_at(1) == Some(b'>') {
            self.advance_byte();
            self.advance_byte();
            Ok(())
        } else {
            Err(self.err("expected '->' in method signature"))
        }
    }

    fn read_word(&mut self) -> Result<String, IdlError> {
        self.skip_ws_only();
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.advance_byte();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn read_interface_name(&mut self) -> Result<String, IdlError> {
        self.skip_ws_only();
        let line = self.line;
        let col = self.col;
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' {
                self.advance_byte();
            } else {
                break;
            }
        }
        let name = &self.src[start..self.pos];
        if !valid_interface_name(name) {
            return Err(IdlError::new(
                line,
                col,
                format!("invalid Varlink interface name '{name}'"),
            ));
        }
        Ok(name.to_owned())
    }

    fn parse_interface(&mut self) -> Result<InterfaceDef, IdlError> {
        let iface_doc = self.skip_ws_and_collect_doc();
        let kw_line = self.line;
        let kw_col = self.col;
        let kw = self.read_word().map_err(|_| {
            IdlError::new(kw_line, kw_col, "expected 'interface' header at start of IDL")
        })?;
        if kw != "interface" {
            return Err(IdlError::new(
                kw_line,
                kw_col,
                format!("expected 'interface', found '{kw}'"),
            ));
        }
        let name = self.read_interface_name()?;

        let mut types = Vec::new();
        let mut methods = Vec::new();
        let mut errors = Vec::new();
        let mut member_count = 0usize;

        loop {
            let member_doc = self.skip_ws_and_collect_doc();
            if self.peek_byte().is_none() {
                break;
            }
            let decl_line = self.line;
            let decl_col = self.col;
            let keyword = self.read_word()?;
            if matches!(keyword.as_str(), "type" | "method" | "error") {
                if member_count >= MAX_IDL_MEMBERS {
                    return Err(IdlError::new(
                        decl_line,
                        decl_col,
                        format!("IDL exceeds maximum member count of {MAX_IDL_MEMBERS}"),
                    ));
                }
                member_count += 1;
            }
            match keyword.as_str() {
                "type" => {
                    let t_line = self.line;
                    let t_col = self.col;
                    let type_name = self.read_word()?;
                    if !valid_member_name(&type_name) {
                        return Err(IdlError::new(
                            t_line,
                            t_col,
                            format!("invalid type name '{type_name}' (must match [A-Z][A-Za-z0-9]*)"),
                        ));
                    }
                    let body = self.parse_struct_or_enum_body(0)?;
                    types.push(TypeDef {
                        name: type_name,
                        body,
                        doc: member_doc,
                    });
                }
                "method" => {
                    let m_line = self.line;
                    let m_col = self.col;
                    let method_name = self.read_word()?;
                    if !valid_member_name(&method_name) {
                        return Err(IdlError::new(
                            m_line,
                            m_col,
                            format!("invalid method name '{method_name}' (must match [A-Z][A-Za-z0-9]*)"),
                        ));
                    }
                    let input = self.parse_struct_fields(0)?;
                    self.consume_arrow()?;
                    let output = self.parse_struct_fields(0)?;
                    methods.push(MethodDef {
                        name: method_name,
                        input,
                        output,
                        doc: member_doc,
                    });
                }
                "error" => {
                    let e_line = self.line;
                    let e_col = self.col;
                    let error_name = self.read_word()?;
                    if !valid_member_name(&error_name) {
                        return Err(IdlError::new(
                            e_line,
                            e_col,
                            format!("invalid error name '{error_name}' (must match [A-Z][A-Za-z0-9]*)"),
                        ));
                    }
                    let fields = self.parse_struct_fields(0)?;
                    errors.push(ErrorDef {
                        name: error_name,
                        fields,
                        doc: member_doc,
                    });
                }
                "interface" => {
                    return Err(IdlError::new(
                        decl_line,
                        decl_col,
                        "duplicate 'interface' declaration in single IDL document",
                    ));
                }
                other => {
                    return Err(IdlError::new(
                        decl_line,
                        decl_col,
                        format!("unexpected top-level token '{other}' (expected 'type', 'method', or 'error')"),
                    ));
                }
            }
        }

        let def = InterfaceDef {
            name,
            doc: iface_doc,
            types,
            methods,
            errors,
        };
        validate_interface(&def)?;
        Ok(def)
    }

    fn parse_struct_fields(&mut self, depth: usize) -> Result<Vec<FieldDef>, IdlError> {
        if depth > MAX_IDL_NESTING_DEPTH {
            return Err(self.err("IDL nesting depth exceeds maximum limit"));
        }
        self.consume_char(b'(')?;
        let mut fields = Vec::new();
        let mut seen = BTreeSet::new();

        let first_doc = self.skip_ws_and_collect_doc();
        if self.peek_byte() == Some(b')') {
            self.advance_byte();
            return Ok(fields);
        }

        let mut next_doc = first_doc;
        loop {
            let f_line = self.line;
            let f_col = self.col;
            let field_name = self.read_word()?;
            if !valid_field_name(&field_name) {
                return Err(IdlError::new(
                    f_line,
                    f_col,
                    format!("invalid field name '{field_name}'"),
                ));
            }
            if !seen.insert(field_name.clone()) {
                return Err(IdlError::new(
                    f_line,
                    f_col,
                    format!("duplicate field name '{field_name}'"),
                ));
            }
            self.consume_char(b':')?;
            let ty = self.parse_type_expr(depth + 1)?;
            fields.push(FieldDef {
                name: field_name,
                ty,
                doc: next_doc.take(),
            });

            self.skip_ws_and_discard_comments();
            match self.peek_byte() {
                Some(b',') => {
                    self.advance_byte();
                    next_doc = self.skip_ws_and_collect_doc();
                    if self.peek_byte() == Some(b')') {
                        return Err(self.err("trailing comma is not allowed in Varlink struct"));
                    }
                }
                Some(b')') => {
                    self.advance_byte();
                    return Ok(fields);
                }
                Some(b) => {
                    return Err(self.err(format!(
                        "expected ',' or ')' in struct field list, found '{}'",
                        b as char
                    )));
                }
                None => return Err(self.err("unexpected EOF inside struct field list")),
            }
        }
    }

    fn parse_struct_or_enum_body(&mut self, depth: usize) -> Result<TypeBody, IdlError> {
        if depth > MAX_IDL_NESTING_DEPTH {
            return Err(self.err("IDL nesting depth exceeds maximum limit"));
        }
        self.consume_char(b'(')?;
        let first_doc = self.skip_ws_and_collect_doc();
        if self.peek_byte() == Some(b')') {
            self.advance_byte();
            return Ok(TypeBody::Struct(Vec::new()));
        }

        let first_line = self.line;
        let first_col = self.col;
        let first_ident = self.read_word()?;
        if !valid_field_name(&first_ident) {
            return Err(IdlError::new(
                first_line,
                first_col,
                format!("invalid field or enum variant name '{first_ident}'"),
            ));
        }

        self.skip_ws_only();
        if self.peek_byte() == Some(b':') {
            // Struct body
            self.advance_byte();
            let first_ty = self.parse_type_expr(depth + 1)?;
            let mut fields = vec![FieldDef {
                name: first_ident.clone(),
                ty: first_ty,
                doc: first_doc,
            }];
            let mut seen = BTreeSet::from([first_ident]);

            loop {
                self.skip_ws_and_discard_comments();
                match self.peek_byte() {
                    Some(b',') => {
                        self.advance_byte();
                        let doc = self.skip_ws_and_collect_doc();
                        if self.peek_byte() == Some(b')') {
                            return Err(self.err("trailing comma is not allowed in Varlink struct"));
                        }
                        let f_line = self.line;
                        let f_col = self.col;
                        let field_name = self.read_word()?;
                        if !valid_field_name(&field_name) {
                            return Err(IdlError::new(
                                f_line,
                                f_col,
                                format!("invalid field name '{field_name}'"),
                            ));
                        }
                        if !seen.insert(field_name.clone()) {
                            return Err(IdlError::new(
                                f_line,
                                f_col,
                                format!("duplicate field name '{field_name}'"),
                            ));
                        }
                        self.consume_char(b':')?;
                        let ty = self.parse_type_expr(depth + 1)?;
                        fields.push(FieldDef {
                            name: field_name,
                            ty,
                            doc,
                        });
                    }
                    Some(b')') => {
                        self.advance_byte();
                        return Ok(TypeBody::Struct(fields));
                    }
                    Some(b) => {
                        return Err(self.err(format!(
                            "expected ',' or ')' in struct body, found '{}'",
                            b as char
                        )));
                    }
                    None => return Err(self.err("unexpected EOF inside struct body")),
                }
            }
        } else {
            // Enum body
            let mut variants = vec![EnumVariant {
                name: first_ident.clone(),
                doc: first_doc,
            }];
            let mut seen = BTreeSet::from([first_ident]);

            loop {
                self.skip_ws_and_discard_comments();
                match self.peek_byte() {
                    Some(b',') => {
                        self.advance_byte();
                        let doc = self.skip_ws_and_collect_doc();
                        if self.peek_byte() == Some(b')') {
                            return Err(self.err("trailing comma is not allowed in Varlink enum"));
                        }
                        let v_line = self.line;
                        let v_col = self.col;
                        let variant_name = self.read_word()?;
                        if !valid_field_name(&variant_name) {
                            return Err(IdlError::new(
                                v_line,
                                v_col,
                                format!("invalid enum variant name '{variant_name}'"),
                            ));
                        }
                        if !seen.insert(variant_name.clone()) {
                            return Err(IdlError::new(
                                v_line,
                                v_col,
                                format!("duplicate enum variant '{variant_name}'"),
                            ));
                        }
                        self.skip_ws_only();
                        if self.peek_byte() == Some(b':') {
                            return Err(self.err(
                                "cannot mix struct fields and enum variants inside the same '(...)'",
                            ));
                        }
                        variants.push(EnumVariant {
                            name: variant_name,
                            doc,
                        });
                    }
                    Some(b')') => {
                        self.advance_byte();
                        return Ok(TypeBody::Enum(variants));
                    }
                    Some(b) => {
                        return Err(self.err(format!(
                            "expected ',' or ')' in enum body, found '{}'",
                            b as char
                        )));
                    }
                    None => return Err(self.err("unexpected EOF inside enum body")),
                }
            }
        }
    }

    fn parse_type_expr(&mut self, depth: usize) -> Result<TypeExpr, IdlError> {
        if depth > MAX_IDL_NESTING_DEPTH {
            return Err(self.err("IDL type nesting depth exceeds maximum limit"));
        }
        self.skip_ws_only();
        match self.peek_byte() {
            Some(b'?') => {
                self.advance_byte();
                self.skip_ws_only();
                if self.peek_byte() == Some(b'?') {
                    return Err(self.err("double nullable type '??T' is not allowed"));
                }
                let inner = self.parse_type_expr(depth + 1)?;
                Ok(TypeExpr::Nullable(Box::new(inner)))
            }
            Some(b'[') => {
                self.advance_byte();
                if self.peek_byte() == Some(b']') {
                    self.advance_byte();
                    let elem = self.parse_type_expr(depth + 1)?;
                    Ok(TypeExpr::Array(Box::new(elem)))
                } else {
                    let key_line = self.line;
                    let key_col = self.col;
                    let key_ty = self.read_word()?;
                    if key_ty != "string" {
                        return Err(IdlError::new(
                            key_line,
                            key_col,
                            format!("Varlink map key type must be 'string', found '{key_ty}'"),
                        ));
                    }
                    self.consume_char(b']')?;
                    let val_ty = self.parse_type_expr(depth + 1)?;
                    Ok(TypeExpr::Map(Box::new(val_ty)))
                }
            }
            Some(b'(') => match self.parse_struct_or_enum_body(depth + 1)? {
                TypeBody::Struct(fields) => Ok(TypeExpr::Struct(fields)),
                TypeBody::Enum(variants) => Ok(TypeExpr::Enum(variants)),
            },
            Some(_) => {
                let t_line = self.line;
                let t_col = self.col;
                let word = self.read_word()?;
                match word.as_str() {
                    "bool" => Ok(TypeExpr::Primitive(PrimitiveType::Bool)),
                    "int" => Ok(TypeExpr::Primitive(PrimitiveType::Int)),
                    "float" => Ok(TypeExpr::Primitive(PrimitiveType::Float)),
                    "string" => Ok(TypeExpr::Primitive(PrimitiveType::String)),
                    "object" => Ok(TypeExpr::Primitive(PrimitiveType::Object)),
                    _ => {
                        if !valid_member_name(&word) {
                            return Err(IdlError::new(
                                t_line,
                                t_col,
                                format!("invalid type reference '{word}'"),
                            ));
                        }
                        Ok(TypeExpr::Named(word))
                    }
                }
            }
            None => Err(self.err("unexpected EOF while parsing type expression")),
        }
    }
}

/// Parse and validate a `.varlink` IDL source string into an [`InterfaceDef`].
pub fn parse_idl(source: &str) -> Result<InterfaceDef, IdlError> {
    if source.len() > MAX_IDL_BYTES {
        return Err(IdlError::new(
            1,
            1,
            format!("IDL exceeds maximum size of {MAX_IDL_BYTES} bytes"),
        ));
    }
    if source.as_bytes().contains(&0) {
        return Err(IdlError::new(1, 1, "IDL source contains NUL byte"));
    }
    let mut parser = Parser::new(source);
    parser.parse_interface()
}

/// Validate semantic invariants of a parsed [`InterfaceDef`]:
/// - Valid reverse-domain interface name
/// - No duplicate member names across `type`, `method`, and `error`
/// - No duplicate field/variant names inside structs/enums
/// - Every named type reference resolves to a declared `type` in the interface
/// - No direct non-nullable cyclic type definitions
pub fn validate_interface(iface: &InterfaceDef) -> Result<(), IdlError> {
    if !valid_interface_name(&iface.name) {
        return Err(IdlError::new(
            1,
            1,
            format!("invalid interface name '{}'", iface.name),
        ));
    }
    let total_members = iface
        .types
        .len()
        .saturating_add(iface.methods.len())
        .saturating_add(iface.errors.len());
    if total_members > MAX_IDL_MEMBERS {
        return Err(IdlError::new(
            1,
            1,
            format!("IDL exceeds maximum member count of {MAX_IDL_MEMBERS}"),
        ));
    }

    let mut member_names = BTreeSet::new();
    let mut defined_types: BTreeMap<&str, &TypeDef> = BTreeMap::new();

    for t in &iface.types {
        if !valid_member_name(&t.name) {
            return Err(IdlError::new(1, 1, format!("invalid type name '{}'", t.name)));
        }
        if !member_names.insert(t.name.as_str()) {
            return Err(IdlError::new(
                1,
                1,
                format!("duplicate member name '{}' in interface '{}'", t.name, iface.name),
            ));
        }
        defined_types.insert(t.name.as_str(), t);
    }

    for m in &iface.methods {
        if !valid_member_name(&m.name) {
            return Err(IdlError::new(
                1,
                1,
                format!("invalid method name '{}'", m.name),
            ));
        }
        if !member_names.insert(m.name.as_str()) {
            return Err(IdlError::new(
                1,
                1,
                format!("duplicate member name '{}' in interface '{}'", m.name, iface.name),
            ));
        }
    }

    for e in &iface.errors {
        if !valid_member_name(&e.name) {
            return Err(IdlError::new(
                1,
                1,
                format!("invalid error name '{}'", e.name),
            ));
        }
        if !member_names.insert(e.name.as_str()) {
            return Err(IdlError::new(
                1,
                1,
                format!("duplicate member name '{}' in interface '{}'", e.name, iface.name),
            ));
        }
    }

    for t in &iface.types {
        match &t.body {
            TypeBody::Struct(fields) => validate_fields(fields, &defined_types, 0)?,
            TypeBody::Enum(variants) => validate_enum_variants(variants)?,
        }
    }
    for m in &iface.methods {
        validate_fields(&m.input, &defined_types, 0)?;
        validate_fields(&m.output, &defined_types, 0)?;
    }
    for e in &iface.errors {
        validate_fields(&e.fields, &defined_types, 0)?;
    }

    // Reject direct non-nullable value recursion cycles (e.g. `type A (b: B)` + `type B (a: A)`)
    // using an iterative heap-stack DFS (O(1) call-stack depth; immune to linear-chain stack overflow).
    check_direct_type_cycles(&defined_types)?;

    Ok(())
}

fn validate_enum_variants(variants: &[EnumVariant]) -> Result<(), IdlError> {
    if variants.is_empty() {
        return Err(IdlError::new(1, 1, "enum must define at least one variant"));
    }
    let mut seen = BTreeSet::new();
    for v in variants {
        if !valid_field_name(&v.name) {
            return Err(IdlError::new(
                1,
                1,
                format!("invalid enum variant name '{}'", v.name),
            ));
        }
        if !seen.insert(v.name.as_str()) {
            return Err(IdlError::new(
                1,
                1,
                format!("duplicate enum variant '{}'", v.name),
            ));
        }
    }
    Ok(())
}

fn validate_fields(
    fields: &[FieldDef],
    defined_types: &BTreeMap<&str, &TypeDef>,
    depth: usize,
) -> Result<(), IdlError> {
    if depth > MAX_IDL_NESTING_DEPTH {
        return Err(IdlError::new(1, 1, "IDL nesting depth exceeds maximum limit"));
    }
    let mut seen = BTreeSet::new();
    for f in fields {
        if !valid_field_name(&f.name) {
            return Err(IdlError::new(
                1,
                1,
                format!("invalid field name '{}'", f.name),
            ));
        }
        if !seen.insert(f.name.as_str()) {
            return Err(IdlError::new(
                1,
                1,
                format!("duplicate field name '{}'", f.name),
            ));
        }
        validate_type_expr(&f.ty, defined_types, depth + 1)?;
    }
    Ok(())
}

fn validate_type_expr(
    ty: &TypeExpr,
    defined_types: &BTreeMap<&str, &TypeDef>,
    depth: usize,
) -> Result<(), IdlError> {
    if depth > MAX_IDL_NESTING_DEPTH {
        return Err(IdlError::new(1, 1, "IDL nesting depth exceeds maximum limit"));
    }
    match ty {
        TypeExpr::Primitive(_) => Ok(()),
        TypeExpr::Nullable(inner) => {
            if matches!(inner.as_ref(), TypeExpr::Nullable(_)) {
                return Err(IdlError::new(1, 1, "double nullable type '??T' is not allowed"));
            }
            validate_type_expr(inner, defined_types, depth + 1)
        }
        TypeExpr::Array(inner) | TypeExpr::Map(inner) => {
            validate_type_expr(inner, defined_types, depth + 1)
        }
        TypeExpr::Named(name) => {
            if !defined_types.contains_key(name.as_str()) {
                return Err(IdlError::new(
                    1,
                    1,
                    format!("undefined type reference '{name}'"),
                ));
            }
            Ok(())
        }
        TypeExpr::Enum(variants) => validate_enum_variants(variants),
        TypeExpr::Struct(fields) => validate_fields(fields, defined_types, depth + 1),
    }
}

fn collect_direct_named_deps<'a>(ty: &'a TypeExpr, out: &mut Vec<&'a str>) {
    let mut work: Vec<&'a TypeExpr> = vec![ty];
    while let Some(cur) = work.pop() {
        match cur {
            TypeExpr::Named(name) => out.push(name.as_str()),
            TypeExpr::Struct(fields) => {
                for f in fields.iter().rev() {
                    work.push(&f.ty);
                }
            }
            // Nullable, Array, and Map break direct infinite-size recursion.
            TypeExpr::Nullable(_)
            | TypeExpr::Array(_)
            | TypeExpr::Map(_)
            | TypeExpr::Primitive(_)
            | TypeExpr::Enum(_) => {}
        }
    }
}

/// Iterative 3-color heap-stack DFS detecting direct non-nullable type recursion cycles in O(V+E)
/// time and O(1) call-stack depth (prevents stack overflow on deep linear type chains).
fn check_direct_type_cycles<'a>(
    defined_types: &BTreeMap<&'a str, &'a TypeDef>,
) -> Result<(), IdlError> {
    // 1 = Gray (currently on active DFS path), 2 = Black (fully explored, acyclic).
    let mut color: BTreeMap<&'a str, u8> = BTreeMap::new();
    let mut dfs: Vec<(&'a str, bool)> = Vec::new();
    let mut deps: Vec<&'a str> = Vec::new();

    for &start in defined_types.keys() {
        if color.get(start) == Some(&2) {
            continue;
        }
        dfs.push((start, true));
        while let Some((node, entering)) = dfs.pop() {
            if !entering {
                color.insert(node, 2);
                continue;
            }
            match color.get(node).copied() {
                Some(2) => continue,
                Some(1) => {
                    return Err(IdlError::new(
                        1,
                        1,
                        format!("cyclic non-nullable type definition involving '{node}'"),
                    ));
                }
                _ => {}
            }
            color.insert(node, 1);
            dfs.push((node, false));

            if let Some(def) = defined_types.get(node)
                && let TypeBody::Struct(fields) = &def.body
            {
                deps.clear();
                for f in fields {
                    collect_direct_named_deps(&f.ty, &mut deps);
                }
                for &dep in deps.iter().rev() {
                    match color.get(dep).copied() {
                        Some(1) => {
                            return Err(IdlError::new(
                                1,
                                1,
                                format!("cyclic non-nullable type definition involving '{dep}'"),
                            ));
                        }
                        Some(2) => {}
                        _ => dfs.push((dep, true)),
                    }
                }
            }
        }
    }
    Ok(())
}
