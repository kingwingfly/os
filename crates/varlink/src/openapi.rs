//! Deterministic OpenAPI 3.1.0 (JSON Schema 2020-12) projection from validated
//! Varlink `.varlink` IDL ASTs, annotated with `x-varlink-authz` local/remote policy metadata.

use crate::authz::lookup_method_policy;
use crate::idl::{
    EnumVariant, FieldDef, InterfaceDef, ORG_VARLINK_SERVICE_INTERFACE, PrimitiveType, TypeBody,
    TypeExpr, socket_path_for_interface,
};
use serde_json::{Map, Value, json};

/// Generate a deterministic **OpenAPI 3.1.0** JSON document projecting all supplied
/// Varlink interfaces onto `/v1/<interface>/<Method>` HTTP POST JSON-RPC operations.
///
/// Determinism guarantees:
/// - Input interface order does not affect output (sorted by `iface.name`).
/// - All JSON object maps use `BTreeMap`-backed `serde_json::Map` ordering.
/// - Named schemas are keyed as `<interface>.<TypeName>` so identically named types
///   across distinct interfaces (e.g. `io.systemd.Sysext.ExtensionStatus` and
///   `io.systemd.Confext.ExtensionStatus`) never collide.
/// - Nullable types strictly emit JSON Schema 2020-12 / OpenAPI 3.1 `["<type>", "null"]`
///   (or `anyOf` with `{"type": "null"}` for `$ref`), never OpenAPI 3.0 `nullable: true`.
pub fn generate_openapi_3_1(interfaces: &[&InterfaceDef], title: &str, version: &str) -> Value {
    let mut sorted_ifaces: Vec<&InterfaceDef> = interfaces.to_vec();
    sorted_ifaces.sort_by(|a, b| a.name.cmp(&b.name));
    sorted_ifaces.dedup_by(|a, b| a.name == b.name);

    let mut paths = Map::new();
    let mut schemas = Map::new();
    let mut tags = Vec::with_capacity(sorted_ifaces.len());

    // Canonical VarlinkError schema shared across error responses.
    schemas.insert(
        "VarlinkError".to_owned(),
        json!({
            "type": "object",
            "description": "Standard Varlink structured error reply.",
            "required": ["error", "parameters"],
            "properties": {
                "error": {
                    "type": "string",
                    "description": "Fully-qualified Varlink error name (e.g. org.varlink.service.PermissionDenied)."
                },
                "parameters": {
                    "type": "object",
                    "additionalProperties": true
                }
            },
            "additionalProperties": false
        }),
    );

    for iface in &sorted_ifaces {
        let mut tag_obj = Map::new();
        tag_obj.insert("name".to_owned(), Value::String(iface.name.clone()));
        if let Some(ref doc) = iface.doc {
            tag_obj.insert("description".to_owned(), Value::String(doc.clone()));
        }
        tags.push(Value::Object(tag_obj));

        // Project all named types for this interface.
        let mut sorted_types = iface.types.iter().collect::<Vec<_>>();
        sorted_types.sort_by(|a, b| a.name.cmp(&b.name));
        for type_def in sorted_types {
            let schema_key = schema_key_for(&iface.name, &type_def.name);
            let mut schema = match &type_def.body {
                TypeBody::Struct(fields) => struct_fields_schema(&iface.name, fields, false),
                TypeBody::Enum(variants) => enum_variants_schema(variants, false),
            };
            if let Some(ref doc) = type_def.doc
                && let Some(obj) = schema.as_object_mut()
            {
                obj.insert("description".to_owned(), Value::String(doc.clone()));
            }
            schemas.insert(schema_key, schema);
        }

        // Project all methods for this interface onto `/v1/<interface>/<Method>`.
        let mut sorted_methods = iface.methods.iter().collect::<Vec<_>>();
        sorted_methods.sort_by(|a, b| a.name.cmp(&b.name));
        for method in sorted_methods {
            let qualified = format!("{}.{}", iface.name, method.name);
            let path = format!("/v1/{}/{}", iface.name, method.name);
            let input_schema = struct_fields_schema(&iface.name, &method.input, false);
            let output_schema = struct_fields_schema(&iface.name, &method.output, false);
            let has_required_input = method
                .input
                .iter()
                .any(|f| !matches!(f.ty, TypeExpr::Nullable(_)));

            let authz_ext = match lookup_method_policy(&qualified) {
                Some(policy) => policy.to_openapi_extension(),
                None => json!({
                    "fail_closed": true,
                    "policy": "unregistered_fail_closed"
                }),
            };

            let mut op = Map::new();
            op.insert("operationId".to_owned(), Value::String(qualified.clone()));
            op.insert(
                "tags".to_owned(),
                Value::Array(vec![Value::String(iface.name.clone())]),
            );
            if let Some(ref doc) = method.doc {
                let first_line = doc.lines().next().unwrap_or(doc).trim();
                op.insert("summary".to_owned(), Value::String(first_line.to_owned()));
                op.insert("description".to_owned(), Value::String(doc.clone()));
            }
            op.insert("security".to_owned(), json!([{ "BearerAuth": [] }]));
            op.insert(
                "x-varlink-interface".to_owned(),
                Value::String(iface.name.clone()),
            );
            op.insert(
                "x-varlink-method".to_owned(),
                Value::String(method.name.clone()),
            );
            if iface.name != ORG_VARLINK_SERVICE_INTERFACE {
                op.insert(
                    "x-varlink-socket".to_owned(),
                    Value::String(socket_path_for_interface(&iface.name)),
                );
            }
            op.insert("x-varlink-authz".to_owned(), authz_ext);
            op.insert(
                "requestBody".to_owned(),
                json!({
                    "required": has_required_input,
                    "content": {
                        "application/json": {
                            "schema": input_schema
                        }
                    }
                }),
            );
            op.insert(
                "responses".to_owned(),
                json!({
                    "200": {
                        "description": format!("Successful reply for {qualified}"),
                        "content": {
                            "application/json": {
                                "schema": output_schema
                            }
                        }
                    },
                    "400": {
                        "description": "Invalid Varlink method parameter",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/VarlinkError" }
                            }
                        }
                    },
                    "403": {
                        "description": "Caller denied by local SO_PEERCRED or remote Cloud IAM policy",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/VarlinkError" }
                            }
                        }
                    },
                    "default": {
                        "description": "Structured Varlink error response",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/VarlinkError" }
                            }
                        }
                    }
                }),
            );

            let mut path_item = Map::new();
            path_item.insert("post".to_owned(), Value::Object(op));
            paths.insert(path, Value::Object(path_item));
        }
    }

    json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
        "info": {
            "title": title,
            "version": version,
            "description": "Deterministic OpenAPI 3.1.0 projection of Varlink IPC interfaces."
        },
        "tags": tags,
        "paths": Value::Object(paths),
        "components": {
            "schemas": Value::Object(schemas),
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT (RFC 9964 ML-DSA-87)",
                    "description": "Cloud IAM Service Account compact JWT signed with FIPS 204 ML-DSA-87 (RFC 9964)."
                }
            }
        }
    })
}

fn schema_key_for(interface_name: &str, type_name: &str) -> String {
    format!("{interface_name}.{type_name}")
}

fn json_type_field(base_type: &str, nullable: bool) -> Value {
    if nullable {
        json!([base_type, "null"])
    } else {
        Value::String(base_type.to_owned())
    }
}

fn enum_variants_schema(variants: &[EnumVariant], nullable: bool) -> Value {
    let mut vals: Vec<Value> = variants
        .iter()
        .map(|v| Value::String(v.name.clone()))
        .collect();
    if nullable {
        vals.push(Value::Null);
    }
    json!({
        "type": json_type_field("string", nullable),
        "enum": vals
    })
}

fn struct_fields_schema(interface_name: &str, fields: &[FieldDef], nullable: bool) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();

    for field in fields {
        let mut field_schema = type_expr_schema(interface_name, &field.ty, false);
        if let Some(ref doc) = field.doc
            && let Some(obj) = field_schema.as_object_mut()
            && !obj.contains_key("$ref")
        {
            obj.insert("description".to_owned(), Value::String(doc.clone()));
        }
        if !matches!(field.ty, TypeExpr::Nullable(_)) {
            required.push(Value::String(field.name.clone()));
        }
        properties.insert(field.name.clone(), field_schema);
    }

    let mut obj = Map::new();
    obj.insert("type".to_owned(), json_type_field("object", nullable));
    obj.insert("properties".to_owned(), Value::Object(properties));
    if !required.is_empty() {
        obj.insert("required".to_owned(), Value::Array(required));
    }
    obj.insert("additionalProperties".to_owned(), Value::Bool(false));
    Value::Object(obj)
}

fn type_expr_schema(interface_name: &str, ty: &TypeExpr, nullable: bool) -> Value {
    match ty {
        TypeExpr::Nullable(inner) => type_expr_schema(interface_name, inner, true),
        TypeExpr::Primitive(prim) => match prim {
            PrimitiveType::Bool => json!({ "type": json_type_field("boolean", nullable) }),
            PrimitiveType::Int => json!({
                "type": json_type_field("integer", nullable),
                "format": "int64"
            }),
            PrimitiveType::Float => json!({
                "type": json_type_field("number", nullable),
                "format": "double"
            }),
            PrimitiveType::String => json!({ "type": json_type_field("string", nullable) }),
            PrimitiveType::Object => json!({
                "type": json_type_field("object", nullable),
                "additionalProperties": true
            }),
        },
        TypeExpr::Array(elem) => json!({
            "type": json_type_field("array", nullable),
            "items": type_expr_schema(interface_name, elem, false)
        }),
        TypeExpr::Map(val) => json!({
            "type": json_type_field("object", nullable),
            "additionalProperties": type_expr_schema(interface_name, val, false)
        }),
        TypeExpr::Named(name) => {
            let ref_schema = json!({
                "$ref": format!("#/components/schemas/{}", schema_key_for(interface_name, name))
            });
            if nullable {
                json!({
                    "anyOf": [
                        ref_schema,
                        { "type": "null" }
                    ]
                })
            } else {
                ref_schema
            }
        }
        TypeExpr::Enum(variants) => enum_variants_schema(variants, nullable),
        TypeExpr::Struct(fields) => struct_fields_schema(interface_name, fields, nullable),
    }
}
