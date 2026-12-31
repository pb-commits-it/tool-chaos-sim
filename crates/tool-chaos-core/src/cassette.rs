//! Cassette v1 recorder/loader, canonical `tools/list` SHA-256 schema snapshotting,
//! volatile-field replay lookup normalization, JSON-Schema validation, and secret redaction.

use crate::protocol::{canonical_json_string, estimate_json_tokens, sha256_hex, JsonRpcError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

/// Current cassette serialization schema version.
pub const CASSETTE_SCHEMA_VERSION: &str = "1.0";

/// Redaction placeholder written into recorded cassettes.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Maximum recursive JSON nesting depth permitted during schema validation and secret redaction.
///
/// Past this depth, schema validation fails with an error and secret redaction fails closed by
/// replacing the entire remaining subtree with [`REDACTED_VALUE`] so over-deep credentials can
/// never pass unredacted into recorded cassettes.
pub const MAX_JSON_RECURSION_DEPTH: usize = 64;

/// Returns `true` iff `key` is a recognized top-level idempotency-key field name
/// (`idempotency_key` or `idempotencyKey`, matched ASCII case-insensitively).
///
/// Shared by both [`strip_volatile_fault_fields`] and
/// [`crate::invariants::extract_idempotency_key`] to guarantee exact structural parity.
#[must_use]
pub fn is_idempotency_key_name(key: &str) -> bool {
    key.eq_ignore_ascii_case("idempotency_key") || key.eq_ignore_ascii_case("idempotencykey")
}

/// Non-idempotency volatile fault-control fields stripped from replay lookup digests.
const NON_IDEMPOTENCY_VOLATILE_KEYS: &[&str] = &[
    "etag",
    "if_match",
    "ifmatch",
    "cursor",
    "page_token",
    "pagetoken",
];

/// Volatile fault-control fields stripped from replay lookup digests (matched case-insensitively)
/// so retries with refreshed ETags, shifted cursors, or idempotency keys resolve to their base tool call.
pub const VOLATILE_FAULT_KEYS: &[&str] = &[
    "etag",
    "if_match",
    "ifmatch",
    "cursor",
    "page_token",
    "pagetoken",
    "idempotency_key",
    "idempotencykey",
];

/// Normalized (lowercased, `_`/`-` stripped) protocol fields exempted from secret redaction.
const ALLOWLISTED_PROTOCOL_KEYS_NORM: &[&str] = &[
    "pagetoken",
    "nextpagetoken",
    "cursor",
    "nextcursor",
    "etag",
    "currentetag",
    "expectedetag",
    "ifmatch",
    "idempotencykey",
];

/// Exact normalized key names (`lowercase`, `_`/`-` removed) indicating credential strings.
const EXACT_SECRET_KEYS_NORM: &[&str] = &[
    "authorization",
    "proxyauthorization",
    "cookie",
    "setcookie",
    "bearer",
    "pwd",
    "jwt",
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "privatekey",
    "credential",
    "credentials",
];

/// Normalized key suffixes indicating secret string values (catches camelCase like `accessToken`,
/// `clientSecret`, `refreshToken` and header-style `X-Auth-Token` while excluding plural count
/// fields like `max_tokens` / `input_tokens` and non-secret identifiers like `session_id`).
const SECRET_KEY_SUFFIXES_NORM: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "apikey",
    "secretkey",
    "accesskey",
    "signingkey",
    "privatekey",
    "credential",
    "credentials",
    "jwt",
    "cookie",
];

/// Token prefixes redacted both standalone and when embedded at a token boundary inside text.
/// (AWS `AKIA`/`ASIA` keys are matched separately with strict `[A-Z0-9]{16}` shape.)
const EMBEDDED_SECRET_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
];

/// Errors encountered while loading, saving, or validating cassettes.
#[derive(Debug, Error)]
pub enum CassetteError {
    /// Filesystem I/O failure.
    #[error("cassette I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization failure.
    #[error("cassette JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Unsupported cassette schema version.
    #[error("unsupported cassette schema_version: {0}")]
    UnsupportedVersion(String),
    /// Recorded `tools_schema_sha256` does not match the current `tools` descriptors.
    #[error("schema fingerprint mismatch: expected {expected}, computed {actual}")]
    SchemaDrift {
        /// Fingerprint stored in cassette.
        expected: String,
        /// Recomputed canonical fingerprint.
        actual: String,
    },
    /// Tool does not exist in recorded `tools/list`.
    #[error("unknown tool: {0}")]
    UnknownTool(String),
    /// Tool call arguments violate the recorded JSON Schema.
    #[error("schema validation failed for tool `{tool}`: {reason}")]
    SchemaValidation {
        /// Tool name.
        tool: String,
        /// Human-readable validation failure.
        reason: String,
    },
}

/// Descriptor of an MCP tool captured from `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    /// Tool name.
    pub name: String,
    /// Human-readable tool description.
    pub description: String,
    /// Recorded JSON Schema (`inputSchema`) for tool arguments.
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    /// Whether invoking this tool mutates upstream state (enforces idempotency checks).
    #[serde(default)]
    pub mutating: bool,
    /// Whether this tool participates in optimistic concurrency control (`ETag` / `If-Match`).
    #[serde(default)]
    pub supports_etag: bool,
    /// Whether this tool returns paginated responses (`nextCursor` / `page_token`).
    #[serde(default)]
    pub paginated: bool,
}

/// Single recorded JSON-RPC interaction stored inside a cassette.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CassetteInteraction {
    /// JSON-RPC method (typically `"tools/call"`).
    pub method: String,
    /// Tool name when `method == "tools/call"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Normalized SHA-256 lookup digest with volatile fault-control fields removed.
    pub lookup_digest: String,
    /// Redacted request parameters / tool arguments.
    pub params: Value,
    /// Recorded success result (mutually exclusive with `error`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Recorded JSON-RPC error (mutually exclusive with `result`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
    /// Deterministic estimated token cost of request + response.
    pub logical_cost_tokens: u64,
}

impl CassetteInteraction {
    /// Builds a redacted, normalized cassette interaction entry.
    #[must_use]
    pub fn new(
        method: impl Into<String>,
        tool_name: Option<String>,
        params: Value,
        outcome: Result<Value, JsonRpcError>,
    ) -> Self {
        let method = method.into();
        let redacted_params = redact_json_secrets(&params);
        let lookup_digest = compute_lookup_digest(&method, tool_name.as_deref(), &redacted_params);
        let (result, error, resp_tokens) = match outcome {
            Ok(val) => {
                let r = redact_json_secrets(&val);
                let t = estimate_json_tokens(&r);
                (Some(r), None, t)
            }
            Err(mut err) => {
                err.message = redact_string_secrets(&err.message);
                err.data = err.data.map(|d| redact_json_secrets(&d));
                let t = estimate_json_tokens(&json!({
                    "code": err.code,
                    "message": err.message,
                    "data": err.data,
                }));
                (None, Some(err), t)
            }
        };
        let req_tokens = estimate_json_tokens(&redacted_params);
        Self {
            method,
            tool_name,
            lookup_digest,
            params: redacted_params,
            result,
            error,
            logical_cost_tokens: req_tokens + resp_tokens,
        }
    }
}

/// Canonical Cassette v1 artifact holding MCP handshake, tool schemas, and interactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cassette {
    /// Always `"1.0"`.
    pub schema_version: String,
    /// Transport used when recording (`"stdio"` or `"sse"`).
    pub transport: String,
    /// Recorded `initialize` response payload for offline handshake replay.
    pub initialize_result: Value,
    /// Recorded MCP tool descriptors from `tools/list`.
    pub tools: Vec<ToolDescriptor>,
    /// Canonical SHA-256 hex digest of `tools` sorted by name with recursively sorted keys.
    pub tools_schema_sha256: String,
    /// Ordered recorded interactions.
    pub interactions: Vec<CassetteInteraction>,
}

impl Cassette {
    /// Constructs a Cassette v1 with computed canonical `tools_schema_sha256`.
    #[must_use]
    pub fn new(
        transport: impl Into<String>,
        tools: Vec<ToolDescriptor>,
        initialize_result: Value,
    ) -> Self {
        let mut sorted_tools: Vec<ToolDescriptor> = tools
            .into_iter()
            .map(|mut t| {
                t.description = redact_string_secrets(&t.description);
                t.input_schema = redact_schema_values(&t.input_schema);
                t
            })
            .collect();
        sorted_tools.sort_by(|a, b| a.name.cmp(&b.name));
        let mut cassette = Self {
            schema_version: CASSETTE_SCHEMA_VERSION.to_string(),
            transport: transport.into(),
            initialize_result: redact_json_secrets(&initialize_result),
            tools: sorted_tools,
            tools_schema_sha256: String::new(),
            interactions: Vec::new(),
        };
        cassette.tools_schema_sha256 = cassette.compute_schema_sha256();
        cassette
    }

    /// Computes canonical SHA-256 across all recorded tool schemas (tool-order and key-order invariant).
    #[must_use]
    pub fn compute_schema_sha256(&self) -> String {
        let mut by_name: BTreeMap<&str, Value> = BTreeMap::new();
        for tool in &self.tools {
            by_name.insert(
                tool.name.as_str(),
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                    "mutating": tool.mutating,
                    "supports_etag": tool.supports_etag,
                    "paginated": tool.paginated,
                }),
            );
        }
        let arr: Vec<Value> = by_name.into_values().collect();
        let canonical = canonical_json_string(&Value::Array(arr));
        sha256_hex(canonical.as_bytes())
    }

    /// Verifies that the cassette version is supported and `tools_schema_sha256` matches `tools`.
    pub fn verify_schema_fingerprint(&self) -> Result<(), CassetteError> {
        if self.schema_version != CASSETTE_SCHEMA_VERSION {
            return Err(CassetteError::UnsupportedVersion(
                self.schema_version.clone(),
            ));
        }
        let actual = self.compute_schema_sha256();
        if actual != self.tools_schema_sha256 {
            return Err(CassetteError::SchemaDrift {
                expected: self.tools_schema_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Loads and verifies a cassette from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, CassetteError> {
        let raw = std::fs::read_to_string(path)?;
        let cassette: Self = serde_json::from_str(&raw)?;
        cassette.verify_schema_fingerprint()?;
        Ok(cassette)
    }

    /// Writes a canonical pretty-printed cassette to disk.
    pub fn save_to_path(&self, path: &Path) -> Result<(), CassetteError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let serialized = serde_json::to_string_pretty(self)?;
        std::fs::write(path, serialized)?;
        Ok(())
    }

    /// Returns the descriptor for a named tool if recorded.
    #[must_use]
    pub fn tool(&self, name: &str) -> Option<&ToolDescriptor> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// Returns the MCP `tools/list` result payload.
    #[must_use]
    pub fn tools_list_result(&self) -> Value {
        let tools: Vec<Value> = self
            .tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.input_schema,
                })
            })
            .collect();
        json!({
            "tools": tools,
            "_meta": {
                "tools_schema_sha256": self.tools_schema_sha256
            }
        })
    }

    /// Looks up a recorded `tools/call` interaction using volatile-key normalized lookup,
    /// falling back to the first recorded interaction for the same tool if exact normalized args differ.
    #[must_use]
    pub fn lookup_tool_call(&self, tool_name: &str, args: &Value) -> Option<&CassetteInteraction> {
        let digest = compute_lookup_digest("tools/call", Some(tool_name), args);
        if let Some(exact) = self.interactions.iter().find(|i| i.lookup_digest == digest) {
            return Some(exact);
        }
        self.interactions
            .iter()
            .find(|i| i.method == "tools/call" && i.tool_name.as_deref() == Some(tool_name))
    }

    /// Looks up a recorded non-tool JSON-RPC method interaction.
    #[must_use]
    pub fn lookup_method(&self, method: &str, params: &Value) -> Option<&CassetteInteraction> {
        let digest = compute_lookup_digest(method, None, params);
        self.interactions
            .iter()
            .find(|i| i.lookup_digest == digest)
            .or_else(|| self.interactions.iter().find(|i| i.method == method))
    }

    /// Validates `tools/call` arguments against the recorded JSON Schema for `tool_name`.
    pub fn validate_tool_args(&self, tool_name: &str, args: &Value) -> Result<(), CassetteError> {
        let tool = self
            .tool(tool_name)
            .ok_or_else(|| CassetteError::UnknownTool(tool_name.to_string()))?;
        check_json_max_depth(args, "$", 0).map_err(|reason| CassetteError::SchemaValidation {
            tool: tool_name.to_string(),
            reason,
        })?;
        validate_value_against_schema_depth(&tool.input_schema, args, "$", 0).map_err(|reason| {
            CassetteError::SchemaValidation {
                tool: tool_name.to_string(),
                reason,
            }
        })
    }

    /// Estimates the token overhead of presenting `tools/list` schemas in a session.
    #[must_use]
    pub fn schema_overhead_tokens(&self) -> u64 {
        estimate_json_tokens(&self.tools_list_result())
    }
}

/// Incremental builder used by live proxies and tests to record Cassette v1 files.
#[derive(Debug, Clone)]
pub struct CassetteRecorder {
    transport: String,
    initialize_result: Value,
    tools: Vec<ToolDescriptor>,
    interactions: Vec<CassetteInteraction>,
}

impl CassetteRecorder {
    /// Creates a new recorder for the given transport (`"stdio"` or `"sse"`).
    #[must_use]
    pub fn new(transport: impl Into<String>) -> Self {
        Self {
            transport: transport.into(),
            initialize_result: json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "recorded-mcp-server", "version": "1.0.0" }
            }),
            tools: Vec::new(),
            interactions: Vec::new(),
        }
    }

    /// Records the upstream `initialize` result payload.
    pub fn record_initialize(&mut self, result: Value) {
        self.initialize_result = redact_json_secrets(&result);
    }

    /// Records the upstream `tools/list` tool descriptors.
    pub fn record_tools(&mut self, tools: Vec<ToolDescriptor>) {
        self.tools = tools;
    }

    /// Parses and records tool descriptors directly from a raw `tools/list` JSON-RPC result.
    pub fn record_tools_list_value(&mut self, result: &Value) {
        let Some(arr) = result.get("tools").and_then(Value::as_array) else {
            return;
        };
        let mut parsed = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let description = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let input_schema = item
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object"}));
            let lower = name.to_ascii_lowercase();
            let mutating = item
                .get("mutating")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| {
                    lower.starts_with("create_")
                        || lower.starts_with("update_")
                        || lower.starts_with("delete_")
                        || lower.starts_with("write_")
                        || lower.starts_with("post_")
                        || lower.starts_with("transfer_")
                        || lower.starts_with("sync_")
                });
            let props = input_schema.get("properties").and_then(Value::as_object);
            let supports_etag = item
                .get("supports_etag")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| {
                    props.is_some_and(|p| p.contains_key("etag") || p.contains_key("if_match"))
                });
            let paginated = item
                .get("paginated")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| {
                    props.is_some_and(|p| p.contains_key("cursor") || p.contains_key("page_token"))
                        || lower.starts_with("list_")
                });
            parsed.push(ToolDescriptor {
                name: name.to_string(),
                description,
                input_schema,
                mutating,
                supports_etag,
                paginated,
            });
        }
        if !parsed.is_empty() {
            self.tools = parsed;
        }
    }

    /// Appends a single interaction with automatic secret redaction and lookup-key normalization.
    pub fn record_interaction(
        &mut self,
        method: impl Into<String>,
        tool_name: Option<&str>,
        params: Value,
        outcome: Result<Value, JsonRpcError>,
    ) {
        self.interactions.push(CassetteInteraction::new(
            method,
            tool_name.map(ToOwned::to_owned),
            params,
            outcome,
        ));
    }

    /// Finalizes the recorded data into a verified `Cassette`.
    #[must_use]
    pub fn finish(self) -> Cassette {
        let mut cassette = Cassette::new(self.transport, self.tools, self.initialize_result);
        cassette.interactions = self.interactions;
        cassette
    }
}

/// Strips volatile fault-control fields (`etag`, `if_match`, `cursor`, `page_token`,
/// `idempotency_key`, `idempotencyKey`) from a top-level argument object for deterministic
/// lookup/idempotency hashing.
#[must_use]
pub fn strip_volatile_fault_fields(params: &Value) -> Value {
    match params {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_idempotency_key_name(k) {
                    continue;
                }
                let lower = k.to_ascii_lowercase();
                if NON_IDEMPOTENCY_VOLATILE_KEYS.contains(&lower.as_str()) {
                    continue;
                }
                out.insert(k.clone(), v.clone());
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Computes a deterministic SHA-256 lookup digest for a JSON-RPC call with secrets redacted
/// and volatile fault fields stripped, ensuring live calls with secret-shaped args match
/// recorded redacted cassette entries.
#[must_use]
pub fn compute_lookup_digest(method: &str, tool_name: Option<&str>, params: &Value) -> String {
    let redacted = redact_json_secrets(params);
    let normalized = strip_volatile_fault_fields(&redacted);
    let payload = json!({
        "method": method,
        "tool": tool_name,
        "params": normalized,
    });
    sha256_hex(canonical_json_string(&payload).as_bytes())
}

/// Recursively redacts secret string values (and embedded credentials inside strings)
/// while preserving JSON structure, non-string data (e.g. token counts), and allowlisted
/// protocol fields (`page_token`, `cursor`, `nextCursor`, `etag`, `idempotency_key`).
///
/// Fails closed past [`MAX_JSON_RECURSION_DEPTH`] by replacing the entire remaining subtree
/// with [`REDACTED_VALUE`].
#[must_use]
pub fn redact_json_secrets(value: &Value) -> Value {
    redact_json_secrets_depth(value, 0)
}

fn redact_json_secrets_depth(value: &Value, depth: usize) -> Value {
    if depth > MAX_JSON_RECURSION_DEPTH {
        return Value::String(REDACTED_VALUE.to_string());
    }
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_secret_key(k) {
                    match v {
                        Value::String(_) => {
                            out.insert(k.clone(), Value::String(REDACTED_VALUE.to_string()));
                        }
                        other => {
                            // Never destroy non-string structures (numbers, bools, sub-objects)
                            // while within MAX_JSON_RECURSION_DEPTH; fail closed past depth cap.
                            out.insert(k.clone(), redact_json_secrets_depth(other, depth + 1));
                        }
                    }
                } else {
                    out.insert(k.clone(), redact_json_secrets_depth(v, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_json_secrets_depth(item, depth + 1))
                .collect(),
        ),
        Value::String(s) => Value::String(redact_string_secrets(s)),
        other => other.clone(),
    }
}

/// Redacts only credential-shaped literal strings inside JSON Schema `default`/`example`/`examples`
/// and `description` values without ever mutating schema `properties`, `type`, or structure.
///
/// Fails closed past [`MAX_JSON_RECURSION_DEPTH`] by replacing the entire remaining subtree
/// with [`REDACTED_VALUE`].
#[must_use]
pub fn redact_schema_values(schema: &Value) -> Value {
    redact_schema_values_depth(schema, 0)
}

fn redact_schema_values_depth(schema: &Value, depth: usize) -> Value {
    if depth > MAX_JSON_RECURSION_DEPTH {
        return Value::String(REDACTED_VALUE.to_string());
    }
    match schema {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if matches!(k.as_str(), "default" | "example" | "examples") {
                    out.insert(k.clone(), redact_json_secrets_depth(v, depth + 1));
                } else if k == "description" {
                    if let Value::String(s) = v {
                        out.insert(k.clone(), Value::String(redact_string_secrets(s)));
                    } else {
                        out.insert(k.clone(), redact_schema_values_depth(v, depth + 1));
                    }
                } else {
                    out.insert(k.clone(), redact_schema_values_depth(v, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_schema_values_depth(item, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Redacts sensitive HTTP header values while preserving safe protocol headers.
#[must_use]
pub fn redact_header_value(name: &str, value: &str) -> String {
    if is_secret_key(name) {
        return REDACTED_VALUE.to_string();
    }
    redact_string_secrets(value)
}

/// Redacts standalone or embedded credentials inside arbitrary text strings (including
/// `error.message`, tool output text, and JSON string values).
#[must_use]
pub fn redact_string_secrets(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.contains("BEGIN ") && trimmed.contains("PRIVATE KEY") {
        return REDACTED_VALUE.to_string();
    }
    if starts_with_auth_scheme(trimmed)
        || EMBEDDED_SECRET_PREFIXES
            .iter()
            .any(|p| trimmed.starts_with(p))
        || looks_like_aws_access_key(trimmed)
        || looks_like_jwt(trimmed)
    {
        return REDACTED_VALUE.to_string();
    }

    let mut out = s.to_string();
    for scheme in ["Bearer ", "bearer ", "Basic ", "basic "] {
        out = redact_embedded_after_marker(&out, scheme, true);
    }
    for prefix in EMBEDDED_SECRET_PREFIXES {
        out = redact_embedded_after_marker(&out, prefix, false);
    }
    out = redact_embedded_aws_keys(&out);
    out = redact_embedded_jwts(&out);
    out
}

fn looks_like_aws_access_key(s: &str) -> bool {
    s.len() == 20
        && (s.starts_with("AKIA") || s.starts_with("ASIA"))
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn redact_embedded_aws_keys(input: &str) -> String {
    let mut out = input.to_string();
    for prefix in ["AKIA", "ASIA"] {
        if !out.contains(prefix) {
            continue;
        }
        let mut res = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.find(prefix) {
            let prev = if pos > 0 {
                rest.as_bytes().get(pos - 1).copied()
            } else {
                res.as_bytes().last().copied()
            };
            let boundary_before =
                prev.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
            res.push_str(&rest[..pos]);
            let cand = &rest[pos..];
            if boundary_before && cand.get(..20).is_some_and(looks_like_aws_access_key) {
                let after_byte = cand.as_bytes().get(20).copied();
                let boundary_after =
                    after_byte.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
                if boundary_after {
                    res.push_str(REDACTED_VALUE);
                    rest = &cand[20..];
                    continue;
                }
            }
            res.push_str(prefix);
            rest = &cand[prefix.len()..];
        }
        res.push_str(rest);
        out = res;
    }
    out
}

fn starts_with_auth_scheme(s: &str) -> bool {
    s.starts_with("Bearer ")
        || s.starts_with("bearer ")
        || s.starts_with("Basic ")
        || s.starts_with("basic ")
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_embedded_after_marker(input: &str, marker: &str, keep_scheme: bool) -> String {
    if !input.contains(marker) {
        return input.to_string();
    }
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(marker) {
        // Enforce a word/token boundary before the marker so e.g. `task-runner` or `disk-usage`
        // does not match `sk-`.
        let prev_byte = if pos > 0 {
            rest.as_bytes().get(pos - 1).copied()
        } else {
            result.as_bytes().last().copied()
        };
        let boundary_ok =
            prev_byte.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));

        result.push_str(&rest[..pos]);
        let after = &rest[pos + marker.len()..];
        let tok_len = after.bytes().take_while(|&b| is_token_char(b)).count();
        if boundary_ok && tok_len >= 6 {
            if keep_scheme {
                result.push_str(marker);
            }
            result.push_str(REDACTED_VALUE);
            rest = &after[tok_len..];
        } else {
            result.push_str(marker);
            rest = after;
        }
    }
    result.push_str(rest);
    result
}

fn looks_like_jwt(token: &str) -> bool {
    if !token.starts_with("eyJ") {
        return false;
    }
    let mut parts = token.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    a.len() >= 10
        && b.len() >= 10
        && c.len() >= 10
        && [a, b, c].iter().all(|p| {
            p.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-')
        })
}

fn redact_embedded_jwts(input: &str) -> String {
    if !input.contains("eyJ") {
        return input.to_string();
    }
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("eyJ") {
        result.push_str(&rest[..pos]);
        let cand = &rest[pos..];
        let tok_len = cand
            .bytes()
            .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        let token = &cand[..tok_len];
        if looks_like_jwt(token) {
            result.push_str(REDACTED_VALUE);
        } else {
            result.push_str(token);
        }
        rest = &cand[tok_len..];
    }
    result.push_str(rest);
    result
}

fn is_secret_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .filter(|&c| c != '_' && c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if ALLOWLISTED_PROTOCOL_KEYS_NORM.contains(&norm.as_str()) {
        return false;
    }
    EXACT_SECRET_KEYS_NORM.contains(&norm.as_str())
        || SECRET_KEY_SUFFIXES_NORM
            .iter()
            .any(|suf| norm.ends_with(suf))
}

fn check_json_max_depth(value: &Value, path: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_JSON_RECURSION_DEPTH {
        return Err(format!(
            "{path}: JSON nesting depth exceeds maximum {MAX_JSON_RECURSION_DEPTH}"
        ));
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                check_json_max_depth(v, &format!("{path}.{k}"), depth + 1)?;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                check_json_max_depth(item, &format!("{path}[{idx}]"), depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_value_against_schema_depth(
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_JSON_RECURSION_DEPTH {
        return Err(format!(
            "{path}: JSON nesting depth exceeds maximum {MAX_JSON_RECURSION_DEPTH}"
        ));
    }
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_ok = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "number" => value.is_number(),
            "null" => value.is_null(),
            _ => true,
        };
        if !type_ok {
            return Err(format!("{path}: expected type `{expected_type}`"));
        }
    }

    if let Some(enum_vals) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_vals.contains(value) {
            return Err(format!("{path}: value not in allowed enum"));
        }
    }

    if let Some(num) = value.as_f64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_f64) {
            if num < min {
                return Err(format!("{path}: value {num} < minimum {min}"));
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_f64) {
            if num > max {
                return Err(format!("{path}: value {num} > maximum {max}"));
            }
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(field) = req.as_str() {
                    if !obj.contains_key(field) {
                        return Err(format!("{path}: missing required field `{field}`"));
                    }
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        let allow_additional = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        for (k, v) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                validate_value_against_schema_depth(
                    prop_schema,
                    v,
                    &format!("{path}.{k}"),
                    depth + 1,
                )?;
            } else if !allow_additional {
                return Err(format!("{path}: unexpected additional property `{k}`"));
            }
        }
    }

    if let Some(items) = value.as_array() {
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in items.iter().enumerate() {
                validate_value_against_schema_depth(
                    item_schema,
                    item,
                    &format!("{path}[{idx}]"),
                    depth + 1,
                )?;
            }
        }
    }

    Ok(())
}
