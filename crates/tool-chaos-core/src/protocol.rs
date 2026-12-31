//! JSON-RPC 2.0 and MCP protocol types, canonical JSON hashing, and validation.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

/// Exact JSON-RPC protocol version required by MCP.
pub const JSONRPC_VERSION: &str = "2.0";

/// Canonical JSON-RPC 2.0 and MCP fault error codes.
pub struct McpErrorCode;

impl McpErrorCode {
    /// Standard JSON-RPC parse error.
    pub const PARSE_ERROR: i64 = -32700;
    /// Standard JSON-RPC invalid request error.
    pub const INVALID_REQUEST: i64 = -32600;
    /// Standard JSON-RPC method not found error.
    pub const METHOD_NOT_FOUND: i64 = -32601;
    /// Standard JSON-RPC invalid params error.
    pub const INVALID_PARAMS: i64 = -32602;
    /// Standard JSON-RPC internal error.
    pub const INTERNAL_ERROR: i64 = -32603;
    /// Server-defined code for expired or invalid pagination cursors (HTTP 410).
    pub const CURSOR_EXPIRED: i64 = -32002;
    /// Server-defined code for idempotency-key argument conflict (HTTP 409).
    pub const CONFLICT: i64 = -32009;
    /// Server-defined code for stale ETag / precondition failed (HTTP 412).
    pub const PRECONDITION_FAILED: i64 = -32012;
    /// Server-defined code for rate limit storms (HTTP 429).
    pub const RATE_LIMITED: i64 = -32029;
    /// Server-defined code for truncated or malformed payloads.
    pub const TRUNCATED_PAYLOAD: i64 = -32040;
    /// Server-defined code for upstream gateway error (HTTP 502/503).
    pub const GATEWAY_ERROR: i64 = -32052;
    /// Server-defined code for gateway timeout / post-exec drop (HTTP 504).
    pub const GATEWAY_TIMEOUT: i64 = -32054;
    /// Server-defined code when chaos invariant enforcement rejects a call.
    pub const INVARIANT_VIOLATION: i64 = -32090;
    /// Opt-in LSP-style cancellation error code (`-32800`); MCP itself defines no cancellation
    /// error code, so responses to cancelled requests are suppressed by default unless this
    /// opt-in chaos mode is explicitly enabled.
    pub const LSP_REQUEST_CANCELLED: i64 = -32800;
}

/// MCP cancellation notification method name.
pub const METHOD_CANCELLED: &str = "notifications/cancelled";
/// MCP progress notification method name.
pub const METHOD_PROGRESS: &str = "notifications/progress";

/// Extracts the type-exact `requestId` from an MCP `notifications/cancelled` notification.
///
/// Returns `None` if `notif.method != "notifications/cancelled"` or if `params.requestId` is
/// missing, null, or neither an integer nor a string. Never coerces `"1"` to `1`.
#[must_use]
pub fn extract_cancelled_request_id(notif: &JsonRpcNotification) -> Option<JsonRpcId> {
    if notif.method != METHOD_CANCELLED {
        return None;
    }
    let raw_id = notif.params.as_ref()?.get("requestId")?;
    if let Some(n) = raw_id.as_i64() {
        Some(JsonRpcId::Number(n))
    } else {
        raw_id.as_str().map(|s| JsonRpcId::String(s.to_string()))
    }
}

/// Extracts `params._meta.progressToken` from a JSON-RPC request when present as a string or integer.
#[must_use]
pub fn extract_progress_token(req: &JsonRpcRequest) -> Option<Value> {
    let token = req.params.as_ref()?.get("_meta")?.get("progressToken")?;
    if token.is_string() || token.as_i64().is_some() || token.as_u64().is_some() {
        Some(token.clone())
    } else {
        None
    }
}

/// Errors produced when parsing or validating JSON-RPC 2.0 messages.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Malformed JSON syntax.
    #[error("json parse error: {0}")]
    Parse(String),
    /// Frame is not a JSON object or violates JSON-RPC 2.0 envelope rules.
    #[error("invalid json-rpc 2.0 envelope: {0}")]
    InvalidEnvelope(String),
}

/// JSON-RPC 2.0 request/response correlation identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    /// Numeric identifier.
    Number(i64),
    /// String identifier.
    String(String),
    /// Explicit null identifier (valid on error responses when request id is unknown).
    Null,
}

/// Structured JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Numeric JSON-RPC error code.
    pub code: i64,
    /// Human-readable error summary.
    pub message: String,
    /// Optional structured fault metadata (HTTP status, `retry_after_ms`, `current_etag`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Creates a new JSON-RPC error object.
    #[must_use]
    pub fn new(code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            code,
            message: message.into(),
            data,
        }
    }
}

/// JSON-RPC 2.0 request carrying a correlation `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Request correlation id.
    pub id: JsonRpcId,
    /// RPC method name (e.g., `"initialize"`, `"tools/list"`, `"tools/call"`).
    pub method: String,
    /// Optional structured parameters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    /// Constructs a JSON-RPC 2.0 request.
    #[must_use]
    pub fn new(id: JsonRpcId, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 notification (no `id`; expects no response).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Notification method name (e.g., `"notifications/initialized"`).
    pub method: String,
    /// Optional structured parameters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcNotification {
    /// Constructs a JSON-RPC 2.0 notification.
    #[must_use]
    pub fn new(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 response carrying either `result` or `error` (never both).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Correlated request id.
    pub id: JsonRpcId,
    /// Result payload on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error payload on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Constructs a successful JSON-RPC 2.0 response.
    #[must_use]
    pub fn success(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Constructs an error JSON-RPC 2.0 response.
    #[must_use]
    pub fn error(id: JsonRpcId, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Discriminated JSON-RPC 2.0 wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcMessage {
    /// Request expecting a response.
    Request(JsonRpcRequest),
    /// One-way notification.
    Notification(JsonRpcNotification),
    /// Response to an earlier request.
    Response(JsonRpcResponse),
}

impl JsonRpcMessage {
    /// Parses and strictly validates a single JSON-RPC 2.0 JSON line or body.
    pub fn parse_line(raw: &str) -> Result<Self, ProtocolError> {
        let value: Value =
            serde_json::from_str(raw).map_err(|e| ProtocolError::Parse(e.to_string()))?;
        Self::from_value(value)
    }

    /// Validates a parsed JSON value as a JSON-RPC 2.0 request, notification, or response.
    pub fn from_value(value: Value) -> Result<Self, ProtocolError> {
        let obj = value
            .as_object()
            .ok_or_else(|| ProtocolError::InvalidEnvelope("expected JSON object".to_string()))?;

        match obj.get("jsonrpc").and_then(Value::as_str) {
            Some(JSONRPC_VERSION) => {}
            Some(other) => {
                return Err(ProtocolError::InvalidEnvelope(format!(
                    "unsupported jsonrpc version: {other}"
                )));
            }
            None => {
                return Err(ProtocolError::InvalidEnvelope(
                    "missing jsonrpc field".to_string(),
                ));
            }
        }

        let has_method = obj.contains_key("method");
        let has_result = obj.contains_key("result");
        let has_error = obj.contains_key("error");
        let has_id = obj.contains_key("id");

        if has_method {
            if has_result || has_error {
                return Err(ProtocolError::InvalidEnvelope(
                    "request/notification must not include result or error".to_string(),
                ));
            }
            let method = obj
                .get("method")
                .and_then(Value::as_str)
                .filter(|m| !m.is_empty())
                .ok_or_else(|| {
                    ProtocolError::InvalidEnvelope("method must be a non-empty string".to_string())
                })?;
            let _ = method;
            if has_id {
                let req: JsonRpcRequest = serde_json::from_value(value)
                    .map_err(|e| ProtocolError::InvalidEnvelope(e.to_string()))?;
                Ok(Self::Request(req))
            } else {
                let notif: JsonRpcNotification = serde_json::from_value(value)
                    .map_err(|e| ProtocolError::InvalidEnvelope(e.to_string()))?;
                Ok(Self::Notification(notif))
            }
        } else {
            if !has_id {
                return Err(ProtocolError::InvalidEnvelope(
                    "response must contain an id field".to_string(),
                ));
            }
            if has_result == has_error {
                return Err(ProtocolError::InvalidEnvelope(
                    "response must contain exactly one of result or error".to_string(),
                ));
            }
            let resp: JsonRpcResponse = serde_json::from_value(value)
                .map_err(|e| ProtocolError::InvalidEnvelope(e.to_string()))?;
            Ok(Self::Response(resp))
        }
    }

    /// Serializes the message to compact single-line JSON.
    pub fn to_json_line(&self) -> Result<String, ProtocolError> {
        let res = match self {
            Self::Request(r) => serde_json::to_string(r),
            Self::Notification(n) => serde_json::to_string(n),
            Self::Response(r) => serde_json::to_string(r),
        };
        res.map_err(|e| ProtocolError::Parse(e.to_string()))
    }
}

/// Recursively canonicalizes a JSON value by sorting every nested object's keys via `BTreeMap`.
///
/// Guarantees identical serialization independent of map insertion order or `serde_json`
/// `preserve_order` feature unification.
#[must_use]
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        _ => value.clone(),
    }
}

/// Serializes any JSON value into a canonical, sorted-key compact JSON string.
#[must_use]
pub fn canonical_json_string(value: &Value) -> String {
    let mut buf = String::new();
    write_canonical_json(value, &mut buf);
    buf
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(ks) = serde_json::to_string(k) {
                    out.push_str(&ks);
                }
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        other => {
            if let Ok(s) = serde_json::to_string(other) {
                out.push_str(&s);
            }
        }
    }
}

/// Computes lowercase hex SHA-256 over arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Deterministic canonical token estimator (`ceil(utf8_bytes / 4)`, minimum `1`).
#[must_use]
pub fn estimate_tokens_from_bytes(byte_len: usize) -> u64 {
    (byte_len as u64).div_ceil(4).max(1)
}

/// Estimates token usage of a serialized JSON value deterministically.
#[must_use]
pub fn estimate_json_tokens(value: &Value) -> u64 {
    estimate_tokens_from_bytes(canonical_json_string(value).len())
}
