//! Portability verification and protocol-state sanitization for OpenAI Responses payloads.

use std::{
    collections::HashMap,
    io::{Read as _, Write as _},
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use gateway_plugin_sdk::{
    ErrorCode, PluginFault, call::middleware::MiddlewareHeader, client::MiddlewareRequest,
};
use serde_json::{Map, Value};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum HistoryError {
    MissingInput,
    PreviousResponse,
    ItemReference,
    Compaction,
    BoundFile,
    BrokenToolChain,
    Unsupported,
}

impl HistoryError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingInput => "full_input_required",
            Self::PreviousResponse => "previous_response_requires_owner",
            Self::ItemReference => "unportable_item_reference",
            Self::Compaction => "compaction_requires_owner",
            Self::BoundFile => "account_bound_file_id",
            Self::BrokenToolChain => "dangling_tool_call_output",
            Self::Unsupported => "unsupported_history_shape",
        }
    }
}

type JsonObject = Map<String, Value>;

fn non_empty_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

fn target_object(root: &Value) -> Option<&JsonObject> {
    let obj = root.as_object()?;
    if obj.get("type").and_then(Value::as_str) == Some("response.create")
        && let Some(nested) = obj.get("response").and_then(Value::as_object)
    {
        return Some(nested);
    }
    Some(obj)
}

fn target_object_mut(root: &mut Value) -> Option<&mut JsonObject> {
    let is_nested = root.as_object().is_some_and(|obj| {
        obj.get("type").and_then(Value::as_str) == Some("response.create")
            && obj.get("response").is_some_and(Value::is_object)
    });
    if is_nested {
        root.as_object_mut()?.get_mut("response")?.as_object_mut()
    } else {
        root.as_object_mut()
    }
}

fn check_no_bound_files(value: &Value, depth: usize) -> Result<(), HistoryError> {
    if depth > 48 {
        return Err(HistoryError::Unsupported);
    }
    match value {
        Value::Object(obj) => {
            if obj.get("file_id").is_some_and(|v| !v.is_null()) {
                return Err(HistoryError::BoundFile);
            }
            for child in obj.values() {
                check_no_bound_files(child, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_no_bound_files(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_valid_message_item(item: &JsonObject) -> bool {
    if !matches!(
        non_empty_str(item.get("role")),
        Some("developer" | "system" | "user" | "assistant")
    ) {
        return false;
    }
    match item.get("content") {
        Some(content) if non_empty_str(Some(content)).is_some() => true,
        Some(Value::Array(parts)) if !parts.is_empty() => parts.iter().all(|part| {
            part.as_object().is_some_and(|fields| {
                matches!(
                    non_empty_str(fields.get("type")),
                    Some(
                        "input_text"
                            | "output_text"
                            | "refusal"
                            | "input_image"
                            | "input_file"
                            | "input_audio"
                    )
                )
            })
        }),
        _ => false,
    }
}

/// Check whether a Responses JSON payload carries complete, self-contained conversation input
/// that can safely start a clean conversation on a newly assigned upstream account.
///
/// # Errors
///
/// Returns [`HistoryError`] when the payload depends on prior server-stored state
/// (`previous_response_id`, `conversation`, `item_reference`, `compaction`, `file_id`)
/// or has incomplete/unpaired tool calls.
pub fn check_portability(root: &Value) -> Result<(), HistoryError> {
    use HistoryError as E;

    let body = target_object(root).ok_or(E::Unsupported)?;
    if body
        .get("previous_response_id")
        .is_some_and(|v| !v.is_null())
        || body.get("conversation").is_some_and(|v| !v.is_null())
    {
        return Err(E::PreviousResponse);
    }
    if let Some(model) = body.get("model")
        && !model.is_string()
    {
        return Err(E::Unsupported);
    }
    if let Some(instructions) = body.get("instructions")
        && !instructions.is_null()
        && !instructions.is_string()
    {
        return Err(E::Unsupported);
    }

    let input = body.get("input").ok_or(E::MissingInput)?;
    if non_empty_str(Some(input)).is_some() {
        return Ok(());
    }
    let items = input.as_array().ok_or(E::Unsupported)?;
    if items.is_empty() {
        return Err(E::MissingInput);
    }
    if items.len() > 8192 {
        return Err(E::Unsupported);
    }

    let mut has_message = false;
    let mut calls = HashMap::<&str, (&str, bool)>::new();
    for value in items {
        check_no_bound_files(value, 0)?;
        let item = value.as_object().ok_or(E::Unsupported)?;
        let kind = match item.get("type") {
            None => "message",
            Some(v) => v.as_str().ok_or(E::Unsupported)?,
        };
        match kind {
            "item_reference" => return Err(E::ItemReference),
            "compaction" | "compaction_summary" => return Err(E::Compaction),
            "reasoning" => {}
            "message" => {
                if !is_valid_message_item(item) {
                    return Err(E::Unsupported);
                }
                has_message = true;
            }
            "function_call" | "custom_tool_call" => {
                let id = non_empty_str(item.get("call_id")).ok_or(E::BrokenToolChain)?;
                let arg_field = if kind == "function_call" {
                    "arguments"
                } else {
                    "input"
                };
                if non_empty_str(item.get("name")).is_none()
                    || !item.get(arg_field).is_some_and(Value::is_string)
                {
                    return Err(E::Unsupported);
                }
                if calls.insert(id, (kind, false)).is_some() {
                    return Err(E::BrokenToolChain);
                }
            }
            "function_call_output" | "custom_tool_call_output" => {
                let id = non_empty_str(item.get("call_id")).ok_or(E::BrokenToolChain)?;
                match item.get("output") {
                    Some(Value::String(_) | Value::Array(_)) => {}
                    _ => return Err(E::Unsupported),
                }
                let (origin, closed) = calls.get_mut(id).ok_or(E::BrokenToolChain)?;
                if *closed || kind.strip_suffix("_output") != Some(*origin) {
                    return Err(E::BrokenToolChain);
                }
                *closed = true;
            }
            _ => return Err(E::Unsupported),
        }
    }

    if calls.values().any(|(_, closed)| !closed) {
        return Err(E::BrokenToolChain);
    }
    if !has_message {
        return Err(E::MissingInput);
    }
    Ok(())
}

fn strip_nested_opaque_fields(value: &mut Value) {
    match value {
        Value::Object(obj) => {
            obj.remove("id");
            obj.remove("encrypted_content");
            obj.remove("encrypted_arguments");
            obj.remove("encrypted_function_args");
            obj.remove("internal_chat_message_metadata_passthrough");
            obj.remove("status");
            for child in obj.values_mut() {
                strip_nested_opaque_fields(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_nested_opaque_fields(item);
            }
        }
        _ => {}
    }
}

fn clean_metadata_map(meta: &mut JsonObject, upstream_uuid: &str, cutover: bool) -> bool {
    let mut changed = false;
    for key in ["session_id", "session-id", "thread_id", "thread-id"] {
        if let Some(slot) = meta.get_mut(key)
            && slot.as_str() != Some(upstream_uuid)
        {
            *slot = Value::String(upstream_uuid.to_owned());
            changed = true;
        }
    }
    if cutover {
        for key in [
            "x-codex-turn-state",
            "turn_state",
            "x-codex-turn-metadata",
            "turn_metadata",
            "parent_thread_id",
            "x-codex-parent-thread-id",
        ] {
            if meta.remove(key).is_some() {
                changed = true;
            }
        }
    }
    changed
}

/// Rewrite a Responses JSON payload for either same-owner continuation (`cutover == false`)
/// or cross-account/credential clean-room session rebuild (`cutover == true`).
/// Returns `true` if any field in `root` was modified.
pub fn sanitize_responses_value(
    root: &mut Value,
    upstream_uuid: &str,
    cutover: bool,
    force_cache_key: bool,
) -> bool {
    let Some(body) = target_object_mut(root) else {
        return false;
    };
    let mut changed = false;

    if (force_cache_key || cutover || body.contains_key("prompt_cache_key"))
        && body.get("prompt_cache_key").and_then(Value::as_str) != Some(upstream_uuid)
    {
        body.insert(
            "prompt_cache_key".to_owned(),
            Value::String(upstream_uuid.to_owned()),
        );
        changed = true;
    }

    for meta_key in ["client_metadata", "metadata"] {
        if let Some(meta) = body.get_mut(meta_key).and_then(Value::as_object_mut)
            && clean_metadata_map(meta, upstream_uuid, cutover)
        {
            changed = true;
        }
    }

    if !cutover {
        return changed;
    }

    for key in [
        "previous_response_id",
        "conversation",
        "internal_chat_message_metadata_passthrough",
    ] {
        if body.remove(key).is_some() {
            changed = true;
        }
    }

    if let Some(items) = body.get_mut("input").and_then(Value::as_array_mut) {
        let before_len = items.len();
        items.retain(|item| {
            let kind = item
                .as_object()
                .and_then(|obj| obj.get("type"))
                .and_then(Value::as_str);
            !matches!(
                kind,
                Some("reasoning" | "compaction" | "compaction_summary" | "item_reference")
            )
        });
        if items.len() != before_len {
            changed = true;
        }
        for item in items.iter_mut() {
            let before = item.clone();
            strip_nested_opaque_fields(item);
            if *item != before {
                changed = true;
            }
        }
    }

    changed
}

const CUTOVER_STRIP_HEADERS: &[&str] = &[
    "session_id",
    "x-codex-thread-id",
    "x-codex-turn-state",
    "x-codex-turn-metadata",
    "x-codex-parent-thread-id",
    "traceparent",
    "tracestate",
    "sentry-trace",
    "baggage",
];

/// Sanitize headers on an `Attempt`-stage `MiddlewareRequest`.
pub fn apply_request_header_mutations(
    request: &mut MiddlewareRequest,
    upstream_uuid: &str,
    cutover: bool,
    tracked_session: bool,
) {
    let had_session = request.head.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("session-id") || h.name.eq_ignore_ascii_case("session_id")
    });
    let had_thread = request.head.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("thread-id") || h.name.eq_ignore_ascii_case("x-codex-thread-id")
    });
    let had_client_req = request
        .head
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("x-client-request-id"));

    if cutover {
        for &name in CUTOVER_STRIP_HEADERS {
            request.remove_header(name);
        }
    }

    let uuid_bytes = upstream_uuid.as_bytes().to_vec();
    if tracked_session || cutover || had_session {
        request.remove_header("session-id");
        request.remove_header("session_id");
        request.append_header("session-id", uuid_bytes.clone());
    }
    if had_thread || cutover {
        request.remove_header("thread-id");
        request.remove_header("x-codex-thread-id");
        request.append_header("thread-id", uuid_bytes.clone());
    }
    if had_client_req || cutover {
        request.remove_header("x-client-request-id");
        request.append_header("x-client-request-id", uuid_bytes);
    }
}

/// Sanitize raw header list on an `Outbound`-stage HTTP or WebSocket request.
pub fn sanitize_outbound_headers(
    headers: &mut Vec<MiddlewareHeader>,
    upstream_uuid: &str,
    cutover: bool,
    tracked_session: bool,
) {
    let had_session = headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("session-id") || h.name.eq_ignore_ascii_case("session_id")
    });
    let had_thread = headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("thread-id") || h.name.eq_ignore_ascii_case("x-codex-thread-id")
    });
    let had_client_req = headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("x-client-request-id"));

    if cutover {
        headers.retain(|h| {
            !CUTOVER_STRIP_HEADERS
                .iter()
                .any(|strip| h.name.eq_ignore_ascii_case(strip))
        });
    }

    let uuid_bytes = upstream_uuid.as_bytes().to_vec();
    if tracked_session || cutover || had_session {
        headers.retain(|h| {
            !h.name.eq_ignore_ascii_case("session-id") && !h.name.eq_ignore_ascii_case("session_id")
        });
        headers.push(MiddlewareHeader {
            name: "session-id".to_owned(),
            value: uuid_bytes.clone(),
        });
    }
    if had_thread || cutover {
        headers.retain(|h| {
            !h.name.eq_ignore_ascii_case("thread-id")
                && !h.name.eq_ignore_ascii_case("x-codex-thread-id")
        });
        headers.push(MiddlewareHeader {
            name: "thread-id".to_owned(),
            value: uuid_bytes.clone(),
        });
    }
    if had_client_req || cutover {
        headers.retain(|h| !h.name.eq_ignore_ascii_case("x-client-request-id"));
        headers.push(MiddlewareHeader {
            name: "x-client-request-id".to_owned(),
            value: uuid_bytes,
        });
    }
}

fn is_gzip_encoded(headers: &[MiddlewareHeader]) -> bool {
    headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("content-encoding")
            && std::str::from_utf8(&h.value).is_ok_and(|v| v.trim().eq_ignore_ascii_case("gzip"))
    })
}

fn gunzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, PluginFault> {
    let decoder = GzDecoder::new(compressed);
    let mut out = Vec::new();
    decoder
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| PluginFault::new(ErrorCode::InvalidInput, "invalid gzip outbound payload"))?;
    if out.len() > max_bytes {
        return Err(PluginFault::new(
            ErrorCode::InvalidInput,
            "decompressed outbound payload exceeds limit",
        ));
    }
    Ok(out)
}

fn gzip_encode(plain: &[u8]) -> Result<Vec<u8>, PluginFault> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(plain)
        .and_then(|()| encoder.finish())
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode gzip outbound payload"))
}

/// Inspect and sanitize an outbound HTTP (plain or `gzip`) or WebSocket JSON payload.
/// Updates or removes stale `content-length` if bytes changed.
///
/// # Errors
///
/// Returns [`PluginFault`] if a declared `gzip` body is corrupt or exceeds safety bounds.
pub fn rewrite_outbound_body(
    body: &[u8],
    headers: &mut [MiddlewareHeader],
    upstream_uuid: &str,
    cutover: bool,
    force_cache_key: bool,
) -> Result<Option<Vec<u8>>, PluginFault> {
    const MAX_DECOMPRESSED: usize = 32 * 1024 * 1024;
    if body.is_empty() {
        return Ok(None);
    }
    let gzip = is_gzip_encoded(headers);
    let plain = if gzip {
        gunzip_bounded(body, MAX_DECOMPRESSED)?
    } else {
        body.to_vec()
    };

    let Ok(mut json) = serde_json::from_slice::<Value>(&plain) else {
        return Ok(None);
    };
    if !sanitize_responses_value(&mut json, upstream_uuid, cutover, force_cache_key) {
        return Ok(None);
    }

    let serialized = serde_json::to_vec(&json)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to serialize outbound JSON"))?;
    let encoded = if gzip {
        gzip_encode(&serialized)?
    } else {
        serialized
    };

    let mut updated_len = false;
    for header in headers.iter_mut() {
        if header.name.eq_ignore_ascii_case("content-length") {
            header.value = encoded.len().to_string().into_bytes();
            updated_len = true;
        }
    }
    let _ = updated_len;
    Ok(Some(encoded))
}

/// Legacy read-only helper alias preserved for unit tests checking strict unowned portability.
///
/// # Errors
///
/// Returns [`HistoryError`] if the payload is not self-contained.
pub fn inspect_unowned_input(body: &Value) -> Result<(), HistoryError> {
    check_portability(body)
}
