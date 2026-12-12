//! Portability verification, foreign-session detection, and protocol-state sanitization
//! for OpenAI Responses and Chat Completions payloads.

use std::{
    collections::{HashMap, HashSet},
    io::{Read as _, Write as _},
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use gateway_plugin_sdk::{
    ErrorCode, PluginFault, call::middleware::MiddlewareHeader, client::MiddlewareRequest,
};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// Maximum number of pre-cutover encrypted reasoning fingerprints stored per session entry.
pub const MAX_TAINTED_CIPHERS: usize = 32;
/// Maximum number of pre-cutover server item ID fingerprints stored per session entry.
pub const MAX_TAINTED_IDS: usize = 48;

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

/// Compact fingerprints of prior-account protocol artifacts stripped at cutover so that
/// subsequent same-owner turns (Turn 3+) never re-leak old-account `reasoning.encrypted_content`
/// or server item IDs back to the new account when the client resends full history.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TaintedHistory {
    pub had_cutover: bool,
    pub tainted_ciphers: Vec<String>,
    pub tainted_ids: Vec<String>,
    pub tainted_prefix_len: usize,
}

impl TaintedHistory {
    #[must_use]
    pub fn has_tainted_items(&self) -> bool {
        !self.tainted_ciphers.is_empty()
            || !self.tainted_ids.is_empty()
            || self.tainted_prefix_len > 0
    }

    /// Merge newly stripped pre-cutover artifacts into this tracker while respecting bucket caps.
    pub fn merge_from(&mut self, other: &Self, fallback_prefix_len: usize) {
        self.had_cutover |= other.had_cutover;
        let mut overflow = false;

        for fp in &other.tainted_ciphers {
            if self.tainted_ciphers.iter().any(|existing| existing == fp) {
                continue;
            }
            if self.tainted_ciphers.len() < MAX_TAINTED_CIPHERS {
                self.tainted_ciphers.push(fp.clone());
            } else {
                overflow = true;
            }
        }

        for fp in &other.tainted_ids {
            if self.tainted_ids.iter().any(|existing| existing == fp) {
                continue;
            }
            if self.tainted_ids.len() < MAX_TAINTED_IDS {
                self.tainted_ids.push(fp.clone());
            } else {
                overflow = true;
            }
        }

        self.tainted_prefix_len = self.tainted_prefix_len.max(other.tainted_prefix_len);
        if overflow {
            self.tainted_prefix_len = self.tainted_prefix_len.max(fallback_prefix_len);
        }
    }
}

type JsonObject = Map<String, Value>;

fn non_empty_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

pub(crate) fn target_object(root: &Value) -> Option<&JsonObject> {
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

fn hash_fingerprint(domain: &str, raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

fn has_header_non_empty(headers: &[MiddlewareHeader], name: &str) -> bool {
    headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case(name)
            && std::str::from_utf8(&h.value).is_ok_and(|v| !v.trim().is_empty())
    })
}

fn parse_turn_metadata_object(raw: &str) -> Option<JsonObject> {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.as_object().cloned())
}

fn turn_metadata_objects<'a>(
    headers: &'a [MiddlewareHeader],
    body: Option<&'a Value>,
) -> Vec<JsonObject> {
    let mut out = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("x-codex-turn-metadata")
            && let Ok(text) = std::str::from_utf8(&h.value)
            && let Some(obj) = parse_turn_metadata_object(text)
        {
            out.push(obj);
        }
    }
    if let Some(root) = body
        && let Some(obj) = target_object(root)
    {
        for key in ["turnMetadata", "turn_metadata", "x-codex-turn-metadata"] {
            if let Some(raw) = non_empty_str(obj.get(key))
                && let Some(parsed) = parse_turn_metadata_object(raw)
            {
                out.push(parsed);
            }
        }
        for container in ["client_metadata", "metadata"] {
            if let Some(meta) = obj.get(container).and_then(Value::as_object) {
                for key in ["turnMetadata", "turn_metadata", "x-codex-turn-metadata"] {
                    if let Some(raw) = non_empty_str(meta.get(key))
                        && let Some(parsed) = parse_turn_metadata_object(raw)
                    {
                        out.push(parsed);
                    }
                }
            }
        }
    }
    out
}

/// Detect semantic compaction requests delivered on `/v1/responses` (HTTP or WebSocket)
/// via `turn_metadata.request_kind == "compaction"` or `input[].type == "compaction_trigger"`.
#[must_use]
pub fn is_semantic_compaction(headers: &[MiddlewareHeader], body: Option<&Value>) -> bool {
    if turn_metadata_objects(headers, body)
        .iter()
        .any(|meta| non_empty_str(meta.get("request_kind")) == Some("compaction"))
    {
        return true;
    }
    if let Some(root) = body
        && let Some(obj) = target_object(root)
        && let Some(items) = obj.get("input").and_then(Value::as_array)
    {
        return items.iter().any(|item| {
            item.as_object()
                .and_then(|map| map.get("type"))
                .and_then(Value::as_str)
                == Some("compaction_trigger")
        });
    }
    false
}

fn is_server_output_id(id: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "rs_", "fc_", "resp_", "cmp_", "lsh_", "ws_", "ig_", "cu_", "ts_", "mcp_",
    ];
    PREFIXES.iter().any(|prefix| id.starts_with(prefix))
}

fn is_prior_model_or_tool_item_kind(kind: &str) -> bool {
    matches!(
        kind,
        "reasoning"
            | "item_reference"
            | "compaction"
            | "compaction_summary"
            | "context_compaction"
            | "compaction_trigger"
            | "function_call"
            | "function_call_output"
            | "custom_tool_call"
            | "custom_tool_call_output"
            | "local_shell_call"
            | "local_shell_call_output"
            | "shell_call"
            | "shell_call_output"
            | "computer_call"
            | "computer_call_output"
            | "tool_search_call"
            | "tool_search_output"
            | "web_search_call"
            | "image_generation_call"
            | "mcp_call"
            | "file_search_call"
            | "code_interpreter_call"
    )
}

fn value_foreign_artifact_reason(value: &Value, depth: usize) -> Option<&'static str> {
    if depth > 48 {
        return None;
    }
    match value {
        Value::Object(obj) => {
            if non_empty_str(obj.get("encrypted_content")).is_some()
                || non_empty_str(obj.get("encrypted_arguments")).is_some()
                || non_empty_str(obj.get("encrypted_function_args")).is_some()
            {
                return Some("foreign_encrypted_blob");
            }
            if non_empty_str(obj.get("file_id")).is_some()
                || non_empty_str(obj.get("container_id")).is_some()
            {
                return Some("foreign_account_bound_file");
            }
            if let Some(id) = non_empty_str(obj.get("id"))
                && is_server_output_id(id)
            {
                return Some("foreign_server_item_id");
            }
            let skip_tools_schema =
                obj.get("type").and_then(Value::as_str) == Some("additional_tools");
            for (k, child) in obj {
                if skip_tools_schema && k == "tools" {
                    continue;
                }
                if let Some(reason) = value_foreign_artifact_reason(child, depth + 1) {
                    return Some(reason);
                }
            }
            None
        }
        Value::Array(items) => items
            .iter()
            .find_map(|item| value_foreign_artifact_reason(item, depth + 1)),
        _ => None,
    }
}

fn object_has_turn_state(obj: &JsonObject) -> bool {
    ["x-codex-turn-state", "turn_state", "turnState"]
        .iter()
        .any(|k| non_empty_str(obj.get(*k)).is_some())
}

fn has_non_empty_conversation_ref(obj: &JsonObject) -> bool {
    non_empty_str(obj.get("conversation")).is_some()
        || obj
            .get("conversation")
            .and_then(Value::as_object)
            .is_some_and(|map| !map.is_empty())
}

/// Inspect whether a request carries concrete multi-turn history or account-bound protocol
/// artifacts (meaning it is NOT a brand-new Turn-1 conversation and MUST already exist in our
/// ledger when `rejectForeignSessions` is enabled).
///
/// Returns `Some(machine_reason)` when foreign/prior-turn evidence is present, or `None` for
/// legitimate fresh Turn-1 requests (including Codex Desktop/CLI `configuration_update`,
/// `additional_tools`, `agent_message`, and client-authored `user`/`developer` items).
#[must_use]
pub fn detect_foreign_session_reason(
    headers: &[MiddlewareHeader],
    body: Option<&Value>,
    protocol: &str,
) -> Option<&'static str> {
    if has_header_non_empty(headers, "x-codex-turn-state") {
        return Some("foreign_turn_state_header");
    }
    if is_semantic_compaction(headers, body) {
        return Some("foreign_compaction_request");
    }
    if turn_metadata_objects(headers, body)
        .iter()
        .any(object_has_turn_state)
    {
        return Some("foreign_turn_state_metadata");
    }
    let root = body?;

    if protocol == "chat_completions" {
        let obj = root.as_object()?;
        if non_empty_str(obj.get("previous_response_id")).is_some() {
            return Some("foreign_previous_response_id");
        }
        if has_non_empty_conversation_ref(obj) {
            return Some("foreign_conversation_ref");
        }
        if object_has_turn_state(obj) {
            return Some("foreign_turn_state_body");
        }
        if let Some(messages) = obj.get("messages").and_then(Value::as_array)
            && messages.iter().any(|msg| {
                msg.as_object().is_some_and(|m| {
                    matches!(
                        non_empty_str(m.get("role")),
                        Some("assistant" | "tool" | "function")
                    )
                })
            })
        {
            return Some("foreign_chat_history");
        }
        return None;
    }

    let obj = target_object(root)?;
    if non_empty_str(obj.get("previous_response_id")).is_some() {
        return Some("foreign_previous_response_id");
    }
    if has_non_empty_conversation_ref(obj) {
        return Some("foreign_conversation_ref");
    }
    if object_has_turn_state(obj) {
        return Some("foreign_turn_state_body");
    }
    for meta_key in ["client_metadata", "metadata"] {
        if obj
            .get(meta_key)
            .and_then(Value::as_object)
            .is_some_and(object_has_turn_state)
        {
            return Some("foreign_turn_state_metadata");
        }
    }

    let items = obj.get("input")?.as_array()?;
    for value in items {
        if let Some(reason) = value_foreign_artifact_reason(value, 0) {
            return Some(reason);
        }
        let Some(item) = value.as_object() else {
            continue;
        };
        let kind = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("message");
        if kind == "message" && non_empty_str(item.get("role")) == Some("assistant") {
            return Some("foreign_assistant_message");
        }
        if is_prior_model_or_tool_item_kind(kind) {
            return Some(match kind {
                "reasoning" => "foreign_reasoning_item",
                "item_reference" => "foreign_item_reference",
                "compaction" | "compaction_summary" | "context_compaction"
                | "compaction_trigger" => "foreign_compaction_item",
                _ => "foreign_tool_history",
            });
        }
    }
    None
}

/// Boolean helper over [`detect_foreign_session_reason`].
#[must_use]
pub fn detect_foreign_session(
    headers: &[MiddlewareHeader],
    body: Option<&Value>,
    protocol: &str,
) -> bool {
    detect_foreign_session_reason(headers, body, protocol).is_some()
}

fn extract_text_preview(content: &Value, max_chars: usize) -> String {
    match content {
        Value::String(s) => s.chars().take(max_chars).collect(),
        Value::Array(parts) => {
            let mut buf = String::new();
            for part in parts {
                if let Some(text) = part
                    .as_object()
                    .and_then(|o| o.get("text").or_else(|| o.get("input_text")))
                    .and_then(Value::as_str)
                {
                    buf.push_str(text);
                    if buf.chars().count() >= max_chars {
                        break;
                    }
                }
            }
            buf.chars().take(max_chars).collect()
        }
        _ => String::new(),
    }
}

/// Derive a deterministic read-only conversation key for stateless clients that omit
/// `session-id`/`thread-id`/`prompt_cache_key`, anchored on `(protocol, model, instructions, first_system, first_user)`.
#[must_use]
pub fn derive_fallback_session_key(protocol: &str, root: &Value) -> Option<String> {
    let obj = if protocol == "chat_completions" {
        root.as_object()?
    } else {
        target_object(root)?
    };
    let model = obj.get("model").and_then(Value::as_str).unwrap_or_default();
    let instructions = obj
        .get("instructions")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let mut first_sys = String::new();
    let mut first_user = String::new();

    if protocol == "chat_completions" {
        let messages = obj.get("messages")?.as_array()?;
        for msg in messages {
            let Some(m) = msg.as_object() else {
                continue;
            };
            match non_empty_str(m.get("role")) {
                Some("system" | "developer") if first_sys.is_empty() => {
                    if let Some(c) = m.get("content") {
                        first_sys = extract_text_preview(c, 512);
                    }
                }
                Some("user") if first_user.is_empty() => {
                    if let Some(c) = m.get("content") {
                        first_user = extract_text_preview(c, 1_024);
                    }
                }
                _ => {}
            }
        }
    } else {
        let input = obj.get("input")?;
        if let Some(s) = non_empty_str(Some(input)) {
            first_user = s.chars().take(1_024).collect();
        } else if let Some(items) = input.as_array() {
            for item in items {
                let Some(m) = item.as_object() else {
                    continue;
                };
                if m.get("type").and_then(Value::as_str).unwrap_or("message") != "message" {
                    continue;
                }
                match non_empty_str(m.get("role")) {
                    Some("system" | "developer") if first_sys.is_empty() => {
                        if let Some(c) = m.get("content") {
                            first_sys = extract_text_preview(c, 512);
                        }
                    }
                    Some("user") if first_user.is_empty() => {
                        if let Some(c) = m.get("content") {
                            first_user = extract_text_preview(c, 1_024);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if first_user.trim().is_empty() {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"cpr.session-isolator/fallback-session/v2\0");
    hasher.update(protocol.as_bytes());
    hasher.update(b"\0");
    hasher.update(model.as_bytes());
    hasher.update(b"\0");
    for ch in instructions.chars().take(512) {
        let mut buf = [0_u8; 4];
        hasher.update(ch.encode_utf8(&mut buf).as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(first_sys.as_bytes());
    hasher.update(b"\0");
    hasher.update(first_user.as_bytes());
    Some(format!("fallback:{}", hex::encode(hasher.finalize())))
}

fn check_no_bound_files(value: &Value, depth: usize) -> Result<(), HistoryError> {
    if depth > 48 {
        return Err(HistoryError::Unsupported);
    }
    match value {
        Value::Object(obj) => {
            if non_empty_str(obj.get("file_id")).is_some()
                || non_empty_str(obj.get("container_id")).is_some()
                || non_empty_str(obj.get("container")).is_some()
            {
                return Err(HistoryError::BoundFile);
            }
            let skip_tools_schema =
                obj.get("type").and_then(Value::as_str) == Some("additional_tools");
            for (k, child) in obj {
                if skip_tools_schema && k == "tools" {
                    continue;
                }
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
        Some(Value::String(_)) => true,
        Some(Value::Array(parts)) => parts.iter().all(|part| {
            part.as_object()
                .is_some_and(|fields| non_empty_str(fields.get("type")).is_some())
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
    if non_empty_str(body.get("previous_response_id")).is_some()
        || has_non_empty_conversation_ref(body)
    {
        return Err(E::PreviousResponse);
    }
    if is_semantic_compaction(&[], Some(root)) {
        return Err(E::Compaction);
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

    // Valid WebSocket prewarm (`generate: false` with absent or empty `input: []` and no previous_response_id).
    if body.get("generate") == Some(&Value::Bool(false)) {
        match body.get("input") {
            None | Some(Value::Null) => return Ok(()),
            Some(Value::Array(items)) if items.is_empty() => return Ok(()),
            _ => {}
        }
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
            "compaction" | "compaction_summary" | "context_compaction" | "compaction_trigger" => {
                return Err(E::Compaction);
            }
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
            "local_shell_call" | "shell_call" | "computer_call" => {
                let id = non_empty_str(item.get("call_id")).ok_or(E::BrokenToolChain)?;
                if calls.insert(id, (kind, false)).is_some() {
                    return Err(E::BrokenToolChain);
                }
            }
            "function_call_output"
            | "custom_tool_call_output"
            | "local_shell_call_output"
            | "shell_call_output"
            | "computer_call_output" => {
                let id = non_empty_str(item.get("call_id")).ok_or(E::BrokenToolChain)?;
                match item.get("output") {
                    Some(Value::String(_) | Value::Array(_) | Value::Object(_)) => {}
                    _ => return Err(E::Unsupported),
                }
                let (origin, closed) = calls.get_mut(id).ok_or(E::BrokenToolChain)?;
                if *closed || kind.strip_suffix("_output") != Some(*origin) {
                    return Err(E::BrokenToolChain);
                }
                *closed = true;
            }
            "tool_search_call" => {
                if let Some(id) = non_empty_str(item.get("call_id"))
                    && calls.insert(id, (kind, false)).is_some()
                {
                    return Err(E::BrokenToolChain);
                }
            }
            "tool_search_output" => {
                if let Some(id) = non_empty_str(item.get("call_id")) {
                    let (origin, closed) = calls.get_mut(id).ok_or(E::BrokenToolChain)?;
                    if *closed || *origin != "tool_search_call" {
                        return Err(E::BrokenToolChain);
                    }
                    *closed = true;
                }
            }
            "agent_message" => {
                has_message = true;
            }
            "configuration_update"
            | "additional_tools"
            | "web_search_call"
            | "image_generation_call"
            | "mcp_call"
            | "mcp_list_tools"
            | "file_search_call"
            | "code_interpreter_call" => {}
            // Unknown future client-authored control/context items pass portability once checked
            // for bound files, server references, and compaction above.
            _ => {}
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

fn collect_nested_artifacts(
    value: &Value,
    ciphers: &mut Vec<String>,
    cipher_seen: &mut HashSet<String>,
    ids: &mut Vec<String>,
    id_seen: &mut HashSet<String>,
    overflow: &mut bool,
    depth: usize,
) {
    if depth > 48 {
        return;
    }
    match value {
        Value::Object(obj) => {
            for key in [
                "encrypted_content",
                "encrypted_arguments",
                "encrypted_function_args",
            ] {
                if let Some(raw) = non_empty_str(obj.get(key)) {
                    let fp = hash_fingerprint("cipher", raw);
                    if cipher_seen.insert(fp.clone()) {
                        if ciphers.len() < MAX_TAINTED_CIPHERS {
                            ciphers.push(fp);
                        } else {
                            *overflow = true;
                        }
                    }
                }
            }
            if let Some(id) = non_empty_str(obj.get("id")) {
                let fp = hash_fingerprint("item_id", id);
                if id_seen.insert(fp.clone()) {
                    if ids.len() < MAX_TAINTED_IDS {
                        ids.push(fp);
                    } else {
                        *overflow = true;
                    }
                }
            }
            for child in obj.values() {
                collect_nested_artifacts(
                    child,
                    ciphers,
                    cipher_seen,
                    ids,
                    id_seen,
                    overflow,
                    depth + 1,
                );
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_nested_artifacts(
                    item,
                    ciphers,
                    cipher_seen,
                    ids,
                    id_seen,
                    overflow,
                    depth + 1,
                );
            }
        }
        _ => {}
    }
}

/// Collect compact fingerprints of pre-cutover `reasoning` ciphertexts and server item IDs
/// from a Responses payload before it is stripped at cutover.
#[must_use]
pub fn collect_tainted_history(root: &Value) -> TaintedHistory {
    let mut out = TaintedHistory {
        had_cutover: true,
        ..TaintedHistory::default()
    };
    let Some(body) = target_object(root) else {
        return out;
    };
    let Some(items) = body.get("input").and_then(Value::as_array) else {
        return out;
    };

    let mut cipher_seen = HashSet::new();
    let mut id_seen = HashSet::new();
    let mut overflow = false;

    for item in items {
        let before_ciphers = out.tainted_ciphers.len();
        collect_nested_artifacts(
            item,
            &mut out.tainted_ciphers,
            &mut cipher_seen,
            &mut out.tainted_ids,
            &mut id_seen,
            &mut overflow,
            0,
        );
        // If a reasoning item had no encrypted_content, still fingerprint its shape so Turn 3+
        // strips it consistently and keeps the post-cutover prompt prefix stable.
        if item
            .as_object()
            .and_then(|o| o.get("type"))
            .and_then(Value::as_str)
            == Some("reasoning")
            && out.tainted_ciphers.len() == before_ciphers
            && let Ok(serialized) = serde_json::to_string(item)
        {
            let fp = hash_fingerprint("reasoning_raw", &serialized);
            if cipher_seen.insert(fp.clone()) {
                if out.tainted_ciphers.len() < MAX_TAINTED_CIPHERS {
                    out.tainted_ciphers.push(fp);
                } else {
                    overflow = true;
                }
            }
        }
    }

    if overflow {
        out.tainted_prefix_len = items.len();
    }
    out
}

fn value_matches_tainted_cipher(value: &Value, tainted: &TaintedHistory, depth: usize) -> bool {
    if depth > 48 || tainted.tainted_ciphers.is_empty() {
        return false;
    }
    match value {
        Value::Object(obj) => {
            for key in [
                "encrypted_content",
                "encrypted_arguments",
                "encrypted_function_args",
            ] {
                if let Some(raw) = non_empty_str(obj.get(key)) {
                    let fp = hash_fingerprint("cipher", raw);
                    if tainted.tainted_ciphers.iter().any(|t| t == &fp) {
                        return true;
                    }
                }
            }
            obj.values()
                .any(|child| value_matches_tainted_cipher(child, tainted, depth + 1))
        }
        Value::Array(items) => items
            .iter()
            .any(|item| value_matches_tainted_cipher(item, tainted, depth + 1)),
        _ => false,
    }
}

fn value_matches_tainted_id(value: &Value, tainted: &TaintedHistory, depth: usize) -> bool {
    if depth > 48 || tainted.tainted_ids.is_empty() {
        return false;
    }
    match value {
        Value::Object(obj) => {
            if let Some(id) = non_empty_str(obj.get("id")) {
                let fp = hash_fingerprint("item_id", id);
                if tainted.tainted_ids.iter().any(|t| t == &fp) {
                    return true;
                }
            }
            obj.values()
                .any(|child| value_matches_tainted_id(child, tainted, depth + 1))
        }
        Value::Array(items) => items
            .iter()
            .any(|item| value_matches_tainted_id(item, tainted, depth + 1)),
        _ => false,
    }
}

fn reasoning_is_tainted(item: &Value, idx: usize, tainted: &TaintedHistory) -> bool {
    if idx < tainted.tainted_prefix_len {
        return true;
    }
    if value_matches_tainted_cipher(item, tainted, 0) || value_matches_tainted_id(item, tainted, 0)
    {
        return true;
    }
    if !tainted.tainted_ciphers.is_empty()
        && let Ok(serialized) = serde_json::to_string(item)
    {
        let fp = hash_fingerprint("reasoning_raw", &serialized);
        if tainted.tainted_ciphers.iter().any(|t| t == &fp) {
            return true;
        }
    }
    false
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

/// Rewrite `<uuid>:<window_num>` preserving `:<window_num>` when present, otherwise replace whole value.
#[must_use]
pub fn rewrite_window_id(original: &str, upstream_uuid: &str) -> String {
    if let Some((_, suffix)) = original.split_once(':')
        && suffix.parse::<u64>().is_ok()
    {
        return format!("{upstream_uuid}:{suffix}");
    }
    upstream_uuid.to_owned()
}

/// Sanitize a JSON-encoded `x-codex-turn-metadata` payload in place, aligning all session/thread/window
/// correlation IDs to `upstream_uuid` and clearing `turn_state` / `parent_thread_id` as required.
#[must_use]
pub fn sanitize_turn_metadata_json(
    raw: &str,
    upstream_uuid: &str,
    cutover: bool,
    had_cutover: bool,
) -> Option<String> {
    let mut value: Value = serde_json::from_str(raw).ok()?;
    let obj = value.as_object_mut()?;
    let mut changed = false;

    for key in [
        "session_id",
        "session-id",
        "thread_id",
        "thread-id",
        "conversation_id",
        "context_window_id",
    ] {
        if let Some(slot) = obj.get_mut(key)
            && slot.as_str() != Some(upstream_uuid)
        {
            *slot = Value::String(upstream_uuid.to_owned());
            changed = true;
        }
    }
    for key in ["window_id", "x-codex-window-id", "codexWindowId"] {
        if let Some(slot) = obj.get_mut(key)
            && let Some(orig) = slot.as_str()
        {
            let rewritten = rewrite_window_id(orig, upstream_uuid);
            if rewritten != orig {
                *slot = Value::String(rewritten);
                changed = true;
            }
        }
    }
    if cutover {
        for key in [
            "turn_state",
            "turnState",
            "x-codex-turn-state",
            "parent_turn_id",
        ] {
            if obj.remove(key).is_some() {
                changed = true;
            }
        }
    }
    if cutover || had_cutover {
        for key in [
            "parent_thread_id",
            "x-codex-parent-thread-id",
            "parentThreadId",
            "forked_from_thread_id",
            "guardian_classifier_source_thread_id",
        ] {
            if obj.remove(key).is_some() {
                changed = true;
            }
        }
    }
    if !changed {
        return None;
    }
    serde_json::to_string(&value).ok()
}

fn sanitize_desktop_git_xml(text: &mut String, upstream_uuid: &str) -> bool {
    if !text.contains("<external_codex_git_state>") {
        return false;
    }
    let Some(outer_start) = text.find("<external_codex_git_state>") else {
        return false;
    };
    let Some(outer_end_rel) = text[outer_start..].find("</external_codex_git_state>") else {
        return false;
    };
    let outer_end = outer_start + outer_end_rel;
    let slice = &text[outer_start..outer_end];
    let Some(git_open_rel) = slice.find("<git>") else {
        return false;
    };
    let content_start = outer_start + git_open_rel + "<git>".len();
    let Some(git_close_rel) = text[content_start..outer_end].find("</git>") else {
        return false;
    };
    let content_end = content_start + git_close_rel;
    let raw_xml = &text[content_start..content_end];
    let unescaped = raw_xml
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&amp;", "&");
    let Ok(mut val) = serde_json::from_str::<Value>(&unescaped) else {
        return false;
    };
    let Some(obj) = val.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    for key in ["sessionId", "threadId", "session_id", "thread_id"] {
        if let Some(slot) = obj.get_mut(key)
            && slot.as_str().is_some_and(|s| s != upstream_uuid)
        {
            *slot = Value::String(upstream_uuid.to_owned());
            changed = true;
        }
    }
    if !changed {
        return false;
    }
    let Ok(encoded) = serde_json::to_string(&val) else {
        return false;
    };
    let escaped = encoded
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    text.replace_range(content_start..content_end, &escaped);
    true
}

fn sanitize_git_xml_in_value(value: &mut Value, upstream_uuid: &str, depth: usize) -> bool {
    if depth > 24 {
        return false;
    }
    match value {
        Value::String(text) => sanitize_desktop_git_xml(text, upstream_uuid),
        Value::Object(obj) => {
            let mut changed = false;
            for child in obj.values_mut() {
                if sanitize_git_xml_in_value(child, upstream_uuid, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                if sanitize_git_xml_in_value(item, upstream_uuid, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

fn clean_metadata_map(
    meta: &mut JsonObject,
    upstream_uuid: &str,
    cutover: bool,
    had_cutover: bool,
) -> bool {
    let mut changed = false;
    for key in [
        "session_id",
        "session-id",
        "thread_id",
        "thread-id",
        "conversation_id",
        "x-client-request-id",
    ] {
        if let Some(slot) = meta.get_mut(key)
            && slot.as_str() != Some(upstream_uuid)
        {
            *slot = Value::String(upstream_uuid.to_owned());
            changed = true;
        }
    }
    for key in ["window_id", "x-codex-window-id", "codexWindowId"] {
        if let Some(slot) = meta.get_mut(key)
            && let Some(orig) = slot.as_str()
        {
            let rewritten = rewrite_window_id(orig, upstream_uuid);
            if rewritten != orig {
                *slot = Value::String(rewritten);
                changed = true;
            }
        }
    }
    for key in ["turnMetadata", "turn_metadata", "x-codex-turn-metadata"] {
        if let Some(slot) = meta.get_mut(key)
            && let Some(raw) = slot.as_str()
            && let Some(rewritten) =
                sanitize_turn_metadata_json(raw, upstream_uuid, cutover, had_cutover)
        {
            *slot = Value::String(rewritten);
            changed = true;
        }
    }
    if cutover {
        for key in ["x-codex-turn-state", "turn_state", "turnState"] {
            if meta.remove(key).is_some() {
                changed = true;
            }
        }
    }
    if cutover || had_cutover {
        for key in [
            "parent_thread_id",
            "x-codex-parent-thread-id",
            "parentThreadId",
            "forked_from_thread_id",
            "guardian_classifier_source_thread_id",
        ] {
            if meta.remove(key).is_some() {
                changed = true;
            }
        }
    }
    changed
}

/// Rewrite a Responses JSON payload for either same-owner continuation (`cutover == false`,
/// still aligning all correlation IDs and filtering pre-cutover tainted items) or full
/// cross-account/credential clean-room session rebuild (`cutover == true`).
/// Returns `true` if any field in `root` was modified.
pub fn sanitize_responses_value_with_taint(
    root: &mut Value,
    upstream_uuid: &str,
    cutover: bool,
    force_cache_key: bool,
    tainted: &TaintedHistory,
) -> bool {
    let Some(body) = target_object_mut(root) else {
        return false;
    };
    let mut changed = false;
    let had_cutover = cutover || tainted.had_cutover;

    if (force_cache_key || cutover || body.contains_key("prompt_cache_key"))
        && body.get("prompt_cache_key").and_then(Value::as_str) != Some(upstream_uuid)
    {
        body.insert(
            "prompt_cache_key".to_owned(),
            Value::String(upstream_uuid.to_owned()),
        );
        changed = true;
    }

    for key in ["session_id", "thread_id", "conversation_id"] {
        if let Some(slot) = body.get_mut(key)
            && slot.as_str() != Some(upstream_uuid)
        {
            *slot = Value::String(upstream_uuid.to_owned());
            changed = true;
        }
    }
    for key in ["codexWindowId", "window_id", "x-codex-window-id"] {
        if let Some(slot) = body.get_mut(key)
            && let Some(orig) = slot.as_str()
        {
            let rewritten = rewrite_window_id(orig, upstream_uuid);
            if rewritten != orig {
                *slot = Value::String(rewritten);
                changed = true;
            }
        }
    }
    for key in ["turnMetadata", "turn_metadata", "x-codex-turn-metadata"] {
        if let Some(slot) = body.get_mut(key)
            && let Some(raw) = slot.as_str()
            && let Some(rewritten) =
                sanitize_turn_metadata_json(raw, upstream_uuid, cutover, had_cutover)
        {
            *slot = Value::String(rewritten);
            changed = true;
        }
    }

    for meta_key in ["client_metadata", "metadata"] {
        if let Some(meta) = body.get_mut(meta_key).and_then(Value::as_object_mut)
            && clean_metadata_map(meta, upstream_uuid, cutover, had_cutover)
        {
            changed = true;
        }
    }

    if had_cutover {
        for key in [
            "parentThreadId",
            "parent_thread_id",
            "x-codex-parent-thread-id",
            "forked_from_thread_id",
        ] {
            if body.remove(key).is_some() {
                changed = true;
            }
        }
    }

    if cutover {
        for key in [
            "previous_response_id",
            "conversation",
            "internal_chat_message_metadata_passthrough",
            "turnState",
            "turn_state",
            "x-codex-turn-state",
        ] {
            if body.remove(key).is_some() {
                changed = true;
            }
        }
    }

    if let Some(items) = body.get_mut("input").and_then(Value::as_array_mut) {
        if cutover {
            let before_len = items.len();
            items.retain(|item| {
                let kind = item
                    .as_object()
                    .and_then(|obj| obj.get("type"))
                    .and_then(Value::as_str);
                !matches!(
                    kind,
                    Some(
                        "reasoning"
                            | "compaction"
                            | "compaction_summary"
                            | "context_compaction"
                            | "compaction_trigger"
                            | "item_reference"
                    )
                )
            });
            if items.len() != before_len {
                changed = true;
            }
            for item in items.iter_mut() {
                let before = item.clone();
                strip_nested_opaque_fields(item);
                let _ = sanitize_git_xml_in_value(item, upstream_uuid, 0);
                if *item != before {
                    changed = true;
                }
            }
        } else {
            // Same-owner continuation: still remove any pre-cutover tainted reasoning/IDs
            // that the client re-sent in full history, and keep Desktop Git XML IDs aligned.
            if tainted.has_tainted_items() {
                let mut kept = Vec::with_capacity(items.len());
                let mut removed_any = false;
                for (idx, mut item) in items.drain(..).enumerate() {
                    let kind = item
                        .as_object()
                        .and_then(|obj| obj.get("type"))
                        .and_then(Value::as_str);
                    if kind == Some("reasoning") && reasoning_is_tainted(&item, idx, tainted) {
                        removed_any = true;
                        continue;
                    }
                    if idx < tainted.tainted_prefix_len
                        || value_matches_tainted_id(&item, tainted, 0)
                    {
                        let before = item.clone();
                        strip_nested_opaque_fields(&mut item);
                        if item != before {
                            changed = true;
                        }
                    }
                    if sanitize_git_xml_in_value(&mut item, upstream_uuid, 0) {
                        changed = true;
                    }
                    kept.push(item);
                }
                *items = kept;
                if removed_any {
                    changed = true;
                }
            } else {
                for item in items.iter_mut() {
                    if sanitize_git_xml_in_value(item, upstream_uuid, 0) {
                        changed = true;
                    }
                }
            }
        }
    }

    changed
}

/// Backwards-compatible wrapper with empty tainted history.
pub fn sanitize_responses_value(
    root: &mut Value,
    upstream_uuid: &str,
    cutover: bool,
    force_cache_key: bool,
) -> bool {
    sanitize_responses_value_with_taint(
        root,
        upstream_uuid,
        cutover,
        force_cache_key,
        &TaintedHistory::default(),
    )
}

const ALWAYS_STRIP_BYPASS_HEADERS: &[&str] = &[
    "x-codex-thread-id",
    "x-codex-session-id",
    "conversation-id",
    "conversation_id",
];

const CUTOVER_STRIP_HEADERS: &[&str] = &[
    "session_id",
    "x-codex-turn-state",
    "x-codex-parent-thread-id",
    "traceparent",
    "tracestate",
    "sentry-trace",
    "baggage",
    "x-openai-fedramp",
];

/// Sanitize headers on an `Attempt`-stage `MiddlewareRequest`, continuously aligning correlation IDs.
pub fn apply_request_header_mutations_with_state(
    request: &mut MiddlewareRequest,
    upstream_uuid: &str,
    cutover: bool,
    had_cutover: bool,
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
    let existing_window = request
        .head
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("x-codex-window-id"))
        .and_then(|h| std::str::from_utf8(&h.value).ok())
        .map(str::to_owned);
    let existing_turn_meta = request
        .head
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("x-codex-turn-metadata"))
        .and_then(|h| std::str::from_utf8(&h.value).ok())
        .map(str::to_owned);

    for &name in ALWAYS_STRIP_BYPASS_HEADERS {
        request.remove_header(name);
    }
    if cutover {
        for &name in CUTOVER_STRIP_HEADERS {
            request.remove_header(name);
        }
    } else if had_cutover {
        request.remove_header("x-codex-parent-thread-id");
    }

    if let Some(raw_meta) = existing_turn_meta {
        if let Some(sanitized) =
            sanitize_turn_metadata_json(&raw_meta, upstream_uuid, cutover, cutover || had_cutover)
        {
            request.remove_header("x-codex-turn-metadata");
            request.append_header("x-codex-turn-metadata", sanitized.into_bytes());
        } else if cutover && parse_turn_metadata_object(&raw_meta).is_none() {
            request.remove_header("x-codex-turn-metadata");
        }
    }

    if let Some(raw_win) = existing_window {
        let rewritten = rewrite_window_id(&raw_win, upstream_uuid);
        request.remove_header("x-codex-window-id");
        request.append_header("x-codex-window-id", rewritten.into_bytes());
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

/// Backwards-compatible wrapper for `apply_request_header_mutations_with_state`.
pub fn apply_request_header_mutations(
    request: &mut MiddlewareRequest,
    upstream_uuid: &str,
    cutover: bool,
    tracked_session: bool,
) {
    apply_request_header_mutations_with_state(
        request,
        upstream_uuid,
        cutover,
        cutover,
        tracked_session,
    );
}

/// Sanitize raw header list on an `Outbound`-stage HTTP or WebSocket request, continuously
/// overriding host `ClientKey`-scoped headers with the per-account/per-epoch `upstream_uuid`.
pub fn sanitize_outbound_headers_with_state(
    headers: &mut Vec<MiddlewareHeader>,
    upstream_uuid: &str,
    cutover: bool,
    had_cutover: bool,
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

    headers.retain(|h| {
        !ALWAYS_STRIP_BYPASS_HEADERS
            .iter()
            .any(|strip| h.name.eq_ignore_ascii_case(strip))
    });

    if cutover {
        headers.retain(|h| {
            !CUTOVER_STRIP_HEADERS
                .iter()
                .any(|strip| h.name.eq_ignore_ascii_case(strip))
        });
    } else if had_cutover {
        headers.retain(|h| !h.name.eq_ignore_ascii_case("x-codex-parent-thread-id"));
    }

    let mut drop_invalid_meta = false;
    for header in headers.iter_mut() {
        if header.name.eq_ignore_ascii_case("x-codex-window-id")
            && let Ok(raw) = std::str::from_utf8(&header.value)
        {
            header.value = rewrite_window_id(raw, upstream_uuid).into_bytes();
        } else if header.name.eq_ignore_ascii_case("x-codex-turn-metadata") {
            match std::str::from_utf8(&header.value) {
                Ok(raw) => {
                    if let Some(sanitized) = sanitize_turn_metadata_json(
                        raw,
                        upstream_uuid,
                        cutover,
                        cutover || had_cutover,
                    ) {
                        header.value = sanitized.into_bytes();
                    } else if cutover && parse_turn_metadata_object(raw).is_none() {
                        drop_invalid_meta = true;
                    }
                }
                Err(_) if cutover => drop_invalid_meta = true,
                Err(_) => {}
            }
        }
    }
    if drop_invalid_meta {
        headers.retain(|h| !h.name.eq_ignore_ascii_case("x-codex-turn-metadata"));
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

/// Backwards-compatible wrapper for `sanitize_outbound_headers_with_state`.
pub fn sanitize_outbound_headers(
    headers: &mut Vec<MiddlewareHeader>,
    upstream_uuid: &str,
    cutover: bool,
    tracked_session: bool,
) {
    sanitize_outbound_headers_with_state(headers, upstream_uuid, cutover, cutover, tracked_session);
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

/// Inspect and sanitize an outbound HTTP (plain or `gzip`) or WebSocket JSON payload,
/// taking pre-cutover tainted artifacts into account on same-owner continuations.
///
/// # Errors
///
/// Returns [`PluginFault`] if a declared `gzip` body is corrupt or exceeds safety bounds.
pub fn rewrite_outbound_body_with_taint(
    body: &[u8],
    headers: &mut [MiddlewareHeader],
    upstream_uuid: &str,
    cutover: bool,
    force_cache_key: bool,
    tainted: &TaintedHistory,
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
    if !sanitize_responses_value_with_taint(
        &mut json,
        upstream_uuid,
        cutover,
        force_cache_key,
        tainted,
    ) {
        return Ok(None);
    }

    let serialized = serde_json::to_vec(&json)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to serialize outbound JSON"))?;
    let encoded = if gzip {
        gzip_encode(&serialized)?
    } else {
        serialized
    };

    for header in headers.iter_mut() {
        if header.name.eq_ignore_ascii_case("content-length") {
            header.value = encoded.len().to_string().into_bytes();
        }
    }
    Ok(Some(encoded))
}

/// Backwards-compatible wrapper for `rewrite_outbound_body_with_taint`.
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
    rewrite_outbound_body_with_taint(
        body,
        headers,
        upstream_uuid,
        cutover,
        force_cache_key,
        &TaintedHistory::default(),
    )
}

/// Legacy read-only helper alias preserved for unit tests checking strict unowned portability.
///
/// # Errors
///
/// Returns [`HistoryError`] if the payload is not self-contained.
pub fn inspect_unowned_input(body: &Value) -> Result<(), HistoryError> {
    check_portability(body)
}
