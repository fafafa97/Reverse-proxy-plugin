//! HTTP compact-endpoint guard and standardized HTTP 409 conflict builders.

use gateway_plugin_sdk::{
    PluginFault,
    call::{
        middleware::{
            MiddlewareBodyFrame, MiddlewareBodyFraming, MiddlewareHeader, MiddlewareTransport,
        },
        policy::{RetryDecision, RetryDecisionRequest},
    },
    client::{
        HttpBody, HttpCall, HttpResponse, MiddlewareBody, MiddlewareResponse, RequestCall,
        TypedCall, TypedReply,
    },
};
use serde_json::{Value, json};

use crate::config::CompactPolicy;

const COMPACT_ERROR_MESSAGE: &str = "Standalone /responses/compact is disabled by cpr.session-isolator to prevent cross-account encrypted state leakage; send full conversation input instead.";
const COMPACT_ERROR: &[u8] = br#"{"error":{"message":"Standalone /responses/compact is disabled by cpr.session-isolator to prevent cross-account encrypted state leakage; send full conversation input instead.","type":"conflict_error","code":"compact_endpoint_isolated"}}"#;

/// Match origin-form or absolute-form `/responses/compact` and `/v1/responses/compact` URIs.
#[must_use]
pub fn is_compact_uri(uri: &str) -> bool {
    let target = uri.split('?').next().unwrap_or_default();
    let path = if let Some((scheme, rest)) = target.split_once("://")
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    {
        rest.find('/').map_or("/", |index| &rest[index..])
    } else {
        target
    };
    matches!(
        path.trim_end_matches('/'),
        "/responses/compact" | "/v1/responses/compact"
    )
}

/// Block standalone `/responses/compact` at the HTTP stage when configured to reject.
///
/// # Errors
///
/// Propagates downstream HTTP middleware errors on forwarded non-compact requests.
pub async fn compact_guard_with_policy(
    mut call: HttpCall,
    policy: CompactPolicy,
    trust_client_key_isolation: bool,
) -> Result<HttpResponse, PluginFault> {
    if !is_compact_uri(&call.request.uri)
        || (policy == CompactPolicy::AllowSameOwner && trust_client_key_isolation)
    {
        return call.next.run(call.request).await;
    }
    let _ = call.request.body.close().await;
    let mut response = HttpResponse::new(409, HttpBody::from_bytes(COMPACT_ERROR.to_vec()));
    response.version = call.request.version;
    response.headers.push(MiddlewareHeader {
        name: "content-type".into(),
        value: b"application/json".to_vec(),
    });
    Ok(response)
}

/// Default strict compact guard (`CompactPolicy::Reject`).
///
/// # Errors
///
/// Propagates downstream HTTP middleware errors on forwarded non-compact requests.
pub async fn compact_guard(call: HttpCall) -> Result<HttpResponse, PluginFault> {
    compact_guard_with_policy(call, CompactPolicy::Reject, true).await
}

/// Select the wire framing required by `codex-proxy-rs` host (`framing_for_response`)
/// for direct non-2xx responses: WebSocket expects `JsonDocument`, while HTTP and internal
/// transports strictly require `RawBytes` (preserving our `content-type: application/json`).
#[must_use]
pub const fn error_response_framing(transport: MiddlewareTransport) -> MiddlewareBodyFraming {
    match transport {
        MiddlewareTransport::WebSocket => MiddlewareBodyFraming::JsonDocument,
        MiddlewareTransport::HttpJson
        | MiddlewareTransport::HttpSse
        | MiddlewareTransport::Internal => MiddlewareBodyFraming::RawBytes,
    }
}

fn direct_conflict(
    protocol: String,
    transport: MiddlewareTransport,
    code: &str,
    reason: &str,
    message: &str,
) -> MiddlewareResponse {
    let error = json!({
        "error": {
            "type": "conflict_error",
            "code": code,
            "message": message,
            "param": reason,
        }
    });
    MiddlewareResponse::direct(
        protocol,
        409,
        vec![MiddlewareHeader {
            name: "content-type".into(),
            value: b"application/json".to_vec(),
        }],
        MiddlewareBody::from_frames(
            error_response_framing(transport),
            vec![MiddlewareBodyFrame::new(
                error.to_string().into_bytes(),
                true,
            )],
        ),
    )
}

/// Build a direct HTTP 409 Conflict `MiddlewareResponse` without calling downstream `next`.
#[must_use]
pub fn conflict_response(
    protocol: String,
    transport: MiddlewareTransport,
    reason: &str,
    message: &str,
) -> MiddlewareResponse {
    direct_conflict(
        protocol,
        transport,
        "history_required_for_account_switch",
        reason,
        message,
    )
}

/// Build a direct HTTP 409 Conflict `MiddlewareResponse` for unregistered foreign sessions,
/// embedding a non-secret machine diagnostic `reason` in `error.param` while keeping the
/// configured user-facing `message` verbatim.
#[must_use]
pub fn foreign_session_response_with_reason(
    protocol: String,
    transport: MiddlewareTransport,
    reason: &str,
    message: &str,
) -> MiddlewareResponse {
    direct_conflict(
        protocol,
        transport,
        "foreign_session_rejected",
        reason,
        message,
    )
}

/// Build a direct HTTP 409 Conflict `MiddlewareResponse` for unregistered foreign sessions.
#[must_use]
pub fn foreign_session_response(
    protocol: String,
    transport: MiddlewareTransport,
    message: &str,
) -> MiddlewareResponse {
    foreign_session_response_with_reason(
        protocol,
        transport,
        "foreign_session_not_registered",
        message,
    )
}

/// Build a direct HTTP 409 Conflict `MiddlewareResponse` for semantic compaction requests
/// (`compaction_trigger` or `turn_metadata.request_kind == "compaction"`).
#[must_use]
pub fn compact_conflict_response(
    protocol: String,
    transport: MiddlewareTransport,
) -> MiddlewareResponse {
    direct_conflict(
        protocol,
        transport,
        "compact_endpoint_isolated",
        "compaction_requires_owner",
        COMPACT_ERROR_MESSAGE,
    )
}

/// Strict conservative retry helper that always stops retries.
///
/// # Errors
///
/// Never fails.
pub async fn stop_unverified_retry(
    _: TypedCall<RetryDecisionRequest>,
) -> Result<TypedReply<RetryDecision>, PluginFault> {
    Ok(TypedReply::new(RetryDecision::Stop))
}

/// Explicit rejection helper when session ownership cannot be verified.
#[must_use]
pub fn reject_unverified_attempt(call: RequestCall) -> MiddlewareResponse {
    let head = &call.request.head;
    let reason = if head.protocol != "openai" || head.body_omitted {
        "owner_confirmation_required"
    } else if call.request.body.len() > 16 * 1024 * 1024 {
        "history_too_large"
    } else {
        match serde_json::from_slice::<Value>(&call.request.body) {
            Err(_) => "invalid_history_json",
            Ok(value) => crate::history::check_portability(&value)
                .err()
                .map_or("owner_confirmation_required", |error| error.code()),
        }
    };
    let transport = call.request.head.transport;
    conflict_response(
        call.request.head.protocol,
        transport,
        reason,
        "Session ownership could not be verified; request not forwarded.",
    )
}
