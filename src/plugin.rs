//! Production `ComposedPlugin` wiring all 4 declared capabilities (`middleware` v6,
//! `retry_policy` v2, `observer` v2, and `maintenance` v1).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use gateway_plugin_sdk::{
    CallContext, ErrorCode, Handshake, PluginFault, SendState, Stage,
    call::{
        observation::Event,
        policy::{RetryAction, RetryDecision, RetryDecisionRequest},
    },
    client::{
        AuthorError, CallFuture, ComposedPlugin, Empty, MiddlewareCall, MiddlewareResult,
        OutboundCall, OutboundRequest, PluginBuilder, PluginCall, PluginHandler, RequestCall,
        TypedCall, TypedReply, methods,
    },
};
use serde_json::Value;

use crate::{
    AUTHOR_MANIFEST,
    config::{Mode, PluginConfig},
    guards::{compact_guard_with_policy, conflict_response},
    history::{
        apply_request_header_mutations, check_portability, rewrite_outbound_body,
        sanitize_outbound_headers, sanitize_responses_value,
    },
    ledger::{AttemptOutcome, SessionLedger, extract_raw_session_key, now_unix_ms},
};

const MAX_ACTIVE_REQUESTS: usize = 4_096;
const ACTIVE_REQUEST_TTL_MS: u64 = 900_000;

#[derive(Debug, Clone)]
struct AttemptDecision {
    attempt_index: u32,
    account_id: String,
    upstream_uuid: String,
    cutover: bool,
    tracked_session: bool,
}

#[derive(Debug, Clone)]
struct ActiveRequest {
    client_key_id: String,
    raw_session_key: Option<String>,
    portable: Result<(), &'static str>,
    tracked_bucket_session: Option<(String, String)>,
    last_attempt: Option<AttemptDecision>,
    created_at_ms: u64,
}

#[derive(Default)]
struct ActiveTable {
    entries: Mutex<HashMap<String, ActiveRequest>>,
}

impl ActiveTable {
    fn upsert_request(&self, request_id: String, entry: ActiveRequest, now_ms: u64) {
        let Ok(mut map) = self.entries.lock() else {
            return;
        };
        if map.len() >= MAX_ACTIVE_REQUESTS {
            map.retain(|_, v| now_ms.saturating_sub(v.created_at_ms) <= ACTIVE_REQUEST_TTL_MS);
            if map.len() >= MAX_ACTIVE_REQUESTS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.created_at_ms)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(request_id, entry);
    }

    fn get(&self, request_id: &str) -> Option<ActiveRequest> {
        self.entries.lock().ok()?.get(request_id).cloned()
    }

    fn record_attempt(
        &self,
        request_id: &str,
        tracked: Option<(String, String)>,
        decision: AttemptDecision,
    ) {
        if let Ok(mut map) = self.entries.lock()
            && let Some(entry) = map.get_mut(request_id)
        {
            if tracked.is_some() {
                entry.tracked_bucket_session = tracked;
            }
            entry.last_attempt = Some(decision);
        }
    }

    fn take(&self, request_id: &str) -> Option<ActiveRequest> {
        self.entries.lock().ok()?.remove(request_id)
    }

    fn clear(&self) {
        if let Ok(mut map) = self.entries.lock() {
            map.clear();
        }
    }
}

struct RuntimeState {
    config: PluginConfig,
    ledger: SessionLedger,
    active: ActiveTable,
}

impl RuntimeState {
    fn new(config: PluginConfig) -> Self {
        Self {
            config,
            ledger: SessionLedger::default(),
            active: ActiveTable::default(),
        }
    }

    fn inspect_responses_bytes(bytes: &[u8]) -> (Option<Value>, Result<(), &'static str>) {
        if bytes.is_empty() {
            return (None, Err("full_input_required"));
        }
        match serde_json::from_slice::<Value>(bytes) {
            Err(_) => (None, Err("invalid_history_json")),
            Ok(val) => {
                let port = check_portability(&val).map_err(|e| e.code());
                (Some(val), port)
            }
        }
    }

    async fn handle_request_stage(
        &self,
        call: RequestCall,
    ) -> Result<MiddlewareResult, PluginFault> {
        let now_ms = now_unix_ms()?;
        let head = &call.request.head;
        let ingress_headers = call
            .context
            .request
            .as_ref()
            .map_or(head.headers.as_slice(), |r| r.headers.as_slice());

        let (parsed_json, portable) = if head.protocol == "openai" && !head.body_omitted {
            Self::inspect_responses_bytes(&call.request.body)
        } else if head.protocol == "chat_completions" {
            // Chat Completions is stateless messages[] converted to Responses before Outbound.
            (None, Ok(()))
        } else {
            (None, Err("unsupported_protocol"))
        };

        let raw_session_key = extract_raw_session_key(ingress_headers, parsed_json.as_ref())
            .or_else(|| extract_raw_session_key(&head.headers, parsed_json.as_ref()));

        self.active.upsert_request(
            head.request_id.clone(),
            ActiveRequest {
                client_key_id: head.client_key_id.clone(),
                raw_session_key,
                portable,
                tracked_bucket_session: None,
                last_attempt: None,
                created_at_ms: now_ms,
            },
            now_ms,
        );

        call.next
            .run(call.request)
            .await
            .map(MiddlewareResult::Request)
    }

    async fn handle_attempt_stage(
        &self,
        mut call: RequestCall,
    ) -> Result<MiddlewareResult, PluginFault> {
        let now_ms = now_unix_ms()?;
        let request_id = call.request.head.request_id.clone();
        let attempt_index = call.request.head.attempt_index.unwrap_or(1);
        let Some(account_id) = call.request.head.account_id.clone() else {
            return Err(PluginFault::new(
                ErrorCode::InvalidInput,
                "attempt stage requires selected account_id",
            ));
        };

        let protocol = call.request.head.protocol.clone();
        if protocol != "openai" && protocol != "chat_completions" {
            return call
                .next
                .run(call.request)
                .await
                .map(MiddlewareResult::Request);
        }

        let (mut parsed_json, live_portable) =
            if protocol == "openai" && !call.request.head.body_omitted {
                Self::inspect_responses_bytes(&call.request.body)
            } else {
                (None, Ok(()))
            };

        let ingress_headers = call
            .context
            .request
            .as_ref()
            .map_or(call.request.head.headers.as_slice(), |r| {
                r.headers.as_slice()
            });

        let active = self.active.get(&request_id).unwrap_or_else(|| {
            let raw =
                extract_raw_session_key(ingress_headers, parsed_json.as_ref()).or_else(|| {
                    extract_raw_session_key(&call.request.head.headers, parsed_json.as_ref())
                });
            let entry = ActiveRequest {
                client_key_id: call.request.head.client_key_id.clone(),
                raw_session_key: raw,
                portable: live_portable,
                tracked_bucket_session: None,
                last_attempt: None,
                created_at_ms: now_ms,
            };
            self.active
                .upsert_request(request_id.clone(), entry.clone(), now_ms);
            entry
        });

        let portability = if protocol == "openai" {
            live_portable
        } else {
            active.portable
        };

        let owner = self
            .ledger
            .resolve_owner(
                &call.host,
                &account_id,
                call.context.credential_revision,
                &self.config,
                now_ms,
            )
            .await;

        let outcome = self
            .ledger
            .prepare_attempt(
                &call.host,
                &self.config,
                &request_id,
                attempt_index,
                &active.client_key_id,
                active.raw_session_key.as_deref(),
                portability,
                owner,
                now_ms,
            )
            .await?;

        let (upstream_uuid, cutover, tracked) = match outcome {
            AttemptOutcome::Reject { reason } => {
                return Ok(conflict_response(
                    protocol,
                    reason,
                    "Conversation cannot be safely isolated onto the target upstream account without full portable history; resend complete input without previous_response_id.",
                )
                .into());
            }
            AttemptOutcome::Proceed {
                upstream_uuid,
                cutover,
                tracked,
                ..
            } => (upstream_uuid, cutover, tracked),
        };

        let tracked_session = tracked.is_some();
        apply_request_header_mutations(&mut call.request, &upstream_uuid, cutover, tracked_session);

        if protocol == "openai"
            && let Some(json_body) = parsed_json.as_mut()
            && sanitize_responses_value(json_body, &upstream_uuid, cutover, tracked_session)
        {
            let encoded = serde_json::to_vec(json_body).map_err(|_| {
                PluginFault::new(ErrorCode::Fault, "failed to encode sanitized request JSON")
            })?;
            call.request.replace_body(encoded);
        }

        self.active.record_attempt(
            &request_id,
            tracked.clone(),
            AttemptDecision {
                attempt_index,
                account_id,
                upstream_uuid,
                cutover,
                tracked_session,
            },
        );

        match call.next.run(call.request).await {
            Ok(resp) => Ok(MiddlewareResult::Request(resp)),
            Err(fault) => {
                if fault.send_state == SendState::NotSent
                    && let Some((bucket_key, session_key)) = tracked
                {
                    self.ledger
                        .rollback_not_sent(
                            &call.host,
                            &bucket_key,
                            &session_key,
                            &request_id,
                            attempt_index,
                            now_ms,
                        )
                        .await;
                }
                Err(fault)
            }
        }
    }

    async fn handle_outbound_stage(
        &self,
        call: OutboundCall,
    ) -> Result<OutboundRequest, PluginFault> {
        let now_ms = now_unix_ms()?;
        let meta = &call.metadata;

        let decision = if let Some(active) = self.active.get(&meta.request_id)
            && let Some(prev) = active.last_attempt
            && prev.attempt_index == meta.attempt_index
            && prev.account_id == meta.account_id
        {
            prev
        } else {
            // Fallback when Outbound is invoked directly or after Chat->Responses conversion
            // without a matching Attempt decision record.
            let (_, port) = Self::inspect_responses_bytes(&call.request.body);
            let ingress_headers = call
                .context
                .request
                .as_ref()
                .map_or(call.request.head.headers.as_slice(), |r| {
                    r.headers.as_slice()
                });
            let raw_key = extract_raw_session_key(ingress_headers, None);
            let owner = self
                .ledger
                .resolve_owner(
                    &call.host,
                    &meta.account_id,
                    call.context.credential_revision,
                    &self.config,
                    now_ms,
                )
                .await;
            let outcome = self
                .ledger
                .prepare_attempt(
                    &call.host,
                    &self.config,
                    &meta.request_id,
                    meta.attempt_index,
                    &meta.client_key_id,
                    raw_key.as_deref(),
                    port,
                    owner,
                    now_ms,
                )
                .await?;
            match outcome {
                AttemptOutcome::Reject { reason } => {
                    return Err(PluginFault {
                        code: ErrorCode::Rejected,
                        message: format!("outbound request rejected by session isolator: {reason}"),
                        send_state: SendState::NotSent,
                        http_status: Some(409),
                        details: None,
                    });
                }
                AttemptOutcome::Proceed {
                    upstream_uuid,
                    cutover,
                    tracked,
                    ..
                } => {
                    let tracked_session = tracked.is_some();
                    let dec = AttemptDecision {
                        attempt_index: meta.attempt_index,
                        account_id: meta.account_id.clone(),
                        upstream_uuid,
                        cutover,
                        tracked_session,
                    };
                    if self.active.get(&meta.request_id).is_none() {
                        self.active.upsert_request(
                            meta.request_id.clone(),
                            ActiveRequest {
                                client_key_id: meta.client_key_id.clone(),
                                raw_session_key: raw_key,
                                portable: port,
                                tracked_bucket_session: tracked,
                                last_attempt: Some(dec.clone()),
                                created_at_ms: now_ms,
                            },
                            now_ms,
                        );
                    } else {
                        self.active
                            .record_attempt(&meta.request_id, tracked, dec.clone());
                    }
                    dec
                }
            }
        };

        let mut request = call.request;
        sanitize_outbound_headers(
            &mut request.head.headers,
            &decision.upstream_uuid,
            decision.cutover,
            decision.tracked_session,
        );
        if let Some(rewritten) = rewrite_outbound_body(
            &request.body,
            &mut request.head.headers,
            &decision.upstream_uuid,
            decision.cutover,
            decision.tracked_session,
        )? {
            request.body = rewritten;
        }

        call.next.run(request).await
    }

    fn handle_retry(&self, req: &RetryDecisionRequest) -> RetryDecision {
        if req.send_state != SendState::NotSent
            || !req.allowed_actions.contains(&RetryAction::Retry)
        {
            return RetryDecision::Stop;
        }
        if matches!(req.upstream_status, Some(401 | 403 | 429)) {
            return RetryDecision::Stop;
        }
        let kind_lower = req.error_kind.to_ascii_lowercase();
        if kind_lower.contains("rate")
            || kind_lower.contains("quota")
            || kind_lower.contains("auth")
        {
            return RetryDecision::Stop;
        }
        if self.config.mode() == Mode::CarpoolSingle {
            return RetryDecision::Stop;
        }
        if let Some(active) = self.active.get(&req.request_id)
            && active.portable.is_err()
        {
            return RetryDecision::Stop;
        }
        RetryDecision::Delegate
    }

    async fn handle_observe(
        &self,
        call: TypedCall<Event>,
    ) -> Result<TypedReply<Empty>, PluginFault> {
        if let Event::RequestCompleted(done) = &call.request
            && let Some(active) = self.active.take(&done.request_id)
            && let Some((bucket_key, session_key)) = active.tracked_bucket_session
        {
            self.ledger
                .complete_request(
                    &call.host,
                    &self.config,
                    &bucket_key,
                    &session_key,
                    done.as_ref(),
                )
                .await?;
        }
        Ok(TypedReply::new(Empty {}))
    }
}

/// Complete `PluginHandler` wrapping `ComposedPlugin` with non-blocking cancellation cleanup.
pub struct SessionIsolator {
    inner: ComposedPlugin,
    state: Arc<RuntimeState>,
}

impl SessionIsolator {
    /// Build a production `SessionIsolator` from handshake configuration and `plugin.json`.
    ///
    /// # Errors
    ///
    /// Fails if `handshake.configuration` violates `configurationSchema` or `plugin.json` is invalid.
    pub fn from_handshake(handshake: &Handshake) -> Result<Self, PluginFault> {
        let config = PluginConfig::parse(&handshake.configuration)
            .map_err(|msg| PluginFault::new(ErrorCode::InvalidInput, msg))?;
        Self::new(config).map_err(|err| PluginFault::new(ErrorCode::Fault, err.to_string()))
    }

    /// Build a `SessionIsolator` with an explicit validated [`PluginConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthorError`] only if the embedded author manifest is inconsistent.
    pub fn new(config: PluginConfig) -> Result<Self, AuthorError> {
        let state = Arc::new(RuntimeState::new(config));

        let mw_state = Arc::clone(&state);
        let retry_state = Arc::clone(&state);
        let obs_state = Arc::clone(&state);
        let gc_state = Arc::clone(&state);

        let inner = PluginBuilder::from_json(AUTHOR_MANIFEST)?
            .middleware(move |call: MiddlewareCall| {
                let st = Arc::clone(&mw_state);
                async move {
                    match call {
                        MiddlewareCall::Http(http) => compact_guard_with_policy(
                            *http,
                            st.config.compact_policy(),
                            st.config.trust_client_key_isolation(),
                        )
                        .await
                        .map(MiddlewareResult::Http),
                        MiddlewareCall::Request(req) => match req.context.stage {
                            Stage::Request => st.handle_request_stage(*req).await,
                            Stage::Attempt => st.handle_attempt_stage(*req).await,
                            _ => req
                                .next
                                .run(req.request)
                                .await
                                .map(MiddlewareResult::Request),
                        },
                        MiddlewareCall::Outbound(out) => st
                            .handle_outbound_stage(*out)
                            .await
                            .map(MiddlewareResult::Outbound),
                        other => other.forward().await,
                    }
                }
            })?
            .on(
                methods::RETRY_DECISION,
                move |call: TypedCall<RetryDecisionRequest>| {
                    let st = Arc::clone(&retry_state);
                    async move { Ok(TypedReply::new(st.handle_retry(&call.request))) }
                },
            )?
            .on(methods::OBSERVE, move |call: TypedCall<Event>| {
                let st = Arc::clone(&obs_state);
                async move { st.handle_observe(call).await }
            })?
            .on(methods::RECONCILE, move |call: TypedCall<Empty>| {
                let st = Arc::clone(&gc_state);
                async move { st.ledger.reconcile(call, &st.config).await }
            })?
            .build()?;

        Ok(Self { inner, state })
    }
}

impl PluginHandler for SessionIsolator {
    fn call(&self, call: PluginCall) -> CallFuture<'_> {
        self.inner.call(call)
    }

    fn cancel(&self, context: &CallContext) {
        if matches!(context.stage, Stage::Request | Stage::Http)
            && let Some(req_id) = &context.request_id
        {
            let _ = self.state.active.take(req_id);
        }
        self.inner.cancel(context);
    }

    fn quiesce(&self) {
        self.inner.quiesce();
    }

    fn shutdown(&self) {
        self.state.active.clear();
        self.inner.shutdown();
    }
}
