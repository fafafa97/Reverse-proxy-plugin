//! End-to-end production tests driving `SessionIsolator` (all 4 capabilities) and the
//! compiled `session-isolator` binary process over real SDK frames.

use std::{collections::HashMap, io::Write as _, process::Stdio, time::Duration};

use cpr_session_isolator::{AUTHOR_MANIFEST, SessionIsolator};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use gateway_plugin_sdk::{
    CallContext, ErrorCode, Frame, Handshake, Manifest, Message, PROTOCOL_VERSION, PluginFault,
    RequestContext, SendState, Stage,
    call::{
        host::{AUTH_GET_RUNTIME, STATE_GET, STATE_PUT},
        middleware::{HANDLE_METHOD, MiddlewareBodyFrame, MiddlewareHeader, NEXT_METHOD},
        observation::{Event, RequestCompleted, RequestOutcome, RequestTerminal, RequestUsage},
        registration::Registration,
    },
    client::{PluginSession, SessionConfig, read_frame, write_frame},
};
use serde_json::{Value, json};
use std::io::Read as _;
use tokio::{io::DuplexStream, process::Command, task::JoinHandle, time::timeout};

struct HostHarness {
    io: DuplexStream,
    task: JoinHandle<()>,
    store: HashMap<String, (u64, Value)>,
    runtime_revs: HashMap<String, (u64, String)>,
}

impl HostHarness {
    async fn start(configuration: Value) -> Self {
        let manifest = Manifest::from_author_slice(AUTHOR_MANIFEST).unwrap();
        let (mut io, plugin_io) = tokio::io::duplex(262_144);
        let task = tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(plugin_io);
            let session = PluginSession::accept(reader, writer, SessionConfig::default())
                .await
                .unwrap();
            let handler = SessionIsolator::from_handshake(session.handshake()).unwrap();
            session.run(handler).await.unwrap();
        });
        let handshake = Handshake {
            protocol_version: PROTOCOL_VERSION,
            artifact_sha256: "b".repeat(64),
            plugin_id: "cpr.session-isolator".into(),
            instance_id: "prod-test".into(),
            generation: 1,
            incarnation: "boot-1".into(),
            configuration,
            contributes: manifest.contributes,
        };
        write_frame(&mut io, &Frame::control(Message::Hello { handshake }))
            .await
            .unwrap();
        let ready = timeout(Duration::from_secs(5), read_frame(&mut io))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ready.message,
            Message::Ready {
                protocol_version: PROTOCOL_VERSION,
                ..
            }
        ));
        Self {
            io,
            task,
            store: HashMap::new(),
            runtime_revs: HashMap::from([
                ("acct-a".into(), (1, "org-alpha".into())),
                ("acct-b".into(), (1, "org-beta".into())),
                ("acct-shared".into(), (1, "org-carpool-1".into())),
            ]),
        }
    }

    async fn send(&mut self, frame: Frame) {
        write_frame(&mut self.io, &frame).await.unwrap();
    }

    async fn recv(&mut self) -> Frame {
        timeout(Duration::from_secs(5), async {
            loop {
                let f = read_frame(&mut self.io).await.unwrap();
                match f.message {
                    Message::Suspend { .. } | Message::CallbackConsumed { .. } => {}
                    Message::Resume { id, epoch } => {
                        write_frame(
                            &mut self.io,
                            &Frame::control(Message::Resumed { id, epoch }),
                        )
                        .await
                        .unwrap();
                    }
                    _ => return f,
                }
            }
        })
        .await
        .expect("RPC frame timeout")
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_stage(
        &mut self,
        call_id: u64,
        stage: Stage,
        method: &str,
        request_id: Option<&str>,
        account_id: Option<&str>,
        ingress_session: Option<&str>,
        params: Value,
        payload: Vec<u8>,
    ) {
        let request = ingress_session.map(|sid| {
            std::sync::Arc::new(RequestContext {
                method: "POST".into(),
                uri: "/v1/responses".into(),
                http_version: "HTTP/1.1".into(),
                headers: vec![
                    MiddlewareHeader {
                        name: "session-id".into(),
                        value: sid.as_bytes().to_vec(),
                    },
                    MiddlewareHeader {
                        name: "thread-id".into(),
                        value: sid.as_bytes().to_vec(),
                    },
                    MiddlewareHeader {
                        name: "x-codex-turn-state".into(),
                        value: b"turn_sig_prev".to_vec(),
                    },
                    MiddlewareHeader {
                        name: "traceparent".into(),
                        value: b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_vec(),
                    },
                ],
                peer_addr: None,
                client_ip: None,
            })
        });
        let context = CallContext {
            request,
            call_id,
            instance_id: "prod-test".into(),
            generation: 1,
            incarnation: "boot-1".into(),
            stage,
            timeout_ms: if matches!(stage, Stage::Retry | Stage::Observation) {
                1500
            } else {
                5000
            },
            resource_stream: false,
            resource_scope_id: format!("scope-{call_id}"),
            request_id: request_id.map(str::to_owned),
            attempt_id: account_id.map(|_| format!("{}:1", request_id.unwrap_or("req"))),
            account_id: account_id.map(str::to_owned),
            credential_revision: None,
        };
        self.send(Frame {
            message: Message::Call {
                id: call_id,
                method: method.into(),
                context,
                params,
            },
            payload,
        })
        .await;
        if matches!(stage, Stage::Http | Stage::Request | Stage::Attempt) {
            self.send(Frame::control(Message::Credit {
                id: call_id,
                bytes: 65_536,
                frames: 16,
            }))
            .await;
        }
    }

    /// Service all state/auth callbacks until either `middleware.next` or final `Result` arrives.
    async fn drive_until_next_or_result(&mut self) -> Frame {
        loop {
            let f = self.recv().await;
            match &f.message {
                Message::Callback {
                    id, method, params, ..
                } if method == STATE_GET => {
                    let key = params["key"].as_str().unwrap().to_owned();
                    let record = self.store.get(&key).map(|(ver, val)| {
                        json!({
                            "version": ver,
                            "schema_version": 1,
                            "value": val,
                        })
                    });
                    self.send(Frame::control(Message::Result {
                        id: *id,
                        result: json!({ "record": record }),
                    }))
                    .await;
                }
                Message::Callback {
                    id, method, params, ..
                } if method == STATE_PUT => {
                    let key = params["key"].as_str().unwrap().to_owned();
                    let expected = params["expected_version"].as_u64();
                    let current = self.store.get(&key).map(|(v, _)| *v);
                    if current != expected {
                        self.send(Frame::control(Message::Error {
                            id: *id,
                            error: PluginFault::new(ErrorCode::Conflict, "version conflict"),
                        }))
                        .await;
                    } else {
                        let next_ver = current.unwrap_or(0) + 1;
                        self.store.insert(key, (next_ver, params["value"].clone()));
                        self.send(Frame::control(Message::Result {
                            id: *id,
                            result: json!({ "version": next_ver }),
                        }))
                        .await;
                    }
                }
                Message::Callback { id, method, .. } if method == AUTH_GET_RUNTIME => {
                    let req: Value = serde_json::from_slice(&f.payload).unwrap();
                    let acct = req["account_id"].as_str().unwrap();
                    let (rev, org) = self
                        .runtime_revs
                        .get(acct)
                        .cloned()
                        .unwrap_or((1, "org-default".into()));
                    let rt = json!({
                        "account_id": acct,
                        "provider_id": "openai",
                        "credential_revision": rev,
                        "name": acct,
                        "email": null,
                        "upstream_user_id": format!("user-{org}"),
                        "upstream_account_id": org,
                        "plan_type": "pro",
                        "authentication_kind": "oauth",
                        "enabled": true,
                        "credential_state": "ready",
                        "has_refresh_token": true,
                        "access_token_expires_at_ms": null,
                        "next_refresh_at_ms": null
                    });
                    self.send(Frame {
                        message: Message::Result {
                            id: *id,
                            result: json!({}),
                        },
                        payload: serde_json::to_vec(&rt).unwrap(),
                    })
                    .await;
                }
                _ => return f,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_turn(
        &mut self,
        base_id: u64,
        request_id: &str,
        client_key: &str,
        client_session: &str,
        account_id: &str,
        body: Value,
        gzip_outbound: bool,
    ) -> (Value, Vec<MiddlewareHeader>) {
        let raw_bytes = serde_json::to_vec(&body).unwrap();
        let req_headers = json!([
            {"name": "session-id", "value": client_session.as_bytes()},
            {"name": "thread-id", "value": client_session.as_bytes()},
            {"name": "x-codex-turn-state", "value": b"turn_sig_prev"},
            {"name": "traceparent", "value": b"00-trace"}
        ]);

        // 1. Stage::Request
        let req_call_id = base_id;
        self.call_stage(
            req_call_id,
            Stage::Request,
            HANDLE_METHOD,
            Some(request_id),
            None,
            Some(client_session),
            json!({
                "settings_sources": null,
                "request_id": request_id,
                "client_key_id": client_key,
                "account_group_ids": [],
                "mount": "request",
                "attempt_index": null,
                "operation": "generate",
                "protocol": "openai",
                "endpoint": "/v1/responses",
                "transport": "http_sse",
                "account_id": null,
                "headers": req_headers
            }),
            raw_bytes.clone(),
        )
        .await;
        let next_req = self.drive_until_next_or_result().await;
        let Message::Callback {
            id: req_next_id,
            method,
            ..
        } = next_req.message
        else {
            panic!("expected request next callback");
        };
        assert_eq!(method, NEXT_METHOD);

        // 2. Stage::Attempt (nested inside Request next)
        let att_call_id = base_id + 2;
        self.call_stage(
            att_call_id,
            Stage::Attempt,
            HANDLE_METHOD,
            Some(request_id),
            Some(account_id),
            Some(client_session),
            json!({
                "settings_sources": null,
                "request_id": request_id,
                "client_key_id": client_key,
                "account_group_ids": [],
                "mount": "attempt",
                "attempt_index": 1,
                "operation": "generate",
                "protocol": "openai",
                "endpoint": "/v1/responses",
                "transport": "http_sse",
                "account_id": account_id,
                "headers": req_headers
            }),
            raw_bytes,
        )
        .await;
        let next_att = self.drive_until_next_or_result().await;
        let Message::Callback {
            id: att_next_id,
            method: att_method,
            params: att_params,
            ..
        } = &next_att.message
        else {
            panic!("expected attempt next callback, got {next_att:?}");
        };
        assert_eq!(att_method, NEXT_METHOD);
        let attempt_body = if next_att.payload.is_empty() {
            serde_json::to_vec(&body).unwrap()
        } else {
            next_att.payload.clone()
        };
        let _ = att_params;

        // 3. Stage::Outbound (nested inside Attempt next)
        let out_call_id = base_id + 4;
        let (out_payload, mut out_headers) = if gzip_outbound {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&attempt_body).unwrap();
            let gz = enc.finish().unwrap();
            (
                gz,
                vec![
                    json!({"name": "content-encoding", "value": b"gzip"}),
                    json!({"name": "session-id", "value": client_session.as_bytes()}),
                    json!({"name": "x-codex-turn-state", "value": b"turn_sig_prev"}),
                    json!({"name": "traceparent", "value": b"00-trace"}),
                ],
            )
        } else {
            (
                attempt_body,
                vec![
                    json!({"name": "session-id", "value": client_session.as_bytes()}),
                    json!({"name": "x-codex-turn-state", "value": b"turn_sig_prev"}),
                ],
            )
        };
        let _ = &mut out_headers;
        self.call_stage(
            out_call_id,
            Stage::Outbound,
            HANDLE_METHOD,
            Some(request_id),
            Some(account_id),
            Some(client_session),
            json!({
                "request": {
                    "target": { "kind": "http", "method": "POST", "uri": "https://api.openai.com/v1/responses" },
                    "headers": out_headers
                },
                "metadata": {
                    "request_id": request_id,
                    "client_key_id": client_key,
                    "account_group_ids": [],
                    "provider": "openai",
                    "model": "gpt-5-codex",
                    "account_id": account_id,
                    "attempt_index": 1
                }
            }),
            out_payload,
        )
        .await;
        let next_out = self.drive_until_next_or_result().await;
        let Message::Callback {
            id: out_next_id,
            params: out_next_params,
            ..
        } = &next_out.message
        else {
            panic!("expected outbound next");
        };
        let wire_headers: Vec<MiddlewareHeader> =
            serde_json::from_value(out_next_params["headers"].clone()).unwrap();
        let wire_body: Value = if gzip_outbound {
            let mut dec = GzDecoder::new(next_out.payload.as_slice());
            let mut plain = Vec::new();
            dec.read_to_end(&mut plain).unwrap();
            serde_json::from_slice(&plain).unwrap()
        } else {
            serde_json::from_slice(&next_out.payload).unwrap()
        };

        // Complete Outbound -> Attempt -> Request
        self.send(Frame {
            message: Message::Result {
                id: *out_next_id,
                result: out_next_params.clone(),
            },
            payload: next_out.payload.clone(),
        })
        .await;
        let out_res = self.recv().await;
        assert!(matches!(out_res.message, Message::Result { id, .. } if id == out_call_id));

        let empty_mw_resp = json!({
            "response": "resp-handle",
            "protocol": "openai",
            "status": 200,
            "headers": []
        });
        self.send(Frame::control(Message::Result {
            id: *att_next_id,
            result: empty_mw_resp.clone(),
        }))
        .await;
        assert!(
            matches!(self.recv().await.message, Message::Result { id, .. } if id == att_call_id)
        );
        assert!(
            matches!(self.recv().await.message, Message::End { id, error: None } if id == att_call_id)
        );

        self.send(Frame::control(Message::Result {
            id: req_next_id,
            result: empty_mw_resp,
        }))
        .await;
        assert!(
            matches!(self.recv().await.message, Message::Result { id, .. } if id == req_call_id)
        );
        assert!(
            matches!(self.recv().await.message, Message::End { id, error: None } if id == req_call_id)
        );

        // 4. Stage::Observation (RequestCompleted = Succeeded)
        let obs_id = base_id + 6;
        let event = Event::RequestCompleted(Box::new(RequestCompleted {
            event_id: format!("ev-{request_id}"),
            request_id: request_id.into(),
            config_revision: 1,
            operation: "generate".into(),
            client_key_id: Some(client_key.into()),
            account_id: Some(account_id.into()),
            upstream_model: Some("gpt-5-codex".into()),
            service_tier: None,
            requested_model: Some("gpt-5-codex".into()),
            provider: Some("openai".into()),
            completed_at_ms: 2_000_000,
            terminal: RequestTerminal {
                outcome: RequestOutcome::Succeeded,
                send_state: SendState::Sent,
                attempt_count: 1,
                client_status_code: Some(200),
                error_code: None,
            },
            usage: RequestUsage::default(),
        }));
        self.call_stage(
            obs_id,
            Stage::Observation,
            "observer.observe",
            Some(request_id),
            Some(account_id),
            None,
            serde_json::to_value(event).unwrap(),
            Vec::new(),
        )
        .await;
        let obs_done = self.drive_until_next_or_result().await;
        assert!(matches!(obs_done.message, Message::Result { id, .. } if id == obs_id));

        (wire_body, wire_headers)
    }

    async fn shutdown(mut self) {
        self.send(Frame::control(Message::Shutdown)).await;
        timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

fn header_str<'a>(headers: &'a [MiddlewareHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(&h.value).ok())
}

#[tokio::test]
async fn compiled_binary_process_handshakes_and_registers_all_four_capabilities() {
    let bin = env!("CARGO_BIN_EXE_session-isolator");
    let manifest = Manifest::from_author_slice(AUTHOR_MANIFEST).unwrap();
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn session-isolator binary");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();

    let handshake = Handshake {
        protocol_version: PROTOCOL_VERSION,
        artifact_sha256: "c".repeat(64),
        plugin_id: "cpr.session-isolator".into(),
        instance_id: "bin-test".into(),
        generation: 1,
        incarnation: "bin-boot".into(),
        configuration: json!({}),
        contributes: manifest.contributes.clone(),
    };
    write_frame(&mut stdin, &Frame::control(Message::Hello { handshake }))
        .await
        .unwrap();
    let ready = timeout(Duration::from_secs(5), read_frame(&mut stdout))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ready.message,
        Message::Ready {
            protocol_version: PROTOCOL_VERSION,
            ..
        }
    ));

    let reg_ctx = CallContext {
        request: None,
        call_id: 1,
        instance_id: "bin-test".into(),
        generation: 1,
        incarnation: "bin-boot".into(),
        stage: Stage::Registration,
        timeout_ms: 5000,
        resource_stream: false,
        resource_scope_id: "reg".into(),
        request_id: None,
        attempt_id: None,
        account_id: None,
        credential_revision: None,
    };
    write_frame(
        &mut stdin,
        &Frame {
            message: Message::Call {
                id: 1,
                method: "plugin.register".into(),
                context: reg_ctx,
                params: json!({}),
            },
            payload: Vec::new(),
        },
    )
    .await
    .unwrap();
    let reg_reply = timeout(Duration::from_secs(5), read_frame(&mut stdout))
        .await
        .unwrap()
        .unwrap();
    let Message::Result { id: 1, result } = reg_reply.message else {
        panic!("expected registration result");
    };
    let reg: Registration = serde_json::from_value(result).unwrap();
    assert_eq!(reg.contributes, manifest.contributes);

    write_frame(&mut stdin, &Frame::control(Message::Shutdown))
        .await
        .unwrap();
    let status = timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
async fn e2e_pool_rotation_same_owner_cache_and_a_to_b_to_a_return_switch() {
    let mut h = HostHarness::start(json!({ "mode": "pool_rotation" })).await;
    let payload = || {
        json!({
            "model": "gpt-5-codex",
            "store": false,
            "stream": true,
            "prompt_cache_key": "client-orig-session",
            "internal_chat_message_metadata_passthrough": {"tool_results": ["x"]},
            "input": [
                {"id": "msg_old", "type": "message", "role": "user", "content": "hello"},
                {"id": "rs_old", "type": "reasoning", "encrypted_content": "ENC_BLOB"},
                {"id": "fc_old", "type": "function_call", "name": "ls", "arguments": "{}", "call_id": "c1"},
                {"type": "function_call_output", "call_id": "c1", "output": "ok"}
            ]
        })
    };

    // Turn 1 on acct-a -> epoch 1, fresh UUID u1
    let (b1, hdr1) = h
        .run_turn(
            1,
            "req-1",
            "key-1",
            "client-orig-session",
            "acct-a",
            payload(),
            false,
        )
        .await;
    let u1 = b1["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u1, "client-orig-session");
    assert_eq!(header_str(&hdr1, "session-id"), Some(u1.as_str()));
    assert!(header_str(&hdr1, "x-codex-turn-state").is_none());

    // Turn 2 on SAME acct-a -> keeps exact UUID u1 AND preserves encrypted reasoning!
    let (b2, hdr2) = h
        .run_turn(
            11,
            "req-2",
            "key-1",
            "client-orig-session",
            "acct-a",
            payload(),
            false,
        )
        .await;
    assert_eq!(b2["prompt_cache_key"], u1);
    assert_eq!(header_str(&hdr2, "session-id"), Some(u1.as_str()));
    assert_eq!(b2["input"].as_array().unwrap().len(), 4);
    assert_eq!(
        header_str(&hdr2, "x-codex-turn-state"),
        Some("turn_sig_prev")
    );

    // Turn 3 rotates to acct-b (with gzip outbound) -> epoch 2, new UUID u2 != u1, strips reasoning!
    let (b3, hdr3) = h
        .run_turn(
            21,
            "req-3",
            "key-1",
            "client-orig-session",
            "acct-b",
            payload(),
            true,
        )
        .await;
    let u2 = b3["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u2, u1);
    assert_eq!(header_str(&hdr3, "session-id"), Some(u2.as_str()));
    assert!(header_str(&hdr3, "x-codex-turn-state").is_none());
    assert!(header_str(&hdr3, "traceparent").is_none());
    assert_eq!(b3["input"].as_array().unwrap().len(), 3);

    // Turn 4 switches BACK to acct-a (A -> B -> A) -> epoch 3, brand-new UUID u3 != u1 && u3 != u2!
    let (b4, _) = h
        .run_turn(
            31,
            "req-4",
            "key-1",
            "client-orig-session",
            "acct-a",
            payload(),
            false,
        )
        .await;
    let u3 = b4["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u3, u1);
    assert_ne!(u3, u2);

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_carpool_single_account_in_place_credential_cutover_and_retry_policy() {
    let mut h = HostHarness::start(json!({
        "mode": "carpool_single",
        "credentialCacheTtlMs": 0
    }))
    .await;
    let turn_body = json!({
        "model": "gpt-5-codex",
        "input": [
            {"id": "msg_1", "type": "message", "role": "user", "content": "ping"},
            {"id": "rs_1", "type": "reasoning", "encrypted_content": "ENC_CARPOOL_1"}
        ]
    });

    // Turn 1 on (acct-shared, rev=1)
    let (b1, _) = h
        .run_turn(
            1,
            "c-req-1",
            "carpool-key",
            "sess-carpool",
            "acct-shared",
            turn_body.clone(),
            false,
        )
        .await;
    let u1 = b1["prompt_cache_key"].as_str().unwrap().to_owned();

    // Admin replaces token in-place on SAME acct-shared (rev=1 -> rev=2)
    h.runtime_revs
        .insert("acct-shared".into(), (2, "org-carpool-2".into()));

    // Turn 2 on SAME account_id `acct-shared` detects credential cutover -> new UUID u2 != u1 & strips reasoning!
    let (b2, _) = h
        .run_turn(
            11,
            "c-req-2",
            "carpool-key",
            "sess-carpool",
            "acct-shared",
            turn_body,
            false,
        )
        .await;
    let u2 = b2["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u2, u1);
    assert_eq!(b2["input"].as_array().unwrap().len(), 1);

    // Retry policy in carpool_single stops even on NotSent 503
    h.call_stage(
        21,
        Stage::Retry,
        "policy.retry_decision",
        Some("c-req-2"),
        None,
        None,
        json!({
            "request_id": "c-req-2",
            "attempt_index": 1,
            "provider": "openai",
            "model": "gpt-5-codex",
            "error_kind": "upstream_unavailable",
            "upstream_status": 503,
            "send_state": "not_sent",
            "remaining_routing_attempts": 2,
            "remaining_deadline_ms": 5000,
            "allowed_actions": ["stop", "retry"]
        }),
        Vec::new(),
    )
    .await;
    let retry_frame = h.recv().await;
    assert_eq!(
        retry_frame.message,
        Message::Result {
            id: 21,
            result: json!({ "decision": "stop" })
        }
    );

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_unportable_continuation_rejected_on_switch_with_zero_outbound() {
    let mut h = HostHarness::start(json!({ "mode": "auto" })).await;
    let initial = json!({
        "model": "gpt-5-codex",
        "input": [{"role": "user", "content": "start"}]
    });
    let (b1, _) = h
        .run_turn(1, "u-req-1", "k1", "ws-sess-1", "acct-a", initial, false)
        .await;
    let u1 = b1["prompt_cache_key"].as_str().unwrap().to_owned();

    // Turn 2 arrives with previous_response_id delta and lands on acct-b -> rejected with 409 before next!
    let delta = serde_json::to_vec(&json!({
        "model": "gpt-5-codex",
        "previous_response_id": "resp_from_acct_a",
        "input": "what about tomorrow?"
    }))
    .unwrap();
    h.call_stage(
        11,
        Stage::Attempt,
        HANDLE_METHOD,
        Some("u-req-2"),
        Some("acct-b"),
        Some("ws-sess-1"),
        json!({
            "settings_sources": null,
            "request_id": "u-req-2",
            "client_key_id": "k1",
            "account_group_ids": [],
            "mount": "attempt",
            "attempt_index": 1,
            "operation": "generate",
            "protocol": "openai",
            "endpoint": "/v1/responses",
            "transport": "web_socket",
            "account_id": "acct-b",
            "headers": [{"name": "session-id", "value": b"ws-sess-1"}]
        }),
        delta,
    )
    .await;
    let res = h.drive_until_next_or_result().await;
    let Message::Result { id: 11, result } = res.message else {
        panic!("expected immediate 409 without next callback");
    };
    assert_eq!(result["status"], 409);
    let stream = h.recv().await;
    let body_frame = MiddlewareBodyFrame::decode(&stream.payload).unwrap();
    let err_json: Value = serde_json::from_slice(&body_frame.payload).unwrap();
    assert_eq!(
        err_json["error"]["code"],
        "history_required_for_account_switch"
    );
    assert_eq!(
        err_json["error"]["param"],
        "previous_response_requires_owner"
    );
    assert!(matches!(
        h.recv().await.message,
        Message::End {
            id: 11,
            error: None
        }
    ));

    // Original owner (acct-a) was NOT overwritten by the rejected acct-b attempt!
    let reconnect = json!({
        "model": "gpt-5-codex",
        "input": [{"role": "user", "content": "start"}, {"role": "user", "content": "tomorrow"}]
    });
    let (b3, _) = h
        .run_turn(21, "u-req-3", "k1", "ws-sess-1", "acct-a", reconnect, false)
        .await;
    assert_eq!(b3["prompt_cache_key"], u1);

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_websocket_outbound_rewrites_response_create_envelope_and_headers() {
    let mut h = HostHarness::start(json!({})).await;
    let ws_frame = serde_json::to_vec(&json!({
        "type": "response.create",
        "response": {
            "model": "gpt-5-codex",
            "previous_response_id": null,
            "client_metadata": {
                "x-codex-turn-state": "ws_old_sig",
                "session_id": "ws-orig"
            },
            "input": [
                {"id": "msg_ws_1", "role": "user", "content": "ws hello"},
                {"id": "rs_ws_1", "type": "reasoning", "encrypted_content": "WS_ENC"}
            ]
        }
    }))
    .unwrap();

    h.call_stage(
        1,
        Stage::Outbound,
        HANDLE_METHOD,
        Some("ws-req-1"),
        Some("acct-b"),
        Some("ws-orig"),
        json!({
            "request": {
                "target": { "kind": "websocket", "uri": "wss://api.openai.com/v1/responses" },
                "headers": [
                    {"name": "session-id", "value": b"ws-orig"},
                    {"name": "x-codex-turn-state", "value": b"ws_old_sig"}
                ]
            },
            "metadata": {
                "request_id": "ws-req-1",
                "client_key_id": "k-ws",
                "account_group_ids": [],
                "provider": "openai",
                "model": "gpt-5-codex",
                "account_id": "acct-b",
                "attempt_index": 1
            }
        }),
        ws_frame,
    )
    .await;

    let next_out = h.drive_until_next_or_result().await;
    let Message::Callback {
        id: next_id,
        params: next_params,
        ..
    } = &next_out.message
    else {
        panic!("expected websocket outbound next");
    };
    let rewritten: Value = serde_json::from_slice(&next_out.payload).unwrap();
    let new_uuid = rewritten["response"]["prompt_cache_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_uuid, "ws-orig");
    assert!(
        rewritten["response"]["client_metadata"]
            .get("x-codex-turn-state")
            .is_none()
    );
    assert_eq!(rewritten["response"]["input"].as_array().unwrap().len(), 1);
    let out_hdrs: Vec<MiddlewareHeader> =
        serde_json::from_value(next_params["headers"].clone()).unwrap();
    assert_eq!(header_str(&out_hdrs, "session-id"), Some(new_uuid.as_str()));
    assert!(header_str(&out_hdrs, "x-codex-turn-state").is_none());

    h.send(Frame {
        message: Message::Result {
            id: *next_id,
            result: next_params.clone(),
        },
        payload: next_out.payload.clone(),
    })
    .await;
    assert!(matches!(
        h.recv().await.message,
        Message::Result { id: 1, .. }
    ));
    h.shutdown().await;
}
