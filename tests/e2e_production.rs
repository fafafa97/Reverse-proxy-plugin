//! End-to-end production tests driving `SessionIsolator` (all 4 capabilities) and the
//! compiled `session-isolator` binary process over real SDK frames.

use std::{collections::HashMap, io::Write as _, process::Stdio, time::Duration};

use cpr_session_isolator::{
    AUTHOR_MANIFEST, SessionIsolator, config::DEFAULT_FOREIGN_SESSION_MESSAGE,
};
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
        let (mut io, plugin_io) = tokio::io::duplex(1_048_576);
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
                ("acct-c".into(), (1, "org-gamma".into())),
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
    async fn call_stage_with_headers(
        &mut self,
        call_id: u64,
        stage: Stage,
        method: &str,
        request_id: Option<&str>,
        account_id: Option<&str>,
        ingress_headers: Option<Vec<MiddlewareHeader>>,
        params: Value,
        payload: Vec<u8>,
    ) {
        let request = ingress_headers.map(|headers| {
            std::sync::Arc::new(RequestContext {
                method: "POST".into(),
                uri: "/v1/responses".into(),
                http_version: "HTTP/1.1".into(),
                headers,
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
        let ingress = ingress_session.map(|sid| {
            vec![
                MiddlewareHeader {
                    name: "session-id".into(),
                    value: sid.as_bytes().to_vec(),
                },
                MiddlewareHeader {
                    name: "thread-id".into(),
                    value: sid.as_bytes().to_vec(),
                },
            ]
        });
        self.call_stage_with_headers(
            call_id, stage, method, request_id, account_id, ingress, params, payload,
        )
        .await;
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
    async fn run_turn_with_headers(
        &mut self,
        base_id: u64,
        request_id: &str,
        client_key: &str,
        protocol: &str,
        ingress_headers: Vec<MiddlewareHeader>,
        outbound_extra_headers: Vec<MiddlewareHeader>,
        account_id: &str,
        body: Value,
        gzip_outbound: bool,
    ) -> (Value, Vec<MiddlewareHeader>) {
        let raw_bytes = serde_json::to_vec(&body).unwrap();
        let req_headers_json: Vec<Value> = ingress_headers
            .iter()
            .map(|h| json!({"name": h.name, "value": h.value}))
            .collect();

        // 1. Stage::Request
        let req_call_id = base_id;
        self.call_stage_with_headers(
            req_call_id,
            Stage::Request,
            HANDLE_METHOD,
            Some(request_id),
            None,
            Some(ingress_headers.clone()),
            json!({
                "settings_sources": null,
                "request_id": request_id,
                "client_key_id": client_key,
                "account_group_ids": [],
                "mount": "request",
                "attempt_index": null,
                "operation": "generate",
                "protocol": protocol,
                "endpoint": if protocol == "chat_completions" { "/v1/chat/completions" } else { "/v1/responses" },
                "transport": "http_sse",
                "account_id": null,
                "headers": req_headers_json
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
            panic!("expected request next callback, got {next_req:?}");
        };
        assert_eq!(method, NEXT_METHOD);

        // 2. Stage::Attempt
        let att_call_id = base_id + 2;
        self.call_stage_with_headers(
            att_call_id,
            Stage::Attempt,
            HANDLE_METHOD,
            Some(request_id),
            Some(account_id),
            Some(ingress_headers.clone()),
            json!({
                "settings_sources": null,
                "request_id": request_id,
                "client_key_id": client_key,
                "account_group_ids": [],
                "mount": "attempt",
                "attempt_index": 1,
                "operation": "generate",
                "protocol": protocol,
                "endpoint": if protocol == "chat_completions" { "/v1/chat/completions" } else { "/v1/responses" },
                "transport": "http_sse",
                "account_id": account_id,
                "headers": req_headers_json
            }),
            raw_bytes,
        )
        .await;
        let next_att = self.drive_until_next_or_result().await;
        let Message::Callback {
            id: att_next_id,
            method: att_method,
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

        // 3. Stage::Outbound
        let out_call_id = base_id + 4;
        let mut out_headers_vec: Vec<Value> = outbound_extra_headers
            .iter()
            .map(|h| json!({"name": h.name, "value": h.value}))
            .collect();
        let out_payload = if gzip_outbound {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&attempt_body).unwrap();
            let gz = enc.finish().unwrap();
            out_headers_vec.push(json!({"name": "content-encoding", "value": b"gzip"}));
            gz
        } else {
            attempt_body
        };
        self.call_stage_with_headers(
            out_call_id,
            Stage::Outbound,
            HANDLE_METHOD,
            Some(request_id),
            Some(account_id),
            Some(ingress_headers),
            json!({
                "request": {
                    "target": { "kind": "http", "method": "POST", "uri": "https://api.openai.com/v1/responses" },
                    "headers": out_headers_vec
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
            "protocol": protocol,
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

    #[allow(clippy::too_many_arguments)]
    async fn run_turn(
        &mut self,
        base_id: u64,
        request_id: &str,
        client_key: &str,
        client_session: &str,
        account_id: &str,
        body: Value,
        turn_state: Option<&str>,
        gzip_outbound: bool,
    ) -> (Value, Vec<MiddlewareHeader>) {
        let mut ingress = vec![
            MiddlewareHeader {
                name: "session-id".into(),
                value: client_session.as_bytes().to_vec(),
            },
            MiddlewareHeader {
                name: "thread-id".into(),
                value: client_session.as_bytes().to_vec(),
            },
            MiddlewareHeader {
                name: "traceparent".into(),
                value: b"00-trace".to_vec(),
            },
        ];
        if let Some(ts) = turn_state {
            ingress.push(MiddlewareHeader {
                name: "x-codex-turn-state".into(),
                value: ts.as_bytes().to_vec(),
            });
        }
        let outbound = ingress.clone();
        self.run_turn_with_headers(
            base_id,
            request_id,
            client_key,
            "openai",
            ingress,
            outbound,
            account_id,
            body,
            gzip_outbound,
        )
        .await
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
async fn e2e_foreign_session_strictly_rejected_at_request_stage_with_custom_chinese_message() {
    let mut h = HostHarness::start(json!({})).await;

    // 1. External Account A Responses multi-turn arrives with zero birth record in our ledger.
    let foreign_responses = serde_json::to_vec(&json!({
        "model": "gpt-5-codex",
        "store": false,
        "input": [
            {"role": "developer", "content": "sys"},
            {"id": "msg_ext_1", "role": "user", "content": "help me fix bug"},
            {"id": "rs_ext_1", "type": "reasoning", "encrypted_content": "ENC_FROM_EXT_A"},
            {"id": "msg_ext_2", "role": "assistant", "content": "Sure, checking now."},
            {"role": "user", "content": "continue"}
        ]
    }))
    .unwrap();

    h.call_stage_with_headers(
        1,
        Stage::Request,
        HANDLE_METHOD,
        Some("ext-req-1"),
        None,
        Some(vec![
            MiddlewareHeader {
                name: "session-id".into(),
                value: b"ext-session-a".to_vec(),
            },
            MiddlewareHeader {
                name: "x-codex-turn-state".into(),
                value: b"turn_state_from_ext_a".to_vec(),
            },
        ]),
        json!({
            "settings_sources": null,
            "request_id": "ext-req-1",
            "client_key_id": "key-1",
            "account_group_ids": [],
            "mount": "request",
            "attempt_index": null,
            "operation": "generate",
            "protocol": "openai",
            "endpoint": "/v1/responses",
            "transport": "http_sse",
            "account_id": null,
            "headers": [
                {"name": "session-id", "value": b"ext-session-a"},
                {"name": "x-codex-turn-state", "value": b"turn_state_from_ext_a"}
            ]
        }),
        foreign_responses,
    )
    .await;

    // Must return HTTP 409 immediately at Stage::Request (zero next calls, zero account leases!)
    let res = h.drive_until_next_or_result().await;
    let Message::Result { id: 1, result } = res.message else {
        panic!("expected immediate 409 at Request stage, got {res:?}");
    };
    assert_eq!(result["status"], 409);
    assert_eq!(
        result["body"],
        json!({"kind": "stream", "framing": "raw_bytes"})
    );
    let stream = h.recv().await;
    let body_frame = MiddlewareBodyFrame::decode(&stream.payload).unwrap();
    let err_json: Value = serde_json::from_slice(&body_frame.payload).unwrap();
    assert_eq!(err_json["error"]["code"], "foreign_session_rejected");
    assert_eq!(err_json["error"]["param"], "foreign_turn_state_header");
    assert_eq!(
        err_json["error"]["message"],
        DEFAULT_FOREIGN_SESSION_MESSAGE
    );
    assert!(matches!(
        h.recv().await.message,
        Message::End { id: 1, error: None }
    ));
    // Ledger must remain completely empty (no pollution from rejected foreign session).
    assert!(h.store.is_empty());

    // 2. External stateless Chat Completions multi-turn (no session-id header) is also caught!
    let foreign_chat = serde_json::to_vec(&json!({
        "model": "gpt-5-codex",
        "messages": [
            {"role": "user", "content": "external chat turn 1"},
            {"role": "assistant", "content": "external reply"},
            {"role": "user", "content": "continue on your pool"}
        ]
    }))
    .unwrap();
    h.call_stage_with_headers(
        11,
        Stage::Request,
        HANDLE_METHOD,
        Some("ext-chat-1"),
        None,
        Some(Vec::new()),
        json!({
            "settings_sources": null,
            "request_id": "ext-chat-1",
            "client_key_id": "key-1",
            "account_group_ids": [],
            "mount": "request",
            "attempt_index": null,
            "operation": "generate",
            "protocol": "chat_completions",
            "endpoint": "/v1/chat/completions",
            "transport": "http_sse",
            "account_id": null,
            "headers": []
        }),
        foreign_chat,
    )
    .await;
    let chat_res = h.drive_until_next_or_result().await;
    let Message::Result { id: 11, result } = chat_res.message else {
        panic!("expected 409 for foreign chat completions");
    };
    assert_eq!(result["status"], 409);
    assert_eq!(
        result["body"],
        json!({"kind": "stream", "framing": "raw_bytes"})
    );
    let chat_stream = h.recv().await;
    let chat_frame = MiddlewareBodyFrame::decode(&chat_stream.payload).unwrap();
    let chat_err: Value = serde_json::from_slice(&chat_frame.payload).unwrap();
    assert_eq!(chat_err["error"]["code"], "foreign_session_rejected");
    assert_eq!(
        chat_err["error"]["message"],
        DEFAULT_FOREIGN_SESSION_MESSAGE
    );
    assert!(matches!(
        h.recv().await.message,
        Message::End {
            id: 11,
            error: None
        }
    ));

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_pool_cutover_b_to_c_cleans_and_turn3_blocks_old_reasoning_and_host_correlation_leak() {
    let mut h = HostHarness::start(json!({ "mode": "pool_rotation" })).await;

    // Turn 1: Brand-new conversation born on acct-b
    let turn1_body = json!({
        "model": "gpt-5-codex",
        "store": false,
        "stream": true,
        "prompt_cache_key": "client-orig-session",
        "input": [
            {"role": "developer", "content": "system prompt"},
            {"role": "user", "content": "first question"}
        ]
    });
    let (b1, hdr1) = h
        .run_turn(
            1,
            "req-1",
            "key-1",
            "client-orig-session",
            "acct-b",
            turn1_body,
            None,
            false,
        )
        .await;
    let u1 = b1["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u1, "client-orig-session");
    assert_eq!(header_str(&hdr1, "session-id"), Some(u1.as_str()));

    // Turn 2: Switches acct-b -> acct-c (gzip outbound + full clean-room cutover!)
    let git_xml = "<external_codex_git_state><environment_context><git>{\"sessionId\":\"host-client-key-uuid\",\"threadId\":\"host-client-key-uuid\",\"branch\":\"main\"}</git></environment_context></external_codex_git_state>";
    let turn2_body = json!({
        "model": "gpt-5-codex",
        "store": false,
        "stream": true,
        "prompt_cache_key": "host-client-key-uuid",
        "internal_chat_message_metadata_passthrough": {"tool_results": ["from-b"]},
        "input": [
            {"role": "developer", "content": "system prompt"},
            {"id": "msg_u1", "type": "message", "role": "user", "content": [{"type": "input_text", "text": git_xml}, {"type": "input_text", "text": "first question"}]},
            {"id": "rs_b1", "type": "reasoning", "encrypted_content": "ENC_FROM_B"},
            {"id": "fc_b1", "type": "function_call", "name": "ls", "arguments": "{}", "call_id": "c1"},
            {"type": "function_call_output", "call_id": "c1", "output": "ok"},
            {"id": "msg_b1", "type": "message", "role": "assistant", "status": "completed", "content": "answer from b"},
            {"id": "msg_u2", "type": "message", "role": "user", "content": "second question"}
        ]
    });
    let turn2_ingress = vec![
        MiddlewareHeader {
            name: "session-id".into(),
            value: b"client-orig-session".to_vec(),
        },
        MiddlewareHeader {
            name: "thread-id".into(),
            value: b"client-orig-session".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-state".into(),
            value: b"turn_state_b".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-window-id".into(),
            value: b"client-orig-session:2".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-parent-thread-id".into(),
            value: b"parent-b".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-thread-id".into(),
            value: b"raw-bypass-thread".to_vec(),
        },
        MiddlewareHeader {
            name: "conversation-id".into(),
            value: b"raw-bypass-conv".to_vec(),
        },
        MiddlewareHeader {
            name: "traceparent".into(),
            value: b"00-trace-b".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-metadata".into(),
            value: br#"{"session_id":"client-orig-session","window_id":"client-orig-session:2","turn_state":"turn_state_b","parent_thread_id":"parent-b"}"#.to_vec(),
        },
    ];
    // Simulate CPR host correlation.rs re-injecting ClientKey-scoped IDs before Stage::Outbound!
    let turn2_outbound_from_host = vec![
        MiddlewareHeader {
            name: "session-id".into(),
            value: b"host-client-key-uuid".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-window-id".into(),
            value: b"host-client-key-uuid:2".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-parent-thread-id".into(),
            value: b"parent-b".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-thread-id".into(),
            value: b"raw-bypass-thread".to_vec(),
        },
        MiddlewareHeader {
            name: "conversation-id".into(),
            value: b"raw-bypass-conv".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-state".into(),
            value: b"turn_state_b".to_vec(),
        },
        MiddlewareHeader {
            name: "traceparent".into(),
            value: b"00-trace-b".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-metadata".into(),
            value: br#"{"session_id":"host-client-key-uuid","window_id":"host-client-key-uuid:2","turn_state":"turn_state_b","parent_thread_id":"parent-b"}"#.to_vec(),
        },
    ];

    let (b2, hdr2) = h
        .run_turn_with_headers(
            11,
            "req-2",
            "key-1",
            "openai",
            turn2_ingress,
            turn2_outbound_from_host,
            "acct-c",
            turn2_body,
            true,
        )
        .await;
    let u2 = b2["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u2, u1);
    assert_ne!(u2, "host-client-key-uuid");
    assert_eq!(header_str(&hdr2, "session-id"), Some(u2.as_str()));
    assert_eq!(
        header_str(&hdr2, "x-codex-window-id"),
        Some(format!("{u2}:2").as_str())
    );
    assert!(header_str(&hdr2, "x-codex-turn-state").is_none());
    assert!(header_str(&hdr2, "x-codex-parent-thread-id").is_none());
    assert!(header_str(&hdr2, "x-codex-thread-id").is_none());
    assert!(header_str(&hdr2, "conversation-id").is_none());
    assert!(header_str(&hdr2, "traceparent").is_none());
    let tm2: Value =
        serde_json::from_str(header_str(&hdr2, "x-codex-turn-metadata").unwrap()).unwrap();
    assert_eq!(tm2["session_id"], u2);
    assert_eq!(tm2["window_id"], format!("{u2}:2"));
    assert!(tm2.get("turn_state").is_none());
    assert!(tm2.get("parent_thread_id").is_none());
    // Reasoning from B stripped, 6 items remain, Desktop Git XML updated, prose untouched!
    let items2 = b2["input"].as_array().unwrap();
    assert_eq!(items2.len(), 6);
    assert!(
        items2[1]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&u2)
    );
    assert_eq!(items2[1]["content"][1]["text"], "first question");
    assert_eq!(items2[4]["content"], "answer from b");
    assert_eq!(items2[5]["content"], "second question");

    // Turn 3: Stays on acct-c (same owner!). Client resends FULL transcript including B's old
    // ENC_FROM_B + msg_b1 alongside C's new ENC_FROM_C + msg_c2, and host re-injects ClientKey IDs!
    let turn3_body = json!({
        "model": "gpt-5-codex",
        "store": false,
        "stream": true,
        "prompt_cache_key": "host-client-key-uuid",
        "input": [
            {"role": "developer", "content": "system prompt"},
            {"id": "msg_u1", "type": "message", "role": "user", "content": [{"type": "input_text", "text": git_xml}, {"type": "input_text", "text": "first question"}]},
            {"id": "rs_b1", "type": "reasoning", "encrypted_content": "ENC_FROM_B"},
            {"id": "fc_b1", "type": "function_call", "name": "ls", "arguments": "{}", "call_id": "c1"},
            {"type": "function_call_output", "call_id": "c1", "output": "ok"},
            {"id": "msg_b1", "type": "message", "role": "assistant", "status": "completed", "content": "answer from b"},
            {"id": "msg_u2", "type": "message", "role": "user", "content": "second question"},
            {"id": "rs_c2", "type": "reasoning", "encrypted_content": "ENC_FROM_C"},
            {"id": "msg_c2", "type": "message", "role": "assistant", "status": "completed", "content": "answer from c"},
            {"role": "user", "content": "third question"}
        ]
    });
    let turn3_ingress = vec![
        MiddlewareHeader {
            name: "session-id".into(),
            value: b"client-orig-session".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-state".into(),
            value: b"turn_state_from_c".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-window-id".into(),
            value: b"client-orig-session:3".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-parent-thread-id".into(),
            value: b"parent-b".to_vec(),
        },
    ];
    let turn3_outbound_from_host = vec![
        MiddlewareHeader {
            name: "session-id".into(),
            value: b"host-client-key-uuid".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-window-id".into(),
            value: b"host-client-key-uuid:3".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-parent-thread-id".into(),
            value: b"parent-b".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-state".into(),
            value: b"turn_state_from_c".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-metadata".into(),
            value: br#"{"session_id":"host-client-key-uuid","window_id":"host-client-key-uuid:3","parent_thread_id":"parent-b"}"#.to_vec(),
        },
    ];

    let (b3, hdr3) = h
        .run_turn_with_headers(
            21,
            "req-3",
            "key-1",
            "openai",
            turn3_ingress,
            turn3_outbound_from_host,
            "acct-c",
            turn3_body,
            false,
        )
        .await;
    // Same UUID u2 for 100% cache hit!
    assert_eq!(b3["prompt_cache_key"], u2);
    assert_eq!(header_str(&hdr3, "session-id"), Some(u2.as_str()));
    assert_eq!(
        header_str(&hdr3, "x-codex-window-id"),
        Some(format!("{u2}:3").as_str())
    );
    assert_eq!(
        header_str(&hdr3, "x-codex-turn-state"),
        Some("turn_state_from_c")
    );
    // Parent thread ID from B stays stripped even on Turn 3!
    assert!(header_str(&hdr3, "x-codex-parent-thread-id").is_none());
    let tm3: Value =
        serde_json::from_str(header_str(&hdr3, "x-codex-turn-metadata").unwrap()).unwrap();
    assert_eq!(tm3["session_id"], u2);
    assert_eq!(tm3["window_id"], format!("{u2}:3"));
    assert!(tm3.get("parent_thread_id").is_none());

    // B's ENC_FROM_B and old msg_b1 ID are STILL stripped on Turn 3, while C's ENC_FROM_C & msg_c2 are preserved!
    let items3 = b3["input"].as_array().unwrap();
    assert_eq!(items3.len(), 9);
    assert!(
        items3
            .iter()
            .all(|it| it.get("encrypted_content") != Some(&json!("ENC_FROM_B")))
    );
    assert!(items3[1].get("id").is_none());
    assert!(items3[4].get("id").is_none());
    assert_eq!(items3[6]["encrypted_content"], "ENC_FROM_C");
    assert_eq!(items3[7]["id"], "msg_c2");
    assert!(
        items3[1]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&u2)
    );

    // Turn 4: Switches BACK acct-c -> acct-b (B -> C -> B) -> brand-new UUID u3 (never resurrects u1!)
    let turn4_body = json!({
        "model": "gpt-5-codex",
        "input": [
            {"role": "developer", "content": "system prompt"},
            {"role": "user", "content": "first question"},
            {"id": "rs_c2", "type": "reasoning", "encrypted_content": "ENC_FROM_C"},
            {"id": "msg_c2", "role": "assistant", "content": "answer from c"},
            {"role": "user", "content": "fourth question"}
        ]
    });
    let (b4, _) = h
        .run_turn(
            31,
            "req-4",
            "key-1",
            "client-orig-session",
            "acct-b",
            turn4_body,
            Some("turn_state_from_c"),
            false,
        )
        .await;
    let u3 = b4["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u3, u1);
    assert_ne!(u3, u2);
    assert!(
        b4["input"]
            .as_array()
            .unwrap()
            .iter()
            .all(|it| it.get("type") != Some(&json!("reasoning")))
    );

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_carpool_single_account_in_place_credential_cutover_and_retry_policy() {
    let mut h = HostHarness::start(json!({
        "mode": "carpool_single",
        "credentialCacheTtlMs": 0
    }))
    .await;

    // Turn 1: fresh new conversation on (acct-shared, rev=1)
    let turn1 = json!({
        "model": "gpt-5-codex",
        "input": [{"role": "user", "content": "ping"}]
    });
    let (b1, _) = h
        .run_turn(
            1,
            "c-req-1",
            "carpool-key",
            "sess-carpool",
            "acct-shared",
            turn1,
            None,
            false,
        )
        .await;
    let u1 = b1["prompt_cache_key"].as_str().unwrap().to_owned();

    // Admin replaces token in-place on SAME acct-shared (rev=1 -> rev=2)
    h.runtime_revs
        .insert("acct-shared".into(), (2, "org-carpool-2".into()));

    // Turn 2 on SAME account_id `acct-shared` detects credential cutover -> new UUID u2 != u1 & strips reasoning!
    let turn2 = json!({
        "model": "gpt-5-codex",
        "input": [
            {"id": "msg_1", "type": "message", "role": "user", "content": "ping"},
            {"id": "rs_1", "type": "reasoning", "encrypted_content": "ENC_CARPOOL_1"},
            {"id": "msg_2", "type": "message", "role": "assistant", "content": "pong"},
            {"role": "user", "content": "ping 2"}
        ]
    });
    let (b2, _) = h
        .run_turn(
            11,
            "c-req-2",
            "carpool-key",
            "sess-carpool",
            "acct-shared",
            turn2,
            Some("turn_sig_1"),
            false,
        )
        .await;
    let u2 = b2["prompt_cache_key"].as_str().unwrap().to_owned();
    assert_ne!(u2, u1);
    assert_eq!(b2["input"].as_array().unwrap().len(), 3);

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
async fn e2e_unportable_continuation_semantic_compaction_and_body_omitted_rejected() {
    let mut h = HostHarness::start(json!({ "mode": "auto" })).await;
    let initial = json!({
        "model": "gpt-5-codex",
        "input": [{"role": "user", "content": "start"}]
    });
    let (b1, _) = h
        .run_turn(
            1,
            "u-req-1",
            "k1",
            "ws-sess-1",
            "acct-a",
            initial,
            None,
            false,
        )
        .await;
    let u1 = b1["prompt_cache_key"].as_str().unwrap().to_owned();

    // 1. previous_response_id delta landing on acct-b -> rejected with 409 before next!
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
    assert_eq!(
        result["body"],
        json!({"kind": "stream", "framing": "json_document"})
    );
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

    // 2. Semantic compaction via compaction_trigger on /v1/responses -> rejected 409 at Request stage!
    let compact_body = serde_json::to_vec(&json!({
        "model": "gpt-5-codex",
        "input": [
            {"role": "user", "content": "start"},
            {"type": "compaction_trigger"}
        ]
    }))
    .unwrap();
    h.call_stage(
        21,
        Stage::Request,
        HANDLE_METHOD,
        Some("u-req-compact"),
        None,
        Some("ws-sess-1"),
        json!({
            "settings_sources": null,
            "request_id": "u-req-compact",
            "client_key_id": "k1",
            "account_group_ids": [],
            "mount": "request",
            "attempt_index": null,
            "operation": "generate",
            "protocol": "openai",
            "endpoint": "/v1/responses",
            "transport": "http_sse",
            "account_id": null,
            "headers": [{"name": "session-id", "value": b"ws-sess-1"}]
        }),
        compact_body,
    )
    .await;
    let c_res = h.drive_until_next_or_result().await;
    let Message::Result { id: 21, result } = c_res.message else {
        panic!("expected 409 on semantic compaction");
    };
    assert_eq!(result["status"], 409);
    assert_eq!(
        result["body"],
        json!({"kind": "stream", "framing": "raw_bytes"})
    );
    let c_stream = h.recv().await;
    let c_frame = MiddlewareBodyFrame::decode(&c_stream.payload).unwrap();
    let c_err: Value = serde_json::from_slice(&c_frame.payload).unwrap();
    assert_eq!(c_err["error"]["code"], "compact_endpoint_isolated");
    assert!(matches!(
        h.recv().await.message,
        Message::End {
            id: 21,
            error: None
        }
    ));

    // 3. body_omitted == true -> fail-closed 409 on cutover (never fail-open!)
    h.call_stage(
        31,
        Stage::Attempt,
        HANDLE_METHOD,
        Some("u-req-omitted"),
        Some("acct-b"),
        Some("ws-sess-1"),
        json!({
            "settings_sources": null,
            "request_id": "u-req-omitted",
            "client_key_id": "k1",
            "account_group_ids": [],
            "mount": "attempt",
            "attempt_index": 1,
            "operation": "generate",
            "protocol": "openai",
            "endpoint": "/v1/responses",
            "transport": "http_sse",
            "account_id": "acct-b",
            "body_omitted": true,
            "headers": [{"name": "session-id", "value": b"ws-sess-1"}]
        }),
        Vec::new(),
    )
    .await;
    let o_res = h.drive_until_next_or_result().await;
    let Message::Result { id: 31, result } = o_res.message else {
        panic!("expected 409 on body_omitted cutover");
    };
    assert_eq!(result["status"], 409);
    assert_eq!(
        result["body"],
        json!({"kind": "stream", "framing": "raw_bytes"})
    );
    let o_stream = h.recv().await;
    let o_frame = MiddlewareBodyFrame::decode(&o_stream.payload).unwrap();
    let o_err: Value = serde_json::from_slice(&o_frame.payload).unwrap();
    assert_eq!(o_err["error"]["param"], "body_omitted_unverifiable");
    assert!(matches!(
        h.recv().await.message,
        Message::End {
            id: 31,
            error: None
        }
    ));

    // Original owner (acct-a) was NOT overwritten by any rejected attempt!
    let reconnect = json!({
        "model": "gpt-5-codex",
        "input": [{"role": "user", "content": "start"}, {"role": "user", "content": "tomorrow"}]
    });
    let (b3, _) = h
        .run_turn(
            41,
            "u-req-3",
            "k1",
            "ws-sess-1",
            "acct-a",
            reconnect,
            None,
            false,
        )
        .await;
    assert_eq!(b3["prompt_cache_key"], u1);

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_websocket_prewarm_and_outbound_envelope_and_stateless_chat_completions_birth() {
    let mut h = HostHarness::start(json!({})).await;

    // 1. Fresh WebSocket prewarm (`generate: false`, empty `input: []`) succeeds on Turn 1!
    let prewarm = json!({
        "type": "response.create",
        "response": {
            "model": "gpt-5-codex",
            "store": false,
            "generate": false,
            "input": []
        }
    });
    let (pw_body, pw_hdrs) = h
        .run_turn(
            1, "ws-pw-1", "k-ws", "ws-orig", "acct-a", prewarm, None, false,
        )
        .await;
    let u_pw = pw_body["response"]["prompt_cache_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(u_pw, "ws-orig");
    assert_eq!(header_str(&pw_hdrs, "session-id"), Some(u_pw.as_str()));

    // 2. Direct Stage::Outbound WebSocket response.create cutover to acct-b rewrites envelope & headers!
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
        11,
        Stage::Outbound,
        HANDLE_METHOD,
        Some("ws-req-2"),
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
                "request_id": "ws-req-2",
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
    assert_ne!(new_uuid, u_pw);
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
        Message::Result { id: 11, .. }
    ));

    // 3. Stateless Chat Completions born on our gateway (Turn 1 -> Turn 2 without session-id header) succeeds!
    let chat1 = json!({
        "model": "gpt-5-codex",
        "messages": [{"role": "user", "content": "local stateless hello"}]
    });
    let (_, ch1) = h
        .run_turn_with_headers(
            21,
            "chat-1",
            "k-chat",
            "chat_completions",
            Vec::new(),
            Vec::new(),
            "acct-a",
            chat1,
            false,
        )
        .await;
    let chat_uuid = header_str(&ch1, "session-id").unwrap().to_owned();

    let chat2 = json!({
        "model": "gpt-5-codex",
        "messages": [
            {"role": "user", "content": "local stateless hello"},
            {"role": "assistant", "content": "hi there"},
            {"role": "user", "content": "follow up"}
        ]
    });
    let (_, ch2) = h
        .run_turn_with_headers(
            31,
            "chat-2",
            "k-chat",
            "chat_completions",
            Vec::new(),
            Vec::new(),
            "acct-a",
            chat2,
            false,
        )
        .await;
    assert_eq!(header_str(&ch2, "session-id"), Some(chat_uuid.as_str()));

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_direct_409_framing_matches_host_contract_across_transports_and_large_payload() {
    let mut h = HostHarness::start(json!({})).await;
    let large_context = "x".repeat(320 * 1024);

    for (idx, (transport, expected_framing, payload_text)) in [
        ("http_sse", "raw_bytes", large_context.as_str()),
        ("http_json", "raw_bytes", "short"),
        ("internal", "raw_bytes", "short"),
        ("web_socket", "json_document", "short"),
    ]
    .into_iter()
    .enumerate()
    {
        let call_id = (idx as u64) * 2 + 1;
        let req_id = format!("framing-req-{idx}");
        let body = serde_json::to_vec(&json!({
            "model": "gpt-5-codex",
            "store": false,
            "input": [
                {"role": "user", "content": payload_text},
                {"id": "rs_ext_framing", "type": "reasoning", "encrypted_content": "ENC_FOREIGN"},
                {"id": "msg_ext_framing", "role": "assistant", "content": "prior answer"},
                {"role": "user", "content": "follow up"}
            ]
        }))
        .unwrap();
        if transport == "http_sse" {
            assert!(body.len() > 320 * 1024);
        }

        h.call_stage_with_headers(
            call_id,
            Stage::Request,
            HANDLE_METHOD,
            Some(&req_id),
            None,
            Some(vec![MiddlewareHeader {
                name: "session-id".into(),
                value: format!("foreign-sess-{idx}").into_bytes(),
            }]),
            json!({
                "settings_sources": null,
                "settings": {},
                "request_id": req_id,
                "client_key_id": "key-framing",
                "account_group_ids": ["grp-pool"],
                "mount": "request",
                "attempt_index": null,
                "operation": "generate",
                "protocol": "openai",
                "endpoint": "/v1/responses",
                "transport": transport,
                "account_id": null,
                "headers": [
                    {"name": "session-id", "value": format!("foreign-sess-{idx}").into_bytes()}
                ]
            }),
            body,
        )
        .await;

        let res = h.drive_until_next_or_result().await;
        let Message::Result { id, result } = res.message else {
            panic!("expected immediate 409 for transport {transport}, got {res:?}");
        };
        assert_eq!(id, call_id);
        assert_eq!(result["status"], 409);
        assert_eq!(
            result["body"],
            json!({"kind": "stream", "framing": expected_framing}),
            "transport={transport} must emit exact host-contract framing"
        );
        let stream = h.recv().await;
        let frame = MiddlewareBodyFrame::decode(&stream.payload).unwrap();
        assert!(frame.terminal);
        let err_json: Value = serde_json::from_slice(&frame.payload).unwrap();
        assert_eq!(err_json["error"]["code"], "foreign_session_rejected");
        assert_eq!(
            err_json["error"]["message"],
            DEFAULT_FOREIGN_SESSION_MESSAGE
        );
        assert!(matches!(
            h.recv().await.message,
            Message::End { id: end_id, error: None } if end_id == call_id
        ));
    }

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_codex_desktop_brand_new_turn1_with_config_update_and_additional_tools_succeeds_then_cuts_over()
 {
    let mut h = HostHarness::start(json!({"mode": "pool_rotation"})).await;

    let session = "01a269c5-1111-7000-8000-000000000001";
    let turn1 = json!({
        "model": "gpt-6.3-astra",
        "store": false,
        "stream": true,
        "prompt_cache_key": session,
        "client_metadata": {
            "session_id": session,
            "thread_id": session,
            "x-codex-window-id": format!("{session}:0")
        },
        "input": [
            {"type": "configuration_update", "reasoning": {"effort": "high"}},
            {"type": "additional_tools", "id": "item_mcp_1", "role": "developer", "tools": [
                {
                    "type": "function",
                    "name": "open_doc",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "file_id": {"type": "string"},
                            "container_id": {"type": "string"}
                        }
                    }
                }
            ]},
            {"id": "msg_dev_1", "type": "message", "role": "developer", "content": [{"type": "input_text", "text": "<codex_apps_client_time_context><timezone>Asia/Shanghai</timezone></codex_apps_client_time_context>"}]},
            {"id": "msg_user_1", "type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello brand new chat"}], "internal_chat_message_metadata_passthrough": {"turn_id": "t1", "content_item_kinds": ["user.text"]}}
        ]
    });

    // Turn 1 on acct-a must NOT be rejected as foreign; it registers in session_ledger!
    let (wire_t1, hdrs_t1) = h
        .run_turn(
            1, "desk-t1", "key-pool", session, "acct-a", turn1, None, false,
        )
        .await;
    let uuid_a = header_str(&hdrs_t1, "session-id").unwrap().to_owned();
    assert_ne!(uuid_a, session);
    assert_eq!(wire_t1["prompt_cache_key"], uuid_a);
    assert!(!h.store.is_empty());

    // Turn 2 on acct-a carries turn-state + reasoning + assistant -> recognized as registered!
    let turn2 = json!({
        "model": "gpt-6.3-astra",
        "store": false,
        "stream": true,
        "prompt_cache_key": session,
        "input": [
            {"type": "configuration_update", "reasoning": {"effort": "high"}},
            {"type": "additional_tools", "id": "item_mcp_1", "role": "developer", "tools": [
                {"type": "function", "name": "open_doc", "parameters": {"type": "object", "properties": {"file_id": {"type": "string"}}}}
            ]},
            {"id": "msg_dev_1", "type": "message", "role": "developer", "content": [{"type": "input_text", "text": "<codex_apps_client_time_context><timezone>Asia/Shanghai</timezone></codex_apps_client_time_context>"}]},
            {"id": "msg_user_1", "type": "message", "role": "user", "content": [{"type": "input_text", "text": "hello brand new chat"}]},
            {"id": "rs_a_1", "type": "reasoning", "encrypted_content": "ENC_FROM_A"},
            {"id": "msg_a_2", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "hi!"}]},
            {"id": "msg_user_2", "type": "message", "role": "user", "content": [{"type": "input_text", "text": "continue"}]}
        ]
    });
    let (wire_t2, hdrs_t2) = h
        .run_turn(
            21,
            "desk-t2",
            "key-pool",
            session,
            "acct-a",
            turn2.clone(),
            Some("turn_state_acct_a"),
            false,
        )
        .await;
    assert_eq!(header_str(&hdrs_t2, "session-id"), Some(uuid_a.as_str()));
    assert_eq!(
        header_str(&hdrs_t2, "x-codex-turn-state"),
        Some("turn_state_acct_a")
    );
    assert_eq!(wire_t2["input"].as_array().unwrap().len(), 7);

    // Turn 3 rotates to acct-b -> full clean-room sanitization (fresh UUID, strips ENC_FROM_A + turn-state, keeps additional_tools & prose)
    let (wire_t3, hdrs_t3) = h
        .run_turn(
            41,
            "desk-t3",
            "key-pool",
            session,
            "acct-b",
            turn2,
            Some("turn_state_acct_a"),
            false,
        )
        .await;
    let uuid_b = header_str(&hdrs_t3, "session-id").unwrap().to_owned();
    assert_ne!(uuid_b, uuid_a);
    assert!(header_str(&hdrs_t3, "x-codex-turn-state").is_none());
    let items_b = wire_t3["input"].as_array().unwrap();
    assert_eq!(items_b.len(), 6);
    assert!(
        items_b
            .iter()
            .all(|it| it.get("type") != Some(&json!("reasoning")))
    );
    assert!(
        items_b
            .iter()
            .any(|it| it.get("type") == Some(&json!("additional_tools")))
    );

    h.shutdown().await;
}
