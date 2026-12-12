//! Real SDK frames over a local duplex pipe. No provider, credentials or external sockets.
use cpr_session_isolator::{
    config::PluginConfig,
    guards::{compact_guard, reject_unverified_attempt, stop_unverified_retry},
    maintenance::Maintenance,
};
use gateway_plugin_sdk::{
    CallContext, Contributions, ErrorCode, Frame, Handshake, Manifest, Message, PROTOCOL_VERSION,
    PluginFault, Stage,
    call::{
        host::{STATE_GET, STATE_PUT},
        middleware::{HANDLE_METHOD, NEXT_METHOD, http::BODY_CLOSE_METHOD},
        registration::Registration,
    },
    client::{MiddlewareCall, PluginBuilder, PluginSession, methods, read_frame, write_frame},
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{io::DuplexStream, task::JoinHandle, time::timeout};

struct Peer {
    io: DuplexStream,
    task: JoinHandle<()>,
    contributions: Contributions,
}

impl Peer {
    async fn open() -> Self {
        // Only declare implemented methods. The production manifest is validated separately.
        let mut fixture: Value = serde_json::from_slice(include_bytes!("../plugin.json")).unwrap();
        fixture["contributes"]["middleware"]["stages"] = json!(["http", "attempt"]);
        fixture["contributes"]
            .as_object_mut()
            .unwrap()
            .remove("observer");
        let author = serde_json::to_vec(&fixture).unwrap();
        let contributions = Manifest::from_author_slice(&author).unwrap().contributes;
        let (mut io, plugin) = tokio::io::duplex(131072);
        let task = tokio::spawn(async move {
            let (reader, writer) = tokio::io::split(plugin);
            let session = PluginSession::accept(reader, writer, Default::default())
                .await
                .unwrap();
            let gc = Arc::new(Maintenance::default());
            let cfg = Arc::new(PluginConfig::parse(&session.handshake().configuration).unwrap());
            let plugin = PluginBuilder::from_json(&author)
                .unwrap()
                .middleware(|call: MiddlewareCall| async move {
                    match call {
                        MiddlewareCall::Http(http) => compact_guard(*http).await.map(Into::into),
                        MiddlewareCall::Request(attempt) => {
                            Ok(reject_unverified_attempt(*attempt).into())
                        }
                        _ => Err(PluginFault::new(
                            ErrorCode::Unsupported,
                            "unexpected fixture stage",
                        )),
                    }
                })
                .unwrap()
                .on(methods::RETRY_DECISION, stop_unverified_retry)
                .unwrap()
                .on(methods::RECONCILE, move |call| {
                    let (gc, cfg) = (Arc::clone(&gc), Arc::clone(&cfg));
                    async move { gc.run(call, &cfg).await }
                })
                .unwrap()
                .build()
                .unwrap();
            session.run(plugin).await.unwrap();
        });
        let handshake = Handshake {
            protocol_version: PROTOCOL_VERSION,
            artifact_sha256: "a".repeat(64),
            plugin_id: "cpr.session-isolator".into(),
            instance_id: "fixture".into(),
            generation: 1,
            incarnation: "test-boot".into(),
            configuration: json!({"sessionTtlSeconds":300,"maxSessionsPerBucket":4}),
            contributes: contributions.clone(),
        };
        write_frame(&mut io, &Frame::control(Message::Hello { handshake }))
            .await
            .unwrap();
        let mut peer = Self {
            io,
            task,
            contributions,
        };
        assert!(matches!(
            peer.recv().await.message,
            Message::Ready {
                protocol_version: 7,
                ..
            }
        ));
        peer
    }
    async fn control(&mut self, m: Message) {
        write_frame(&mut self.io, &Frame::control(m)).await.unwrap();
    }
    async fn recv(&mut self) -> Frame {
        timeout(Duration::from_secs(5), async {
            loop {
                let f = read_frame(&mut self.io).await.unwrap();
                match f.message {
                    Message::Suspend { .. } | Message::CallbackConsumed { .. } => {}
                    Message::Resume { id, epoch } => {
                        self.control(Message::Resumed { id, epoch }).await
                    }
                    _ => return f,
                }
            }
        })
        .await
        .expect("fixture RPC timeout")
    }
    async fn call(&mut self, id: u64, stage: Stage, method: &str, params: Value) {
        self.call_payload(id, stage, method, params, vec![]).await;
    }
    async fn call_payload(
        &mut self,
        id: u64,
        stage: Stage,
        method: &str,
        params: Value,
        payload: Vec<u8>,
    ) {
        let context = CallContext {
            request: None,
            call_id: id,
            instance_id: "fixture".into(),
            generation: 1,
            incarnation: "test-boot".into(),
            stage,
            timeout_ms: if stage == Stage::Retry { 1500 } else { 5000 },
            resource_stream: false,
            resource_scope_id: format!("scope-{id}"),
            request_id: Some("req".into()),
            attempt_id: None,
            account_id: (stage == Stage::Attempt).then(|| "fixture-owner".into()),
            credential_revision: None,
        };
        write_frame(
            &mut self.io,
            &Frame {
                message: Message::Call {
                    id,
                    method: method.into(),
                    context,
                    params,
                },
                payload,
            },
        )
        .await
        .unwrap();
        if matches!(stage, Stage::Http | Stage::Attempt) {
            self.control(Message::Credit {
                id,
                bytes: 8192,
                frames: 8,
            })
            .await;
        }
    }
    async fn reply(&mut self, id: u64, result: Value) {
        self.control(Message::Result { id, result }).await;
    }
    async fn finish(mut self) {
        self.control(Message::Shutdown).await;
        timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

fn http(uri: &str) -> Value {
    json!({"settings_sources":null,"request_id":"req","call_id":"c","parent_call_id":null,"request":{"settings":null,"method":"POST","uri":uri,"version":"HTTP/1.1","headers":[{"name":"x-fixture","value":[115]}],"timeout_ms":null,"body":{"kind":"handle","handle":"upload"}}})
}
fn result(frame: &Frame, expected: u64) -> &Value {
    let Message::Result { id, result } = &frame.message else {
        panic!("expected result, got {frame:?}")
    };
    assert_eq!(*id, expected);
    result
}

#[tokio::test]
async fn register_reports_only_the_three_tested_fixture_capabilities() {
    let mut p = Peer::open().await;
    p.call(1, Stage::Registration, "plugin.register", json!({}))
        .await;
    let r: Registration = serde_json::from_value(result(&p.recv().await, 1).to_owned()).unwrap();
    assert_eq!(r.contributes, p.contributions);
    p.finish().await;
}

#[tokio::test]
async fn compact_closes_handle_and_never_calls_next_even_if_close_fails() {
    let mut p = Peer::open().await;
    for (i, uri) in [
        "/v1/responses/compact",
        "/responses/compact/?x=1",
        "https://proxy.invalid/v1/responses/compact/?a=b",
    ]
    .into_iter()
    .enumerate()
    {
        let call = i as u64 * 2 + 1;
        p.call(call, Stage::Http, HANDLE_METHOD, http(uri)).await;
        let frame = p.recv().await;
        let Message::Callback {
            id,
            parent_id,
            method,
            params,
        } = frame.message
        else {
            panic!("expected close callback")
        };
        assert_eq!(
            (parent_id, method.as_str(), params),
            (call, BODY_CLOSE_METHOD, json!({"handle":"upload"}))
        );
        assert!(frame.payload.is_empty());
        if i == 1 {
            p.control(Message::Error {
                id,
                error: PluginFault::new(ErrorCode::Fault, "fixture close error"),
            })
            .await;
        } else {
            p.reply(id, json!({})).await;
        }
        let f = p.recv().await;
        let head = result(&f, call);
        assert_eq!(head["status"], 409);
        assert_eq!(head["headers"][0]["name"], "content-type");
        assert_eq!(
            serde_json::from_slice::<Value>(&f.payload).unwrap()["error"]["code"],
            "compact_endpoint_isolated"
        );
        assert!(matches!(p.recv().await.message,Message::End{id,error:None} if id == call));
    }
    p.finish().await;
}

#[tokio::test]
async fn noncompact_forwards_original_handle_without_reading_or_rewriting() {
    let mut p = Peer::open().await;
    let req = http("/other?hint=/v1/responses/compact");
    p.call(1, Stage::Http, HANDLE_METHOD, req.clone()).await;
    let frame = p.recv().await;
    let Message::Callback {
        id, method, params, ..
    } = frame.message
    else {
        panic!("expected next callback")
    };
    assert_eq!(method, NEXT_METHOD);
    assert_eq!(params, req["request"]);
    assert!(frame.payload.is_empty());
    p.reply(id,json!({"status":200,"version":"HTTP/1.1","headers":[],"body":{"kind":"empty"},"response":"fixture-response","session":false})).await;
    let f = p.recv().await;
    assert_eq!(result(&f, 1)["response"], "fixture-response");
    assert!(matches!(
        p.recv().await.message,
        Message::End { id: 1, error: None }
    ));
    p.finish().await;
}

#[tokio::test]
async fn retry_stops_for_rate_limit_quota_and_uncertain_or_sent_data() {
    let mut p = Peer::open().await;
    for (i, (status, kind, send)) in [
        (429, "rate_limited", "not_sent"),
        (403, "quota_exhausted", "not_sent"),
        (502, "connection_error", "ambiguous"),
        (503, "failure", "sent"),
        (503, "failure", "not_sent"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = i as u64 * 2 + 1;
        p.call(id,Stage::Retry,"policy.retry_decision",json!({"request_id":"req","attempt_index":1,"provider":"fixture","model":null,"error_kind":kind,"upstream_status":status,"send_state":send,"remaining_routing_attempts":4,"remaining_deadline_ms":5000,"allowed_actions":["stop","retry"]})).await;
        assert_eq!(result(&p.recv().await, id), &json!({"decision":"stop"}));
    }
    p.finish().await;
}

async fn maintenance_call(p: &mut Peer, id: u64) {
    p.call(id, Stage::Maintenance, "plugin.reconcile", json!({}))
        .await;
}

#[tokio::test]
async fn maintenance_refetches_on_conflict_and_skips_changed_or_absent_buckets() {
    let mut p = Peer::open().await;
    maintenance_call(&mut p, 1).await;
    let expired = json!({"incarnation_nonce":"test", "epoch":1,"upstream_session_uuid":"00000000-0000-7000-8000-000000000001","updated_at_ms":1});
    let mut first_reads = 0;
    let mut writes = 0;
    let mut scanned = 0;
    loop {
        let f = p.recv().await;
        match f.message {
            Message::Callback {
                id, method, params, ..
            } if method == STATE_GET => {
                assert_eq!(params["namespace"], "session_ledger");
                assert!(f.payload.is_empty());
                if params["key"] == "b00" {
                    first_reads += 1;
                    let value = if first_reads == 1 {
                        json!({"sessions":{"old":expired}})
                    } else {
                        json!({"sessions":{}})
                    };
                    p.reply(id,json!({"record":{"version":first_reads+10,"schema_version":1,"value":value}})).await;
                } else {
                    scanned += 1;
                    assert_eq!(params["key"], format!("b{scanned:02x}"));
                    p.reply(id, json!({"record":null})).await;
                }
            }
            Message::Callback {
                id, method, params, ..
            } if method == STATE_PUT => {
                writes += 1;
                assert_eq!(params["key"], "b00");
                assert_eq!(params["expected_version"], 11);
                assert_eq!(params["value"], json!({"sessions":{}}));
                p.control(Message::Error {
                    id,
                    error: PluginFault::new(ErrorCode::Conflict, "fixture version changed"),
                })
                .await;
            }
            Message::Result { id: 1, .. } => break,
            _ => panic!("unexpected maintenance frame"),
        }
    }
    assert_eq!((first_reads, writes, scanned), (2, 1, 31));
    maintenance_call(&mut p, 3).await;
    for n in 32..64 {
        let f = p.recv().await;
        let Message::Callback {
            id, params, method, ..
        } = f.message
        else {
            panic!("expected next scan")
        };
        assert_eq!(method, STATE_GET);
        assert_eq!(params["key"], format!("b{n:02x}"));
        p.reply(id, json!({"record":null})).await;
    }
    assert_eq!(result(&p.recv().await, 3), &json!({}));
    p.finish().await;
}

#[tokio::test]
async fn unknown_owner_attempts_conflict_without_next_or_state_callbacks() {
    use gateway_plugin_sdk::call::middleware::MiddlewareBodyFrame;
    let mut p = Peer::open().await;
    for (i, (body, why)) in [
        (
            json!({"previous_response_id":"fixture"}),
            "previous_response_requires_owner",
        ),
        (
            json!({"input":[{"type":"item_reference"}]}),
            "unportable_item_reference",
        ),
        (
            json!({"input":[{"type":"compaction"}]}),
            "compaction_requires_owner",
        ),
        (
            json!({"input":[{"role":"user","content":[{"file_id":"fixture"}]}]}),
            "account_bound_file_id",
        ),
        (
            json!({"input":[{"type":"function_call_output","call_id":"orphan","output":"x"}]}),
            "dangling_tool_call_output",
        ),
        (
            json!({"input":"fresh text is not owner proof"}),
            "owner_confirmation_required",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let id = i as u64 * 2 + 1;
        p.call_payload(id,Stage::Attempt,HANDLE_METHOD,json!({"settings_sources":null,"request_id":"req","client_key_id":"fixture-key","account_group_ids":[],"mount":"attempt","attempt_index":1,"operation":"generate","protocol":"openai","endpoint":"responses","transport":"http_json","account_id":"fixture-owner"}),serde_json::to_vec(&body).unwrap()).await;
        let f = p.recv().await;
        let head = result(&f, id);
        assert_eq!(head["status"], 409);
        assert_eq!(
            head["body"],
            json!({"kind": "stream", "framing": "raw_bytes"})
        );
        let f = p.recv().await;
        assert!(matches!(f.message,Message::Stream{id:reply,..} if reply==id));
        let frame = MiddlewareBodyFrame::decode(&f.payload).unwrap();
        assert!(frame.terminal);
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.payload).unwrap()["error"]["param"],
            why
        );
        assert!(matches!(p.recv().await.message,Message::End{id:reply,error:None} if reply==id));
    }
    p.finish().await;
}

#[tokio::test]
async fn maintenance_stops_after_eight_conflicts_without_unconditional_write() {
    let mut p = Peer::open().await;
    maintenance_call(&mut p, 1).await;
    let entry = json!({"incarnation_nonce":"test","epoch":1,"upstream_session_uuid":"00000000-0000-7000-8000-000000000001","updated_at_ms":1});
    for version in 1..=8 {
        let get = p.recv().await;
        let Message::Callback {
            id, method, params, ..
        } = get.message
        else {
            panic!("expected version read")
        };
        assert_eq!(method, STATE_GET);
        assert_eq!(params["key"], "b00");
        p.reply(id,json!({"record":{"schema_version":1,"version":version,"value":{"sessions":{"old":entry}}}})).await;
        let put = p.recv().await;
        let Message::Callback {
            id, method, params, ..
        } = put.message
        else {
            panic!("expected CAS")
        };
        assert_eq!(method, STATE_PUT);
        assert_eq!(params["expected_version"], version);
        p.control(Message::Error {
            id,
            error: PluginFault::new(ErrorCode::Conflict, "concurrent write"),
        })
        .await;
    }
    assert!(
        matches!(p.recv().await.message,Message::Error{id:1,error} if error.code==ErrorCode::Conflict)
    );
    p.finish().await;
}

#[tokio::test]
async fn maintenance_never_rewrites_future_schema_or_malformed_bucket() {
    for (schema, value) in [(2, json!({"sessions":{}})), (1, json!({"unknown":[]}))] {
        let mut p = Peer::open().await;
        maintenance_call(&mut p, 1).await;
        let get = p.recv().await;
        let Message::Callback { id, method, .. } = get.message else {
            panic!("expected read")
        };
        assert_eq!(method, STATE_GET);
        p.reply(
            id,
            json!({"record":{"schema_version":schema,"version":1,"value":value}}),
        )
        .await;
        assert!(
            matches!(p.recv().await.message,Message::Error{id:1,error} if error.code==ErrorCode::InvalidInput)
        );
        p.finish().await;
    }
}
