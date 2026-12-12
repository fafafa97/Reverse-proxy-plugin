use cpr_session_isolator::{
    AUTHOR_MANIFEST,
    config::{DEFAULT_FOREIGN_SESSION_MESSAGE, PluginConfig},
    history::{
        HistoryError as E, check_portability as inspect, collect_tainted_history,
        detect_foreign_session, is_semantic_compaction, rewrite_outbound_body,
        sanitize_outbound_headers_with_state, sanitize_responses_value,
        sanitize_responses_value_with_taint,
    },
};
use flate2::{Compression, write::GzEncoder};
use gateway_plugin_sdk::{Capability, Manifest, call::middleware::MiddlewareHeader};
use semver::Version;
use serde_json::{Value, json};
use std::io::Write as _;

#[test]
fn example_is_byte_identical_and_parses_with_pinned_sdk() {
    assert_eq!(
        AUTHOR_MANIFEST,
        include_bytes!("../manifest/plugin.example.json")
    );
    let m = Manifest::from_author_slice(AUTHOR_MANIFEST).unwrap();
    assert_eq!(m.contributes.len(), 4);
    for (kind, v) in [
        (Capability::Middleware, 6),
        (Capability::RetryPolicy, 2),
        (Capability::Observer, 2),
        (Capability::Maintenance, 1),
    ] {
        assert_eq!(m.contributes[&kind].version, v);
    }

    // Verify semver engine range matches live v3.63.1-rc.2 AND future stable 3.63.1 / 3.64.0
    assert!(
        m.engines
            .codex_proxy_rs
            .matches(&Version::parse("3.63.1-rc.2").unwrap())
    );
    assert!(
        m.engines
            .codex_proxy_rs
            .matches(&Version::parse("3.63.1").unwrap())
    );
    assert!(
        m.engines
            .codex_proxy_rs
            .matches(&Version::parse("3.64.0").unwrap())
    );
    assert!(
        !m.engines
            .codex_proxy_rs
            .matches(&Version::parse("4.0.0").unwrap())
    );
}

#[test]
fn defaults_match_every_declared_property() {
    let author: Value = serde_json::from_slice(AUTHOR_MANIFEST).unwrap();
    let cfg = PluginConfig::parse(&json!({})).unwrap();
    assert!(cfg.reject_foreign_sessions());
    assert_eq!(
        cfg.foreign_session_message(),
        DEFAULT_FOREIGN_SESSION_MESSAGE
    );
    let actual = serde_json::to_value(&cfg).unwrap();
    let props = author["configurationSchema"]["properties"]
        .as_object()
        .unwrap();
    assert_eq!(actual.as_object().unwrap().len(), props.len());
    for (key, schema) in props {
        assert_eq!(actual[key], schema["default"]);
    }
}

#[test]
fn config_ranges_and_types_are_enforced() {
    for (key, lo, hi) in [
        ("sessionTtlSeconds", 300, 2_592_000),
        ("maxSessionsPerBucket", 4, 64),
        ("credentialCacheTtlMs", 0, 60_000),
    ] {
        for n in [lo, hi] {
            assert!(PluginConfig::parse(&json!({key:n})).is_ok());
        }
        for n in [lo - 1, hi + 1] {
            assert!(PluginConfig::parse(&json!({key:n})).is_err());
        }
    }
    for invalid in [
        json!(null),
        json!([]),
        json!({"unexpected":false}),
        json!({"mode":"unknown"}),
        json!({"trustClientKeyIsolation":"true"}),
        json!({"compactPolicy":"allow"}),
        json!({"rejectForeignSessions":"yes"}),
        json!({"foreignSessionMessage":""}),
        json!({"foreignSessionMessage":"   "}),
    ] {
        assert!(PluginConfig::parse(&invalid).is_err());
    }
}

#[test]
fn accepts_real_codex_requests_and_sanitizes_cutover_cleanly() {
    let mut codex_payload = json!({
        "model": "gpt-5-codex",
        "store": false,
        "stream": true,
        "prompt_cache_key": "019ac000-aaaa-7000-8000-000000000001",
        "internal_chat_message_metadata_passthrough": {"tool_results": ["opaque"]},
        "turnState": "top_turn_state_a",
        "turnMetadata": "{\"session_id\":\"019ac000-aaaa-7000-8000-000000000001\",\"turn_state\":\"ts_a\",\"parent_thread_id\":\"parent_a\"}",
        "client_metadata": {
            "x-codex-turn-state": "sig_acct_a",
            "session_id": "019ac000-aaaa-7000-8000-000000000001"
        },
        "tools": [{"type": "function", "name": "weather", "parameters": {"type": "object"}}],
        "input": [
            {"role": "developer", "content": "brief"},
            {"id": "msg_a1", "type": "message", "role": "user", "content": [{"type": "input_text", "text": "query"}]},
            {"id": "rs_a1", "type": "reasoning", "encrypted_content": "ENC_A", "summary": [{"type": "summary_text", "text": "thought"}]},
            {"id": "fc_a1", "type": "function_call", "name": "weather", "arguments": "{}", "call_id": "call_1"},
            {"type": "function_call_output", "call_id": "call_1", "output": "sunny"},
            {"id": "lsh_a1", "type": "local_shell_call", "call_id": "sh_1", "action": {"type": "exec", "command": ["ls"]}},
            {"type": "local_shell_call_output", "call_id": "sh_1", "output": "README.md"},
            {"id": "ws_a1", "type": "web_search_call", "status": "completed"},
            {"id": "msg_a2", "type": "message", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": "It is sunny."}]}
        ]
    });

    assert_eq!(inspect(&codex_payload), Ok(()));
    assert!(detect_foreign_session(&[], Some(&codex_payload), "openai"));

    // Brand-new Turn 1 (including Codex Desktop configuration_update + additional_tools with
    // schema properties named file_id/container_id + local msg_ ID) and WS prewarm are NOT foreign.
    let fresh_turn_1 = json!({
        "model": "gpt-5-codex",
        "store": false,
        "input": [
            {"type": "configuration_update", "reasoning": {"effort": "high"}},
            {"type": "additional_tools", "id": "item_tools_1", "role": "developer", "tools": [
                {
                    "type": "function",
                    "name": "read_file",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "file_id": {"type": "string"},
                            "container_id": {"type": "string"}
                        }
                    }
                }
            ]},
            {"id": "msg_local_dev", "type": "message", "role": "developer", "content": [{"type": "input_text", "text": "brief"}]},
            {"id": "msg_local_user", "type": "message", "role": "user", "content": [{"type": "input_text", "text": "new task"}], "internal_chat_message_metadata_passthrough": {"turn_id": "turn-1", "content_item_kinds": ["environments.environment_context"]}}
        ]
    });
    assert_eq!(inspect(&fresh_turn_1), Ok(()));
    assert!(!detect_foreign_session(&[], Some(&fresh_turn_1), "openai"));

    let ws_prewarm = json!({
        "type": "response.create",
        "response": {
            "model": "gpt-5-codex",
            "store": false,
            "generate": false,
            "input": []
        }
    });
    assert_eq!(inspect(&ws_prewarm), Ok(()));
    assert!(!detect_foreign_session(&[], Some(&ws_prewarm), "openai"));

    // Same-owner preserves encrypted reasoning and turn-state while keeping UUID consistent.
    let mut same_owner = codex_payload.clone();
    let new_uuid = "019ac999-bbbb-7000-8000-000000000002";
    assert!(sanitize_responses_value(
        &mut same_owner,
        new_uuid,
        false,
        true
    ));
    assert_eq!(same_owner["prompt_cache_key"], new_uuid);
    assert_eq!(
        same_owner["client_metadata"]["x-codex-turn-state"],
        "sig_acct_a"
    );
    assert_eq!(same_owner["input"].as_array().unwrap().len(), 9);

    // Collect pre-cutover taint before cutover strips it, then test Turn 3 re-submission.
    let tainted = collect_tainted_history(&codex_payload);

    // Cutover strips prior-account encrypted reasoning, server IDs, passthrough, and turn-state.
    assert!(sanitize_responses_value_with_taint(
        &mut codex_payload,
        new_uuid,
        true,
        true,
        &tainted
    ));
    assert_eq!(codex_payload["prompt_cache_key"], new_uuid);
    assert!(
        codex_payload
            .get("internal_chat_message_metadata_passthrough")
            .is_none()
    );
    assert!(codex_payload.get("turnState").is_none());
    let tm: Value = serde_json::from_str(codex_payload["turnMetadata"].as_str().unwrap()).unwrap();
    assert_eq!(tm["session_id"], new_uuid);
    assert!(tm.get("turn_state").is_none());
    assert!(tm.get("parent_thread_id").is_none());
    assert!(
        codex_payload["client_metadata"]
            .get("x-codex-turn-state")
            .is_none()
    );
    assert_eq!(codex_payload["client_metadata"]["session_id"], new_uuid);
    let items = codex_payload["input"].as_array().unwrap();
    assert_eq!(items.len(), 8);
    for item in items {
        assert!(item.get("id").is_none());
        assert!(item.get("encrypted_content").is_none());
        assert!(item.get("status").is_none());
        assert_ne!(item.get("type"), Some(&json!("reasoning")));
    }
    assert_eq!(items[2]["call_id"], "call_1");
    assert_eq!(items[3]["call_id"], "call_1");
    // Visible text is strictly preserved verbatim (zero content scrambling).
    assert_eq!(items[1]["content"][0]["text"], "query");
    assert_eq!(items[7]["content"][0]["text"], "It is sunny.");

    // Turn 3 on Account C (cutover = false): client resends ENC_A alongside C's new ENC_C!
    let mut turn3 = json!({
        "model": "gpt-5-codex",
        "prompt_cache_key": "host-client-key-hash",
        "input": [
            {"id": "msg_a1", "role": "user", "content": "query"},
            {"id": "rs_a1", "type": "reasoning", "encrypted_content": "ENC_A"},
            {"id": "msg_a2", "role": "assistant", "status": "completed", "content": "It is sunny."},
            {"id": "rs_c1", "type": "reasoning", "encrypted_content": "ENC_C"},
            {"id": "msg_c1", "role": "assistant", "status": "completed", "content": "Still sunny."},
            {"role": "user", "content": "next"}
        ]
    });
    assert!(sanitize_responses_value_with_taint(
        &mut turn3, new_uuid, false, true, &tainted
    ));
    let t3_items = turn3["input"].as_array().unwrap();
    assert_eq!(t3_items.len(), 5);
    assert!(t3_items[0].get("id").is_none()); // old msg_a1 stripped
    assert!(t3_items[1].get("id").is_none()); // old msg_a2 stripped
    assert_eq!(t3_items[2]["encrypted_content"], "ENC_C"); // C's own reasoning preserved!
    assert_eq!(t3_items[3]["id"], "msg_c1"); // C's own item ID preserved!
}

#[test]
fn outbound_headers_continuously_override_host_correlation_ids_and_strip_bypass_headers() {
    let target_uuid = "019ac999-bbbb-7000-8000-000000000002";
    let mut headers = vec![
        MiddlewareHeader {
            name: "session-id".into(),
            value: b"client-key-scoped".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-window-id".into(),
            value: b"client-key-scoped:4".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-parent-thread-id".into(),
            value: b"parent-from-acct-b".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-thread-id".into(),
            value: b"bypass-raw-thread".to_vec(),
        },
        MiddlewareHeader {
            name: "conversation-id".into(),
            value: b"bypass-raw-conv".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-state".into(),
            value: b"turn-state-from-c".to_vec(),
        },
        MiddlewareHeader {
            name: "x-codex-turn-metadata".into(),
            value: br#"{"session_id":"client-key-scoped","window_id":"client-key-scoped:4","parent_thread_id":"parent-from-acct-b","sandbox":"workspace-write"}"#.to_vec(),
        },
    ];

    // Turn 3 on Account C (cutover = false, had_cutover = true)
    sanitize_outbound_headers_with_state(&mut headers, target_uuid, false, true, true);

    let get = |name: &str| {
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| String::from_utf8(h.value.clone()).unwrap())
    };
    assert_eq!(get("session-id").as_deref(), Some(target_uuid));
    assert_eq!(
        get("x-codex-window-id").as_deref(),
        Some(format!("{target_uuid}:4").as_str())
    );
    assert_eq!(
        get("x-codex-turn-state").as_deref(),
        Some("turn-state-from-c")
    );
    assert!(get("x-codex-parent-thread-id").is_none());
    assert!(get("x-codex-thread-id").is_none());
    assert!(get("conversation-id").is_none());
    let meta: Value = serde_json::from_str(&get("x-codex-turn-metadata").unwrap()).unwrap();
    assert_eq!(meta["session_id"], target_uuid);
    assert_eq!(meta["window_id"], format!("{target_uuid}:4"));
    assert!(meta.get("parent_thread_id").is_none());
    assert_eq!(meta["sandbox"], "workspace-write");
}

#[test]
fn detects_semantic_compaction_and_rejects_server_references() {
    assert!(is_semantic_compaction(
        &[MiddlewareHeader {
            name: "x-codex-turn-metadata".into(),
            value: br#"{"request_kind":"compaction"}"#.to_vec(),
        }],
        None
    ));
    let trigger =
        json!({"input": [{"role": "user", "content": "x"}, {"type": "compaction_trigger"}]});
    assert!(is_semantic_compaction(&[], Some(&trigger)));
    assert_eq!(inspect(&trigger), Err(E::Compaction));

    for (item, why) in [
        (
            json!({"type":"item_reference","id":"fixture"}),
            E::ItemReference,
        ),
        (json!({"type":"compaction_summary"}), E::Compaction),
        (json!({"type":"compaction"}), E::Compaction),
        (json!({"type":"context_compaction"}), E::Compaction),
        (
            json!({"role":"user","content":[{"type":"input_image","file_id":"fixture"}]}),
            E::BoundFile,
        ),
        (
            json!({"role":"user","content":[{"type":"input_text","text":"x","container_id":"cntr_1"}]}),
            E::BoundFile,
        ),
    ] {
        assert_eq!(
            inspect(&json!({"input":[{"role":"user","content":"context"},item]})),
            Err(why)
        );
    }
    for input in [json!(null), json!([]), json!("context")] {
        assert_eq!(
            inspect(&json!({"input":input,"previous_response_id":"fixture"})),
            Err(E::PreviousResponse)
        );
    }
    assert_eq!(
        inspect(&json!({"input":"hello","conversation":"conv_123"})),
        Err(E::PreviousResponse)
    );
}

#[test]
fn rejects_tool_reordering_duplicates_mismatches_and_unclosed_calls() {
    let user = json!({"role":"user","content":"run tool"});
    let call = json!({"type":"function_call","name":"x","arguments":"{}","call_id":"a"});
    let output = json!({"type":"function_call_output","call_id":"a","output":"1"});
    let wrong = json!({"type":"custom_tool_call_output","call_id":"a","output":"1"});
    for items in [
        json!([user, output]),
        json!([user, output, call]),
        json!([user, call, call]),
        json!([user, call, wrong]),
        json!([user, call, output, output]),
        json!([user, call]),
        json!([user, call, output, call, output]),
    ] {
        assert_eq!(inspect(&json!({"input":items})), Err(E::BrokenToolChain));
    }
}

#[test]
fn rejects_missing_message_and_rewrites_gzip_outbound_cleanly() {
    let reasoning_only = json!({"input":[{"type":"reasoning","encrypted_content":"enc"}]});
    assert_eq!(inspect(&reasoning_only), Err(E::MissingInput));

    let raw = serde_json::to_vec(&json!({
        "model": "gpt-5-codex",
        "previous_response_id": "resp_old",
        "input": [
            {"id": "msg_1", "role": "user", "content": "hi"},
            {"id": "rs_1", "type": "reasoning", "encrypted_content": "secret"}
        ]
    }))
    .unwrap();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&raw).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut headers = vec![
        MiddlewareHeader {
            name: "content-encoding".into(),
            value: b"gzip".to_vec(),
        },
        MiddlewareHeader {
            name: "content-length".into(),
            value: compressed.len().to_string().into_bytes(),
        },
    ];
    let target_uuid = "019ac777-cccc-7000-8000-000000000009";
    let rewritten = rewrite_outbound_body(&compressed, &mut headers, target_uuid, true, true)
        .unwrap()
        .expect("gzip body rewritten");
    assert_eq!(headers[1].value, rewritten.len().to_string().into_bytes());

    let mut decoded_headers = vec![MiddlewareHeader {
        name: "content-encoding".into(),
        value: b"gzip".to_vec(),
    }];
    // Idempotent second pass makes zero further mutations.
    assert!(
        rewrite_outbound_body(&rewritten, &mut decoded_headers, target_uuid, true, true)
            .unwrap()
            .is_none()
    );
}

#[test]
fn tainted_cipher_overflow_falls_back_to_prefix_watermark_without_dropping_new_owner_reasoning() {
    let mut pre_cutover_items = vec![json!({"role": "user", "content": "start"})];
    for i in 0..40 {
        pre_cutover_items.push(json!({
            "id": format!("rs_old_{i}"),
            "type": "reasoning",
            "encrypted_content": format!("OLD_ENC_{i}")
        }));
    }
    let pre_cutover = json!({"model": "gpt-5-codex", "input": pre_cutover_items});
    let tainted = collect_tainted_history(&pre_cutover);
    assert_eq!(tainted.tainted_ciphers.len(), 32);
    assert_eq!(tainted.tainted_prefix_len, 41);

    // Turn 3 appends C's own reasoning at index 41 (after the 41 pre-cutover items)
    let mut turn3_items = pre_cutover["input"].as_array().unwrap().clone();
    turn3_items.push(json!({
        "id": "rs_new_c",
        "type": "reasoning",
        "encrypted_content": "NEW_ENC_C"
    }));
    turn3_items.push(json!({"id": "msg_new_c", "role": "assistant", "content": "ok"}));
    let mut turn3 = json!({"model": "gpt-5-codex", "input": turn3_items});

    let uuid = "019ac999-bbbb-7000-8000-000000000008";
    assert!(sanitize_responses_value_with_taint(
        &mut turn3, uuid, false, true, &tainted
    ));
    let out = turn3["input"].as_array().unwrap();
    // All 40 old reasoning items stripped; user(0) + rs_new_c + msg_new_c preserved!
    assert_eq!(out.len(), 3);
    assert_eq!(out[1]["encrypted_content"], "NEW_ENC_C");
    assert_eq!(out[2]["id"], "msg_new_c");
}
