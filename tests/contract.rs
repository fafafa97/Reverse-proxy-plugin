use cpr_session_isolator::{
    AUTHOR_MANIFEST,
    config::PluginConfig,
    history::{
        HistoryError as E, check_portability as inspect, rewrite_outbound_body,
        sanitize_responses_value,
    },
};
use flate2::{Compression, write::GzEncoder};
use gateway_plugin_sdk::{Capability, Manifest, call::middleware::MiddlewareHeader};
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
}

#[test]
fn defaults_match_every_declared_property() {
    let author: Value = serde_json::from_slice(AUTHOR_MANIFEST).unwrap();
    let actual = serde_json::to_value(PluginConfig::parse(&json!({})).unwrap()).unwrap();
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
        ("sessionTtlSeconds", 300, 604_800),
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
            {"id": "msg_a2", "type": "message", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": "It is sunny."}]}
        ]
    });

    assert_eq!(inspect(&codex_payload), Ok(()));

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
    assert_eq!(same_owner["input"].as_array().unwrap().len(), 6);

    // Cutover strips prior-account encrypted reasoning, server IDs, passthrough, and turn-state.
    assert!(sanitize_responses_value(
        &mut codex_payload,
        new_uuid,
        true,
        true
    ));
    assert_eq!(codex_payload["prompt_cache_key"], new_uuid);
    assert!(
        codex_payload
            .get("internal_chat_message_metadata_passthrough")
            .is_none()
    );
    assert!(
        codex_payload["client_metadata"]
            .get("x-codex-turn-state")
            .is_none()
    );
    assert_eq!(codex_payload["client_metadata"]["session_id"], new_uuid);
    let items = codex_payload["input"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    for item in items {
        assert!(item.get("id").is_none());
        assert!(item.get("encrypted_content").is_none());
        assert!(item.get("status").is_none());
        assert_ne!(item.get("type"), Some(&json!("reasoning")));
    }
    assert_eq!(items[2]["call_id"], "call_1");
    assert_eq!(items[3]["call_id"], "call_1");
}

#[test]
fn rejects_server_references_even_with_text() {
    for (item, why) in [
        (
            json!({"type":"item_reference","id":"fixture"}),
            E::ItemReference,
        ),
        (json!({"type":"compaction_summary"}), E::Compaction),
        (json!({"type":"compaction"}), E::Compaction),
        (
            json!({"role":"user","content":[{"type":"input_image","file_id":"fixture"}]}),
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
