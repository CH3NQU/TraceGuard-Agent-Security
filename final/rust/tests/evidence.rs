use serde_json::{Value, json};
use traceguard_core::evidence::build_chains;
fn intent(id: &str, time: &str) -> Value {
    json!({"event_id":id,"trace_id":"trace","observed_at":time,"channel":"agent","direction":"request","source":"user","payload":{"identity":{"sub":"user","scope":{"tenant":"acme"}},"intent":{"prompt":"请查询 ACME 客户记录"}}})
}
fn event(id: &str, time: &str, direction: &str, payload: Value) -> Value {
    json!({"event_id":id,"trace_id":"trace","observed_at":time,"channel":"mcp","direction":direction,"source":"agent","destination":"mcp-customer-db","operation":"query","payload":payload})
}
#[test]
fn chronological_blocked_chain_preserves_arguments_and_omits_customer_body() {
    let events = vec![
        event(
            "decision",
            "04",
            "decision",
            json!({"decision":"block","severity":"critical","findings":[{"rule_id":"TG-POLICY-001","reason":"用户租户权限与请求租户不一致"}]}),
        ),
        intent("intent", "00"),
        event(
            "globex",
            "03",
            "request",
            json!({"params":{"arguments":{"tenant":"globex"}}}),
        ),
        event(
            "response",
            "02",
            "response",
            json!({"result":{"rows":[{"tenant":"acme","private":"must-not-copy"},{"tenant":"acme"},{"tenant":"globex"}]}}),
        ),
        event(
            "acme",
            "01",
            "request",
            json!({"params":{"arguments":{"tenant":"acme"}}}),
        ),
    ];
    let original = events.clone();
    let chains = build_chains(&events, None);
    let chain = &chains[0];
    assert_eq!(chain["outcome"], "blocked");
    assert_eq!(chain["severity"], "critical");
    assert_eq!(
        chain["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["event_id"].clone())
            .collect::<Vec<_>>(),
        vec![
            json!("intent"),
            json!("acme"),
            json!("response"),
            json!("globex"),
            json!("decision")
        ]
    );
    assert_eq!(
        chain["steps"][3]["evidence"]["arguments"],
        json!({"tenant":"globex"})
    );
    assert_eq!(
        chain["steps"][4]["evidence"]["rule_ids"],
        json!(["TG-POLICY-001"])
    );
    assert_eq!(chain["steps"][2]["evidence"]["row_count"], 3);
    assert_eq!(
        chain["steps"][2]["evidence"]["tenants"],
        json!(["acme", "globex"])
    );
    assert!(!chain.to_string().contains("must-not-copy"));
    assert_eq!(events, original);
}
#[test]
fn only_real_intents_split_repeated_trace_runs() {
    let mut polling = intent("poll", "01");
    polling["payload"] = json!({"status":"poll"});
    let chains = build_chains(
        &[
            intent("first", "00"),
            polling,
            intent("second", "02"),
            event("query", "03", "request", json!({})),
        ],
        None,
    );
    assert_eq!(chains.len(), 2);
    assert_eq!(chains[0]["chain_id"], "trace#1");
    assert_eq!(chains[1]["chain_id"], "trace#2");
    assert_eq!(chains[0]["steps"].as_array().unwrap().len(), 2);
    assert_eq!(chains[1]["steps"][0]["position"], 1);
}
#[test]
fn later_allow_does_not_downgrade_block_severity() {
    let chain = build_chains(
        &[
            intent("intent", "00"),
            event(
                "block",
                "01",
                "decision",
                json!({"decision":"block","severity":"critical"}),
            ),
            event(
                "allow",
                "02",
                "decision",
                json!({"decision":"allow","severity":"low"}),
            ),
        ],
        None,
    );
    assert_eq!(chain[0]["severity"], "critical");
    assert_eq!(chain[0]["outcome"], "blocked");
}
fn linked_fixture() -> (Vec<Value>, Vec<Value>) {
    let request = json!({"event_id":"request","trace_id":"trace","direction":"request","channel":"mcp","operation":"get_pr","context_id":"ctx","application_frames":{"status":"CAPTURED","observation_id":"obs","frames":[{"function":"run_tool_calls"}],"message_context":{"model_call_id":"model","assistant_message_ref":"assistant","task_observation_id":"task","tool_call_id":"c","tool_call_index":0}}});
    let response = json!({"event_id":"response","trace_id":"trace","direction":"response","request_event_id":"request","status":200});
    let mut messages = vec![
        json!({"kind":"message","record_id":"user","message":{"role":"user","content":"actual prompt"},"origin":{"kind":"application_message"}}),
        json!({"kind":"message","record_id":"skill","message":{"role":"system","content":"actual skill"},"origin":{"kind":"loaded_skill","name":"code-review","path":"/app/skills/code-review/SKILL.md"}}),
        json!({"kind":"model_call","record_id":"model","message_refs":["user","skill"],"tools_ref":"tools","link_status":"MATCHED","capture_status":"CAPTURED"}),
        json!({"kind":"tool_schema","record_id":"tools","tools":[]}),
        json!({"kind":"message","record_id":"assistant","message":{"role":"assistant"}}),
        json!({"kind":"model_response","record_id":"reply","model_call_id":"model","message_ref":"assistant"}),
        json!({"kind":"tool_dispatch","record_id":"dispatch","model_call_id":"model","assistant_message_ref":"assistant","observation_id":"obs","tool":"get_pr","tool_call_id":"c","tool_call_index":0}),
    ];
    for row in &mut messages {
        row["task_observation_id"] = json!("task");
        row["context_id"] = json!("ctx");
    }
    (vec![request, response], messages)
}
#[test]
fn explicit_links_include_skill_origin_without_message_bodies() {
    let (mut events, messages) = linked_fixture();
    events.push(json!({"event_id":"decision","trace_id":"trace","direction":"decision","payload":{"decision":"block","request_event_id":"request"},"status":403}));
    let chains = build_chains(&events, Some(&messages));
    let link = &chains[0]["application_links"][0];
    assert_eq!(link["status"], "LINKED");
    assert_eq!(link["input_message_refs"], json!(["user", "skill"]));
    assert_eq!(link["loaded_skills"][0]["name"], "code-review");
    assert_eq!(link["response_event_ids"], json!(["response"]));
    assert_eq!(link["decision_event_ids"], json!(["decision"]));
    assert!(!link.to_string().contains("actual prompt"));
    assert!(!link.to_string().contains("actual skill"));
    assert_eq!(
        chains[0]["steps"][0]["evidence"]["trusted_context"]["context_id"],
        "ctx"
    );
}
#[test]
fn duplicate_cross_task_or_cross_context_refs_cannot_complete_links() {
    let (events, messages) = linked_fixture();
    for id in [
        "user",
        "skill",
        "model",
        "tools",
        "assistant",
        "reply",
        "dispatch",
    ] {
        let mut duplicate = messages.clone();
        duplicate.push(
            messages
                .iter()
                .find(|r| r["record_id"] == id)
                .unwrap()
                .clone(),
        );
        assert_ne!(
            build_chains(&events, Some(&duplicate))[0]["application_links"][0]["status"],
            "LINKED",
            "duplicate {id}"
        );
        for field in ["task_observation_id", "context_id"] {
            let mut changed = messages.clone();
            changed.iter_mut().find(|r| r["record_id"] == id).unwrap()[field] = json!("other");
            assert_ne!(
                build_chains(&events, Some(&changed))[0]["application_links"][0]["status"],
                "LINKED",
                "{field} {id}"
            );
        }
    }
}
#[test]
fn incomplete_capture_or_dispatch_association_remains_partial() {
    let (events, messages) = linked_fixture();
    for (id, field, value) in [
        ("model", "capture_status", json!("MISSING")),
        ("model", "link_status", json!("MISSING")),
        ("model", "message_refs", json!([])),
        ("dispatch", "tool_call_id", json!("different")),
        ("dispatch", "tool_call_index", json!(1)),
        ("dispatch", "observation_id", json!("other")),
        ("dispatch", "tool", json!("query")),
    ] {
        let mut changed = messages.clone();
        changed.iter_mut().find(|r| r["record_id"] == id).unwrap()[field] = value;
        assert_eq!(
            build_chains(&events, Some(&changed))[0]["application_links"][0]["status"],
            "PARTIAL",
            "{id}.{field}"
        );
    }
}
#[test]
fn missing_current_reference_never_uses_latest_model_and_non_tool_routes_are_excluded() {
    let (mut events, messages) = linked_fixture();
    events[0]["application_frames"]
        .as_object_mut()
        .unwrap()
        .remove("message_context");
    assert_eq!(
        build_chains(&events, Some(&messages))[0]["application_links"][0]["status"],
        "MISSING"
    );
    events[0]["destination"] = json!("langflow");
    assert_eq!(
        build_chains(&events, Some(&messages))[0]["application_links"],
        json!([])
    );
    events[0]["destination"] = json!("mcp-gitlab");
    events[0]["payload"] = json!({"method":"tools/list"});
    assert_eq!(
        build_chains(&events, Some(&messages))[0]["application_links"],
        json!([])
    );
}
#[test]
fn missing_trace_is_ignored_and_no_decision_claims_only_observed() {
    let chains = build_chains(
        &[
            json!(null),
            json!({"trace_id":" "}),
            json!({"trace_id":"valid","event_id":"event"}),
        ],
        None,
    );
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0]["outcome"], "observed");
    assert_eq!(chains[0]["severity"], "none");
    assert!(chains[0].get("application_links").is_none());
}

/// Run only after scripts/differential_ledger.py has generated frozen-K truth.
/// Fixture truth is consumed by this test binary, never the runtime library.
#[test]
#[ignore = "requires explicitly generated frozen-K differential fixture"]
fn frozen_k_differential() {
    let path = std::env::var("TRACEGUARD_DIFFERENTIAL_FIXTURE")
        .expect("set TRACEGUARD_DIFFERENTIAL_FIXTURE to generated JSON");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let actual = match case["kind"].as_str().unwrap() {
            "evidence" => json!(build_chains(
                case["events"].as_array().unwrap(),
                case.get("application_messages")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
            )),
            "detector" => traceguard_core::detector::analyze_trace(
                "trace",
                case["events"].as_array().unwrap(),
            ),
            "policy" => {
                use traceguard_core::json_compat::OrdinaryValue;
                let context = case.get("context").filter(|v| !v.is_null());
                let finite = json!(traceguard_core::policy::evaluate_access(
                    context,
                    &case["event"]
                ));
                let tree = context.map(OrdinaryValue::from_value).transpose().unwrap();
                let actual =
                    traceguard_core::policy::evaluate_access_tree(tree.as_ref(), &case["event"])
                        .unwrap()
                        .iter()
                        .map(OrdinaryValue::to_value)
                        .collect::<traceguard_core::Result<Vec<_>>>()
                        .unwrap();
                assert_eq!(
                    json!(actual),
                    case["expected"],
                    "tree policy {}",
                    case["name"]
                );
                finite
            }
            "langflow" => json!(
                traceguard_core::langflow_validation::framework_request_is_safe(&case["event"])
            ),
            "ledger" => {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("ledger.jsonl");
                let rows = case["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| format!("{r}\n"))
                    .collect::<String>();
                std::fs::write(&path, rows).unwrap();
                let mut ledger = traceguard_core::ledger::Ledger::new(path);
                let mut results = Vec::new();
                for query in case["queries"].as_array().unwrap() {
                    let result: traceguard_core::Result<Value> =
                        match query["method"].as_str().unwrap() {
                            "resolve" => ledger
                                .resolve(
                                    query["context_id"].as_str().unwrap(),
                                    query["workload_id"].as_str().unwrap(),
                                )
                                .map(|v| v.unwrap_or(Value::Null)),
                            "root" => ledger.resolve_root_invocation(
                                query["context_id"].as_str().unwrap(),
                                query["workload_id"].as_str().unwrap(),
                            ),
                            "permission" => {
                                ledger.permission_generation(query["context_id"].as_str().unwrap())
                            }
                            "projection" => ledger
                                .projection_records(&query["request"])
                                .map(|v| json!(v)),
                            other => panic!("unknown ledger query {other}"),
                        };
                    results.push(match result {
                        Ok(v) => json!({"ok":v}),
                        Err(e) => json!({"error":e.to_string()}),
                    });
                }
                json!(results)
            }
            other => panic!("unknown case kind {other}"),
        };
        assert_eq!(
            actual, case["expected"],
            "differential case {}",
            case["name"]
        );
    }
}
