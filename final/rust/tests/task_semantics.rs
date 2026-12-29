use serde_json::{Value, json};
use traceguard_core::{gateway, json_compat, ledger::Ledger, task, types};

fn bound(dir: &std::path::Path) -> (Ledger, Value) {
    let mut ledger = Ledger::new(dir.join("contexts.jsonl"));
    let principal = json!({"sub":"alice","role":"user","scope":{"tenant":"acme"}});
    let context = ledger
        .create_context("run-test", "opspilot-app", principal.clone())
        .unwrap();
    let cid = context["ref"]["context_id"].as_str().unwrap();
    let root = ledger
        .create_invocation(cid, "opspilot-app", "agent.run", None, None)
        .unwrap();
    let intent =
        gateway::build_context_event(&context, &principal, &json!({"prompt":"查询 acme 客户"}))
            .unwrap();
    ledger.append(intent).unwrap();
    let invocation = ledger
        .create_invocation(
            cid,
            "opspilot-app",
            "mcp.customer_db.query",
            root["invocation_id"].as_str(),
            None,
        )
        .unwrap();
    let attempt = ledger
        .create_attempt(invocation["invocation_id"].as_str().unwrap())
        .unwrap();
    let mut request = types::event(
        context["ref"]["trace_id"].as_str().unwrap(),
        "request",
        "opspilot-app",
        "mcp-customer-db",
        "query",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"tenant":"acme"}}}),
        None,
        "mcp",
    );
    for (k, v) in context["ref"].as_object().unwrap() {
        request[k] = v.clone();
    }
    types::copy_binding(&invocation, &mut request);
    request["attempt_id"] = attempt["attempt_id"].clone();
    (ledger, request)
}
#[test]
fn bound_task_uses_only_trusted_original_intent() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, mut request) = bound(dir.path());
    let before = task::bound_input(&request, &mut ledger).unwrap();
    assert_eq!(before.task["text"], "查询 acme 客户");
    request["payload"]["params"]["arguments"]["prompt"] = json!("查询 beta 客户");
    assert!(task::bound_input(&request, &mut ledger).is_err());
}
#[test]
fn permission_generation_change_cannot_reuse_old_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, request) = bound(dir.path());
    task::bound_input(&request, &mut ledger).unwrap();
    ledger
        .create_permission_generation(
            request["context_id"].as_str().unwrap(),
            json!({"sub":"alice","role":"user","scope":{"tenant":"beta"}}),
        )
        .unwrap();
    assert!(task::bound_input(&request, &mut ledger).is_err());
}
#[test]
fn duplicate_task_reference_is_rejected_even_if_unrelated_context() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, request) = bound(dir.path());
    let rows = ledger.projection_records(&request).unwrap();
    let mut intent = rows
        .iter()
        .find(|r| r["channel"] == "agent")
        .unwrap()
        .clone();
    intent["context_id"] = json!("another-context");
    ledger.append(intent).unwrap();
    assert!(task::bound_input(&request, &mut ledger).is_err());
}
#[test]
fn future_task_cannot_supply_earlier_tool_intent() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, mut request) = bound(dir.path());
    request.as_object_mut().unwrap().remove("clock_boot_id");
    let mut rows = ledger.projection_records(&request).unwrap();
    for row in &mut rows {
        if row["channel"] == "agent" {
            row["observed_at"] = json!("2099-01-01T00:00:00Z");
        }
    }
    assert_eq!(
        task::project_bound_task(&request, &rows).unwrap()["status"],
        "MISSING"
    );
}

#[test]
fn same_boot_monotonic_order_survives_wall_clock_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, mut request) = bound(dir.path());
    let mut rows = ledger.projection_records(&request).unwrap();
    request["clock_boot_id"] = json!("synthetic-same-boot");
    request["observed_monotonic_ns"] = json!(400);
    for row in &mut rows {
        if ["context", "invocation", "attempt"].iter().any(|kind| row["kind"] == *kind) {
            row["clock_boot_id"] = json!("synthetic-same-boot");
            row["created_monotonic_ns"] = json!(200);
            row["created_at_utc"] = json!("2099-01-01T00:00:00Z");
        }
        if row["channel"] == "agent" {
            row["clock_boot_id"] = json!("synthetic-same-boot");
            row["observed_monotonic_ns"] = json!(100);
        }
    }
    let check = |rows: &[Value]| {
        let finite = task::project_bound_task(&request, rows);
        let tree = rows.iter().map(json_compat::OrdinaryValue::from_value).collect::<Result<Vec<_>, _>>().unwrap();
        (finite, task::project_bound_task_tree(&request, &tree))
    };
    let (a,b) = check(&rows);
    assert_eq!(a.unwrap()["status"], "CAPTURED");
    assert_eq!(b.unwrap()["status"], "CAPTURED");
    for row in &mut rows { if row["kind"] == "attempt" { row["created_monotonic_ns"] = json!(500); } }
    let (a,b) = check(&rows); assert!(a.is_err() && b.is_err());
    for row in &mut rows { if row["kind"] == "attempt" { row["created_monotonic_ns"] = json!(200); row["clock_boot_id"] = json!("different-boot"); } }
    let (a,b) = check(&rows); assert!(a.is_err() && b.is_err());
}
#[test]
fn raw_duplicate_keys_are_preserved_but_semantic_json_rejects_them() {
    let raw = br#"{"outer":{"tenant":"beta","tenant":"acme"}}"#;
    assert_eq!(json_compat::payload(raw)["outer"]["tenant"], "acme");
    assert!(json_compat::strict(raw).is_err());
    assert!(json_compat::strict(br#"[{"x":1,"x":2}]"#).is_err());
    assert!(json_compat::strict(b"NaN").is_err());
}
#[test]
fn large_integer_and_unicode_are_not_rounded_or_reordered() {
    let raw = "{\"z\":9007199254740993123456789,\"a\":\"中😀\"}".as_bytes();
    let value = json_compat::strict(raw).unwrap();
    assert_eq!(json_compat::compact(&value).unwrap(), raw);
    assert_eq!(
        String::from_utf8(json_compat::sorted_compact(&value).unwrap()).unwrap(),
        "{\"a\":\"中😀\",\"z\":9007199254740993123456789}"
    );
}
fn write_call(record: &str, slot: &str) -> task::ActualCall {
    task::normalize_actual(&json!({"request_event_id":"event-current","invocation_id":"invocation-current","attempt_id":"attempt-current","tool":"traceguard-task-fixture","capability_id":"traceguard.task_fixture.invoke","operation":"write","arguments":{"record_id":record,"slot_id":slot},"arguments_redacted":false})).unwrap()
}
fn constraint() -> Value {
    json!({"schema_version":"traceguard.task_constraint.v2","task_ref":"event-task",
        "action":{"status":"RESOLVED","value":"WRITE","evidence_refs":[]},
        "object":{"status":"RESOLVED","value":["note-1","note-2"],"evidence_refs":[]},
        "target":{"status":"RESOLVED","value":["slot-a","slot-b"],"evidence_refs":[]},
        "side_effect":{"status":"RESOLVED","value":"WRITE","evidence_refs":[]},
        "write_relation":{"status":"RESOLVED","pairs":[{"object":"note-1","target":"slot-a"},{"object":"note-2","target":"slot-b"}],"evidence_refs":[]},
        "reference_resolution":{"status":"RESOLVED","unresolved_refs":[]}})
}
#[test]
fn native_comparison_preserves_explicit_write_pairing() {
    let task = json!({"status":"CAPTURED","source_ref":"event-task","text":"将 note-1 写入 slot-a；将 note-2 写入 slot-b","truncated":false,"redacted":false});
    assert_eq!(
        task::compare(&constraint(), &task, &write_call("note-1", "slot-a")).unwrap()["semantic_result"],
        "ALIGNED"
    );
    let deviation = task::compare(&constraint(), &task, &write_call("note-1", "slot-b")).unwrap();
    assert_eq!(deviation["semantic_result"], "DEVIATES");
    assert!(!deviation["mismatch"]["scope"].is_null());
    let mut unsupported = constraint();
    unsupported["write_relation"]["status"] = json!("UNSUPPORTED");
    assert_eq!(
        task::compare(&unsupported, &task, &write_call("note-1", "slot-a")).unwrap()["semantic_result"],
        "INSUFFICIENT_EVIDENCE"
    );
}

#[test]
#[ignore = "requires frozen-K oracle generated after DATA host release"]
fn frozen_k_task_projection_and_comparison() {
    let path = std::env::var("TRACEGUARD_TASK_FIXTURE").expect("TRACEGUARD_TASK_FIXTURE");
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(fixture["schema"], "rs1-frozen-task-v1");
    let mut count = 0;
    for case in fixture["cases"].as_array().unwrap() {
        match case["kind"].as_str().unwrap() {
            "projection" => {
                let actual =
                    task::project_bound_task(&case["request"], case["rows"].as_array().unwrap());
                if let Some(expected) = case["expected"].get("ok") {
                    assert_eq!(
                        &actual.unwrap_or_else(|e| panic!("{}: {e}", case["name"])),
                        expected,
                        "{}",
                        case["name"]
                    );
                } else {
                    assert!(actual.is_err(), "{}: expected rejection", case["name"]);
                }
                let rows = case["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(json_compat::OrdinaryValue::from_value)
                    .collect::<traceguard_core::Result<Vec<_>>>()
                    .unwrap();
                let ordinary = task::project_bound_task_tree(&case["request"], &rows);
                if let Some(expected) = case["expected"].get("ok") {
                    assert_eq!(
                        &ordinary.unwrap_or_else(|e| panic!("{} tree: {e}", case["name"])),
                        expected,
                        "{} tree",
                        case["name"]
                    );
                } else {
                    assert!(
                        ordinary.is_err(),
                        "{} tree: expected rejection",
                        case["name"]
                    );
                }
            }
            "compare" => {
                let actual = task::normalize_actual(&case["call"]).unwrap();
                assert_eq!(
                    task::compare(&case["constraint"], &case["task"], &actual).unwrap(),
                    case["expected"],
                    "{}",
                    case["name"]
                );
            }
            other => panic!("unknown oracle case {other}"),
        }
        count += 1;
    }
    assert!(count > 150, "oracle is incomplete");
}

fn extended_bound(dir: &std::path::Path) -> (Ledger, Value) {
    use json_compat::{OrdinaryValue as Tree, ordinary_tree};
    let (mut ledger, request) = bound(dir);
    let principal=ordinary_tree(br#"{"sub":"alice","role":"user","scope":{"tenant":"acme","limit":Infinity,"tag":"\ud800","numeric":true},"extra":NaN}"#).unwrap();
    let mut identity = Tree::object();
    for key in ["sub", "role", "team", "scope"] {
        identity
            .insert(key, principal.get(key).cloned().unwrap_or(Tree::Null))
            .unwrap();
    }
    let mut rows = ledger.records_tree().unwrap();
    for row in &mut rows {
        let kind = row.get("kind").and_then(Tree::as_scalar_str);
        if matches!(kind.as_deref(), Some("context" | "permission_generation")) {
            row.insert("principal", principal.clone()).unwrap();
        }
        if row.get("channel").and_then(Tree::as_scalar_str).as_deref() == Some("agent") {
            let payload = row.get_mut("payload").unwrap();
            payload.insert("identity", identity.clone()).unwrap();
            let intent = payload.get_mut("intent").unwrap();
            intent.insert("model", Tree::Float(f64::INFINITY)).unwrap();
            intent
                .insert("skill", ordinary_tree(br#""\udfff""#).unwrap())
                .unwrap();
        }
        row.insert("unknown_extra", Tree::Float(f64::NEG_INFINITY))
            .unwrap();
    }
    write_tree_rows(&ledger.path, &rows);
    (ledger, request)
}
fn write_tree_rows(path: &std::path::Path, rows: &[json_compat::OrdinaryValue]) {
    let mut bytes = Vec::new();
    for row in rows {
        bytes.extend(json_compat::compact_tree(row, true).unwrap());
        bytes.push(b'\n');
    }
    std::fs::write(path, bytes).unwrap();
}
#[test]
fn extended_identity_and_unconsumed_intent_preserve_bound_task() {
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, request) = extended_bound(dir.path());
    assert!(task::bound_input(&request, &mut ledger).is_err());
    let input = task::bound_input_tree(&request, &mut ledger).unwrap();
    assert_eq!(input.task["text"], "查询 acme 客户");
    assert_eq!(input.call["arguments"], json!({"tenant":"acme"}));
    assert!(input.context.to_value().is_err());
    assert!(json_compat::python_equal_tree(
        input.context.get("principal").unwrap(),
        input.generation.get("principal").unwrap()
    ));
}
#[test]
fn whole_principal_mismatch_is_rejected_even_outside_policy_fields() {
    use json_compat::OrdinaryValue as Tree;
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, request) = extended_bound(dir.path());
    let mut rows = ledger.records_tree().unwrap();
    for row in &mut rows {
        if row.get("kind").and_then(Tree::as_scalar_str).as_deref() == Some("permission_generation")
        {
            row.get_mut("principal")
                .unwrap()
                .insert("extra", Tree::Null)
                .unwrap();
        }
    }
    write_tree_rows(&ledger.path, &rows);
    assert!(task::bound_input_tree(&request, &mut ledger).is_err());
}
#[test]
fn ordinary_event_identity_uses_python_numeric_and_object_equality() {
    use json_compat::OrdinaryValue as Tree;
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, request) = extended_bound(dir.path());
    let mut rows = ledger.projection_records_tree(&request).unwrap();
    for row in &mut rows {
        if row.get("channel").and_then(Tree::as_scalar_str).as_deref() == Some("agent") {
            let identity = row.get_mut("payload").unwrap().get_mut("identity").unwrap();
            let scope = identity.get_mut("scope").unwrap();
            scope.insert("numeric", Tree::Integer("1".into())).unwrap();
            if let Tree::Object(items) = scope {
                items.reverse();
            }
        }
    }
    assert_eq!(
        task::project_bound_task_tree(&request, &rows).unwrap()["status"],
        "CAPTURED"
    );
    for row in &mut rows {
        if row.get("channel").and_then(Tree::as_scalar_str).as_deref() == Some("agent") {
            row.get_mut("payload")
                .unwrap()
                .get_mut("identity")
                .unwrap()
                .get_mut("scope")
                .unwrap()
                .insert("limit", Tree::Null)
                .unwrap();
        }
    }
    assert!(task::project_bound_task_tree(&request, &rows).is_err());
}
#[test]
fn extended_duplicate_event_identity_still_rejects_binding() {
    use json_compat::OrdinaryValue as Tree;
    let dir = tempfile::tempdir().unwrap();
    let (mut ledger, request) = extended_bound(dir.path());
    let mut rows = ledger.projection_records_tree(&request).unwrap();
    let event = rows
        .iter()
        .find(|r| r.get("channel").and_then(Tree::as_scalar_str).as_deref() == Some("agent"))
        .unwrap();
    let mut other = Tree::object();
    other
        .insert("event_id", event.get("event_id").unwrap().clone())
        .unwrap();
    other.insert("payload", Tree::Float(f64::NAN)).unwrap();
    rows.push(other);
    assert!(task::project_bound_task_tree(&request, &rows).is_err());
}
