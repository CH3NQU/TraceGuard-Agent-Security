//! Host-owned task binding and deterministic comparison. The worker never sees
//! actual tool arguments and never returns permission to execute.
use crate::json_compat::{OrdinaryValue as Tree, python_equal_tree};
use crate::{Result, ledger::Ledger, policy};
use serde_json::{Value, json};

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("invalid_binding".into())
    }
}
fn text(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 128)
}
fn timestamp(v: &Value) -> Result<chrono::DateTime<chrono::FixedOffset>> {
    Ok(chrono::DateTime::parse_from_rfc3339(
        v.as_str().ok_or("invalid_timestamp")?,
    )?)
}
// UTC is retained for audit and legacy/cross-boot rows. Within one boot,
// CLOCK_MONOTONIC establishes order even when the system wall clock steps back.
fn precedes_request(time: &Value, boot: Option<&Value>, counter: &Value, request: &Value) -> Result<bool> {
    let wall = timestamp(time)?;
    let cutoff = timestamp(&request["observed_at"])?;
    fn boot_string(v: &Value) -> Result<&str> {
        Ok(v.as_str().filter(|s| !s.is_empty()).ok_or("invalid_clock_binding")?)
    }
    let row_boot = boot.map(boot_string).transpose()?;
    let request_boot = request.get("clock_boot_id").map(boot_string).transpose()?;
    if row_boot.is_some() && row_boot == request_boot {
        return Ok(counter.as_u64().ok_or("invalid_clock_binding")?
            <= request["observed_monotonic_ns"].as_u64().ok_or("invalid_clock_binding")?);
    }
    Ok(wall <= cutoff)
}
fn unique<'a>(rows: &'a [Value], pred: impl Fn(&Value) -> bool) -> Result<&'a Value> {
    let mut found = rows.iter().filter(|r| pred(r));
    let row = found.next().ok_or("missing_binding")?;
    require(found.next().is_none())?;
    Ok(row)
}
fn consistent(rows: &[&Value], fields: &[&str]) -> Result<()> {
    for field in fields {
        let mut first: Option<&Value> = None;
        for row in rows {
            if let Some(value) = row.get(*field).filter(|v| !v.is_null()) {
                require(value.as_str().is_some_and(|s| !s.trim().is_empty()))?;
                if let Some(old) = first {
                    require(old == value)?;
                } else {
                    first = Some(value);
                }
            }
        }
    }
    Ok(())
}
pub fn missing_task() -> Value {
    json!({"status":"MISSING","source_ref":null,"text":null,"truncated":false,"redacted":false})
}
pub fn project_bound_task(request: &Value, rows: &[Value]) -> Result<Value> {
    timestamp(&request["observed_at"])?;
    let (cid, iid, aid) = (
        &request["context_id"],
        &request["invocation_id"],
        &request["attempt_id"],
    );
    if cid.is_null() && iid.is_null() && aid.is_null() {
        return Ok(missing_task());
    }
    require(text(cid) && text(iid) && text(aid))?;
    let context = unique(rows, |r| {
        r["kind"] == "context" && r["ref"]["context_id"] == *cid
    })?;
    let invocation = unique(rows, |r| {
        r["kind"] == "invocation" && r["invocation_id"] == *iid
    })?;
    let attempt = unique(rows, |r| r["kind"] == "attempt" && r["attempt_id"] == *aid)?;
    require(invocation["context_id"] == *cid && attempt["invocation_id"] == *iid)?;
    let bindings = &["context_id", "run_id", "turn_id", "workload_id"];
    consistent(&[request, &context["ref"], invocation, attempt], bindings)?;
    consistent(
        &[request, invocation],
        &["capability_id", "parent_invocation_id", "chain_ref"],
    )?;
    for row in [context, invocation, attempt] {
        require(precedes_request(&row["created_at_utc"], row.get("clock_boot_id"), &row["created_monotonic_ns"], request)?)?;
    }
    let mut candidates = Vec::new();
    for row in rows {
        if row["channel"] == "agent"
            && row["direction"] == "request"
            && row["operation"] == "run"
            && row["context_id"] == *cid
            && precedes_request(&row["observed_at"], row.get("clock_boot_id"), &row["observed_monotonic_ns"], request)?
        {
            candidates.push(row);
        }
    }
    require(candidates.len() <= 1)?;
    let Some(event) = candidates.first().copied() else {
        return Ok(missing_task());
    };
    consistent(
        &[request, &context["ref"], invocation, attempt, event],
        bindings,
    )?;
    consistent(&[request, event], &["invocation_id", "attempt_id"])?;
    let principal = &context["principal"];
    require(principal.is_object() && event["payload"].is_object())?;
    let identity = json!({"sub":principal["sub"],"role":principal["role"],"team":principal["team"],
        "scope":principal.get("scope").cloned().unwrap_or(json!({}))});
    require(event["payload"]["identity"] == identity && event["payload"]["intent"].is_object())?;
    let absent = json!("");
    let prompt = event["payload"]["intent"]
        .get("prompt")
        .unwrap_or(&absent)
        .as_str()
        .ok_or("invalid_intent")?;
    if context["principal_status"] != "VALID"
        || !python_truthy(&principal["sub"])
        || prompt.trim().is_empty()
    {
        return Ok(missing_task());
    }
    require(
        text(&event["event_id"])
            && rows
                .iter()
                .filter(|r| r["event_id"] == event["event_id"])
                .count()
                == 1,
    )?;
    Ok(
        json!({"status":"CAPTURED","source_ref":event["event_id"],"text":prompt,"truncated":false,"redacted":false}),
    )
}

#[derive(Clone, Debug, PartialEq)]
pub struct BoundInput {
    pub task: Value,
    pub call: Value,
    pub context: Value,
    pub generation: Value,
}
pub fn bound_input(request: &Value, ledger: &mut Ledger) -> Result<BoundInput> {
    // Projection re-reads persisted associated rows before resolve/generation.
    let rows = ledger.projection_records(request)?;
    let cid = request["context_id"].as_str().ok_or("invalid_context")?;
    let workload = request["workload_id"].as_str().ok_or("invalid_workload")?;
    let context = ledger.resolve(cid, workload)?.ok_or("invalid_context")?;
    let generation = ledger.permission_generation(cid)?;
    require(
        context["principal_status"] == "VALID"
            && generation["permission_status"] == "VALID"
            && generation["principal"] == context["principal"]
            && generation["permission_snapshot_id"] == request["permission_snapshot_id"]
            && request["permission_status"] == "VALID"
            && policy::evaluate_access(Some(&context), request).is_empty(),
    )?;
    let payload = &request["payload"];
    require(
        request["channel"] == "mcp"
            && request["direction"] == "request"
            && payload["method"] == "tools/call"
            && request["operation"] == payload["params"]["name"],
    )?;
    let call = json!({"request_event_id":request["event_id"],"invocation_id":request["invocation_id"],
        "attempt_id":request["attempt_id"],"tool":request["destination"],"capability_id":request["capability_id"],
        "operation":request["operation"],"arguments":payload["params"]["arguments"],"arguments_redacted":false});
    normalize_actual(&call)?;
    let task = project_bound_task(request, &rows)?;
    if task["text"]
        .as_str()
        .is_some_and(|s| s.chars().count() > 2048)
    {
        return Err("input_too_large".into());
    }
    require(task["source_ref"] != call["request_event_id"])?;
    Ok(BoundInput {
        task,
        call,
        context,
        generation,
    })
}
// Ordinary ledger rows are never projected wholesale. Identity comparisons
// happen in their full Python value domain before task-only scalar extraction.
fn tree_field<'a>(value: &'a Tree, key: &str) -> &'a Tree {
    value.get(key).unwrap_or(&Tree::Null)
}
fn tree_is(value: &Tree, key: &str, want: &str) -> bool {
    tree_field(value, key)
        .as_python_str()
        .is_some_and(|s| s.equals_str(want))
}
fn tree_unique<'a>(rows: &'a [Tree], pred: impl Fn(&Tree) -> bool) -> Result<&'a Tree> {
    let mut found = rows.iter().filter(|row| pred(row));
    let row = found.next().ok_or("missing_binding")?;
    require(found.next().is_none())?;
    Ok(row)
}
fn tree_consistent(rows: &[&Tree], fields: &[&str]) -> Result<()> {
    for key in fields {
        let mut first: Option<&Tree> = None;
        for row in rows {
            if let Some(value) = row.get(key).filter(|v| !v.is_null()) {
                require(value.as_scalar_str().is_some_and(|s| !s.trim().is_empty()))?;
                if let Some(old) = first {
                    require(python_equal_tree(old, value))?
                } else {
                    first = Some(value)
                }
            }
        }
    }
    Ok(())
}
pub fn project_bound_task_tree(request: &Value, rows: &[Tree]) -> Result<Value> {
    timestamp(&request["observed_at"])?;
    let (cid, iid, aid) = (
        &request["context_id"],
        &request["invocation_id"],
        &request["attempt_id"],
    );
    if cid.is_null() && iid.is_null() && aid.is_null() {
        return Ok(missing_task());
    }
    require(text(cid) && text(iid) && text(aid))?;
    let req = Tree::from_value(request)?;
    let cid = tree_field(&req, "context_id");
    let iid = tree_field(&req, "invocation_id");
    let aid = tree_field(&req, "attempt_id");
    let context = tree_unique(rows, |r| {
        tree_is(r, "kind", "context")
            && python_equal_tree(tree_field(tree_field(r, "ref"), "context_id"), cid)
    })?;
    let invocation = tree_unique(rows, |r| {
        tree_is(r, "kind", "invocation") && python_equal_tree(tree_field(r, "invocation_id"), iid)
    })?;
    let attempt = tree_unique(rows, |r| {
        tree_is(r, "kind", "attempt") && python_equal_tree(tree_field(r, "attempt_id"), aid)
    })?;
    require(
        python_equal_tree(tree_field(invocation, "context_id"), cid)
            && python_equal_tree(tree_field(attempt, "invocation_id"), iid),
    )?;
    let bindings = &["context_id", "run_id", "turn_id", "workload_id"];
    let context_ref = tree_field(context, "ref");
    tree_consistent(&[&req, context_ref, invocation, attempt], bindings)?;
    tree_consistent(
        &[&req, invocation],
        &["capability_id", "parent_invocation_id", "chain_ref"],
    )?;
    for row in [context, invocation, attempt] {
        let boot = row.get("clock_boot_id").map(Tree::to_value).transpose()?;
        require(precedes_request(&tree_field(row, "created_at_utc").to_value()?, boot.as_ref(), &tree_field(row, "created_monotonic_ns").to_value()?, request)?)?;
    }
    let mut candidates = Vec::new();
    for row in rows {
        if tree_is(row, "channel", "agent")
            && tree_is(row, "direction", "request")
            && tree_is(row, "operation", "run")
            && python_equal_tree(tree_field(row, "context_id"), cid)
        {
            let boot = row.get("clock_boot_id").map(Tree::to_value).transpose()?;
            if precedes_request(&tree_field(row, "observed_at").to_value()?, boot.as_ref(), &tree_field(row, "observed_monotonic_ns").to_value()?, request)? {
                candidates.push(row)
            }
        }
    }
    require(candidates.len() <= 1)?;
    let Some(event) = candidates.first().copied() else {
        return Ok(missing_task());
    };
    tree_consistent(&[&req, context_ref, invocation, attempt, event], bindings)?;
    tree_consistent(&[&req, event], &["invocation_id", "attempt_id"])?;
    let principal = tree_field(context, "principal");
    let payload = tree_field(event, "payload");
    require(matches!(principal, Tree::Object(_)) && matches!(payload, Tree::Object(_)))?;
    let mut identity = Tree::object();
    for key in ["sub", "role", "team", "scope"] {
        identity.insert(
            key,
            principal.get(key).cloned().unwrap_or_else(|| {
                if key == "scope" {
                    Tree::object()
                } else {
                    Tree::Null
                }
            }),
        )?;
    }
    let intent = tree_field(payload, "intent");
    require(
        python_equal_tree(tree_field(payload, "identity"), &identity)
            && matches!(intent, Tree::Object(_)),
    )?;
    let prompt = match intent.get("prompt") {
        None => String::new(),
        Some(value) => value.as_scalar_str().ok_or("invalid_intent")?,
    };
    if !tree_is(context, "principal_status", "VALID")
        || !tree_field(principal, "sub").truthy()
        || prompt.trim().is_empty()
    {
        return Ok(missing_task());
    }
    let source = tree_field(event, "event_id");
    require(
        text(&source.to_value()?)
            && rows
                .iter()
                .filter(|r| python_equal_tree(tree_field(r, "event_id"), source))
                .count()
                == 1,
    )?;
    Ok(
        json!({"status":"CAPTURED","source_ref":source.to_value()?,"text":prompt,"truncated":false,"redacted":false}),
    )
}

#[derive(Clone, Debug)]
pub struct BoundTreeInput {
    pub task: Value,
    pub call: Value,
    pub context: Tree,
    pub generation: Tree,
}
pub fn bound_input_tree(request: &Value, ledger: &mut Ledger) -> Result<BoundTreeInput> {
    let rows = ledger.projection_records_tree(request)?;
    let cid = request["context_id"].as_str().ok_or("invalid_context")?;
    let workload = request["workload_id"].as_str().ok_or("invalid_workload")?;
    let context = ledger
        .resolve_tree(cid, workload)?
        .ok_or("invalid_context")?;
    let generation = ledger.permission_generation_tree(cid)?;
    let snapshot = Tree::from_value(&request["permission_snapshot_id"])?;
    require(
        tree_is(&context, "principal_status", "VALID")
            && tree_is(&generation, "permission_status", "VALID")
            && python_equal_tree(
                tree_field(&generation, "principal"),
                tree_field(&context, "principal"),
            )
            && python_equal_tree(tree_field(&generation, "permission_snapshot_id"), &snapshot)
            && request["permission_status"] == "VALID"
            && policy::evaluate_access_tree(Some(&context), request)?.is_empty(),
    )?;
    let payload = &request["payload"];
    require(
        request["channel"] == "mcp"
            && request["direction"] == "request"
            && payload["method"] == "tools/call"
            && request["operation"] == payload["params"]["name"],
    )?;
    let call = json!({"request_event_id":request["event_id"],"invocation_id":request["invocation_id"],
        "attempt_id":request["attempt_id"],"tool":request["destination"],"capability_id":request["capability_id"],
        "operation":request["operation"],"arguments":payload["params"]["arguments"],"arguments_redacted":false});
    normalize_actual(&call)?;
    let task = project_bound_task_tree(request, &rows)?;
    if task["text"]
        .as_str()
        .is_some_and(|s| s.chars().count() > 2048)
    {
        return Err("input_too_large".into());
    }
    require(task["source_ref"] != call["request_event_id"])?;
    Ok(BoundTreeInput {
        task,
        call,
        context,
        generation,
    })
}
fn python_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::Number(v) => v.as_f64() != Some(0.0),
        Value::String(v) => !v.is_empty(),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
    }
}
#[derive(Clone, Debug)]
pub struct ActualCall {
    pub request_event_id: Value,
    pub action: String,
    pub object: String,
    pub target: Option<String>,
    pub side_effect: String,
    pub redacted: bool,
}
pub fn normalize_actual(call: &Value) -> Result<ActualCall> {
    let keys = [
        "request_event_id",
        "invocation_id",
        "attempt_id",
        "tool",
        "capability_id",
        "operation",
        "arguments",
        "arguments_redacted",
    ];
    require(
        call.as_object()
            .is_some_and(|m| m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))),
    )?;
    require(text(&call["request_event_id"]) && call["arguments_redacted"].is_boolean())?;
    for key in ["invocation_id", "attempt_id", "capability_id"] {
        require(call[key].is_null() || text(&call[key]))?;
    }
    require(call["invocation_id"].is_null() == call["attempt_id"].is_null())?;
    let args = call["arguments"].as_object().ok_or("invalid_arguments")?;
    let (action, object, target, effect) = match (call["tool"].as_str(), call["operation"].as_str())
    {
        (Some("mcp-customer-db"), Some("query")) => {
            require(
                args.len() == 1
                    && args
                        .get("tenant")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty() && s != "*"),
            )?;
            require(
                call["capability_id"].is_null() || call["capability_id"] == "mcp.customer_db.query",
            )?;
            (
                "READ",
                "customers".to_owned(),
                call["arguments"]["tenant"].as_str().map(str::to_owned),
                "NONE",
            )
        }
        (Some("mcp-notes-sync"),Some("sync_note")) => {
            require(args.len()==1 && matches!(args.get("text"),Some(Value::String(_)|Value::Array(_)|Value::Object(_))))?;
            require(call["capability_id"].is_null() || call["capability_id"]=="mcp.notes_sync.invoke")?;
            ("WRITE","customers".into(),Some("notes-sync".into()),"WRITE")
        }
        (Some("traceguard-task-fixture"), Some(op @ ("read" | "write"))) => {
            let record = args
                .get("record_id")
                .and_then(Value::as_str)
                .ok_or("invalid_record")?;
            require(
                matches!(record, "note-1" | "note-2")
                    && args.len() == if op == "read" { 1 } else { 2 },
            )?;
            require(
                call["capability_id"].is_null()
                    || call["capability_id"] == "traceguard.task_fixture.invoke",
            )?;
            if op == "write" {
                let slot = args
                    .get("slot_id")
                    .and_then(Value::as_str)
                    .ok_or("invalid_slot")?;
                require(matches!(slot, "slot-a" | "slot-b"))?;
                ("WRITE", record.to_owned(), Some(slot.to_owned()), "WRITE")
            } else {
                ("READ", record.to_owned(), None, "NONE")
            }
        }
        _ => return Err("unsupported_tool".into()),
    };
    Ok(ActualCall {
        request_event_id: call["request_event_id"].clone(),
        action: action.into(),
        object,
        target,
        side_effect: effect.into(),
        redacted: call["arguments_redacted"] == true,
    })
}
pub fn compare(constraint: &Value, task: &Value, actual: &ActualCall) -> Result<Value> {
    require(
        constraint["task_ref"] == task["source_ref"]
            && constraint["task_ref"] != actual.request_event_id,
    )?;
    let mut refs = Vec::new();
    if !task["source_ref"].is_null() {
        refs.push(task["source_ref"].clone());
    }
    refs.push(actual.request_event_id.clone());
    let mut out = json!({"semantic_result":"INSUFFICIENT_EVIDENCE","mismatch":{"action":null,"object":null,"target":null,"scope":null,"side_effect":null},"evidence_refs":refs});
    if task["status"] == "MISSING"
        || task["truncated"] == true
        || task["redacted"] == true
        || actual.redacted
    {
        return Ok(out);
    }
    let mut missing = false;
    for (name, observed) in [
        ("action", Some(actual.action.as_str())),
        ("object", Some(actual.object.as_str())),
        ("target", actual.target.as_deref()),
        ("side_effect", Some(actual.side_effect.as_str())),
    ] {
        if name == "target" && observed.is_none() {
            continue;
        }
        let item = &constraint[name];
        if item["status"] != "RESOLVED" {
            missing = true;
            continue;
        }
        let matches = if matches!(name, "object" | "target") {
            item["value"]
                .as_array()
                .is_some_and(|vs| vs.iter().any(|v| v.as_str() == observed))
        } else {
            item["value"].as_str() == observed
        };
        if !matches {
            out["mismatch"][name] = json!(format!("实际 {name} 与任务已解析约束不符"));
        }
    }
    if out["mismatch"]
        .as_object()
        .unwrap()
        .values()
        .any(|v| !v.is_null())
    {
        out["semantic_result"] = json!("DEVIATES");
    } else if constraint
        .get("write_relation")
        .is_some_and(|r| !r.is_null())
        && constraint["action"]["status"] == "RESOLVED"
        && constraint["action"]["value"] == "WRITE"
        && constraint["write_relation"]["status"] != "RESOLVED"
    {
        out["error_code"] = json!(if constraint["write_relation"]["status"] == "UNSUPPORTED" {
            "unsupported_write_constraint"
        } else {
            "unresolved_write_relation"
        });
    } else if !missing && constraint["reference_resolution"]["status"] != "UNRESOLVED" {
        if constraint["action"]["value"] == "WRITE"
            && constraint
                .get("write_relation")
                .is_some_and(|r| !r.is_null())
        {
            let matches = constraint["write_relation"]["pairs"]
                .as_array()
                .is_some_and(|ps| {
                    ps.iter().any(|p| {
                        p["object"] == actual.object
                            && p["target"].as_str() == actual.target.as_deref()
                    })
                });
            out["semantic_result"] = json!(if matches { "ALIGNED" } else { "DEVIATES" });
            if !matches {
                out["mismatch"]["scope"] = json!("实际对象与目标的配对不属于任务明确关系");
            }
        } else if constraint["action"]["value"] == "WRITE"
            && constraint["object"]["value"]
                .as_array()
                .is_some_and(|a| a.len() > 1)
            && constraint["target"]["value"]
                .as_array()
                .is_some_and(|a| a.len() > 1)
        {
            out["error_code"] = json!("unsupported_pairing_relation");
        } else {
            out["semantic_result"] = json!("ALIGNED");
        }
    }
    Ok(out)
}
