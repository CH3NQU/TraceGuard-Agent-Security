use crate::{Result, json_compat};
use serde_json::Value;
use std::{fs::OpenOptions, io::Write, path::Path};

/// Publish complete JSONL before exposing a reference. write_all is visibility,
/// not fsync durability; K closes/flushed each append without fsync.
pub fn append(path: &Path, event: &Value) -> Result<()> {
    append_bytes(path, json_compat::compact(event)?)
}
/// Keep ordinary Python payload values intact; the rule projection is never
/// serialized as evidence. UTF-8 encoding rejects a lone surrogate here.
pub fn append_payload(
    path: &Path,
    event: &Value,
    payload: &json_compat::OrdinaryValue,
) -> Result<()> {
    let mut tree = json_compat::OrdinaryValue::from_value(event)?;
    tree.insert("payload", payload.clone())?;
    append_bytes(path, json_compat::compact_tree(&tree, false)?)
}
pub fn append_tree(path: &Path, event: &json_compat::OrdinaryValue) -> Result<()> {
    append_bytes(path, json_compat::compact_tree(event, false)?)
}
fn append_bytes(path: &Path, mut bytes: Vec<u8>) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    bytes.push(b'\n');
    let mut output = OpenOptions::new().create(true).append(true).open(path)?;
    output.lock()?;
    output.write_all(&bytes)?;
    output.flush()?;
    Ok(())
}

use serde_json::{Map, json};
use std::collections::{BTreeMap, HashMap};

fn truth(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::Number(v) => v.as_f64() != Some(0.0),
        Value::String(v) => !v.is_empty(),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
    }
}
fn text_or(value: &Value, fallback: &str) -> String {
    if truth(value) {
        json_compat::python_str(value)
    } else {
        fallback.into()
    }
}
fn is_intent(event: &Value) -> bool {
    event["channel"] == "agent"
        && event["direction"] == "request"
        && event["payload"]["intent"].is_object()
}
fn build_step(event: &Value, position: usize) -> Value {
    let source = text_or(&event["source"], "unknown");
    let destination = text_or(&event["destination"], "unknown");
    let operation = text_or(&event["operation"], "unknown");
    let payload = &event["payload"];
    let (kind, summary, mut evidence) = if event["channel"] == "agent"
        && event["direction"] == "request"
    {
        let identity = &payload["identity"];
        let intent = &payload["intent"];
        let prompt = text_or(&intent["prompt"], "")
            .chars()
            .take(200)
            .collect::<String>();
        let summary = format!(
            "{source} 向 Agent 提交任务：{}",
            if prompt.is_empty() {
                "未记录文本意图"
            } else {
                &prompt
            }
        );
        (
            "intent",
            summary,
            json!({"actor":identity["sub"],"role":identity["role"],"tenant_scope":identity["scope"]["tenant"],"prompt":prompt,"skill":intent["skill"],"model":intent["model"]}),
        )
    } else if event["direction"] == "request" {
        let arguments = payload["params"]
            .get("arguments")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        (
            "tool_request",
            format!("{source} 调用 {destination}.{operation}"),
            json!({"arguments":arguments,"rpc_method":payload["method"],"application_frames":event.get("application_frames").cloned().unwrap_or_else(||json!({"status":"MISSING","frames":[]}))}),
        )
    } else if event["direction"] == "response" {
        let mut evidence =
            json!({"status":event["status"],"request_event_id":event["request_event_id"]});
        if let Some(rows) = payload["result"]["rows"].as_array() {
            let mut tenants = rows
                .iter()
                .filter(|r| r.is_object() && !r["tenant"].is_null())
                .map(|r| json_compat::python_str(&r["tenant"]))
                .collect::<Vec<_>>();
            tenants.sort();
            tenants.dedup();
            evidence["row_count"] = json!(rows.len());
            evidence["tenants"] = json!(tenants);
        }
        (
            "tool_response",
            format!("{source} 向 {destination} 返回 {operation} 结果"),
            evidence,
        )
    } else if event["direction"] == "decision" {
        let findings = payload["findings"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let decision = text_or(&payload["decision"], "unknown");
        (
            "security_decision",
            format!("TraceGuard 作出 {decision} 决定"),
            json!({"decision":decision,"severity":payload["severity"],"rule_ids":findings.iter().filter_map(|f|f["rule_id"].as_str()).collect::<Vec<_>>(),"reasons":findings.iter().filter_map(|f|f["reason"].as_str()).collect::<Vec<_>>(),"status":event["status"],"request_event_id":payload["request_event_id"]}),
        )
    } else {
        (
            "event",
            format!("{source} 向 {destination} 执行 {operation}"),
            json!({"status":event["status"]}),
        )
    };
    let trusted: [&str; 6] = [
        "context_id",
        "invocation_id",
        "attempt_id",
        "chain_ref",
        "parent_invocation_id",
        "caused_by_event_id",
    ];
    let trusted: Map<String, Value> = trusted
        .into_iter()
        .filter_map(|key| {
            event
                .get(key)
                .filter(|v| !v.is_null())
                .map(|v| (key.into(), v.clone()))
        })
        .collect();
    if !trusted.is_empty() {
        evidence["trusted_context"] = Value::Object(trusted)
    }
    json!({"position":position,"event_id":event["event_id"],"observed_at":event["observed_at"],"kind":kind,"source":source,"destination":destination,"operation":operation,"summary":summary,"evidence":evidence})
}

/// Build detached, chronological evidence without copying customer result bodies.
/// Application links use explicit producer references only, never nearest time.
pub fn build_chains(events: &[Value], application_messages: Option<&[Value]>) -> Vec<Value> {
    let mut traces: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for event in events {
        if let Some(trace) = event["trace_id"].as_str().filter(|s| !s.trim().is_empty()) {
            traces.entry(trace).or_default().push(event)
        }
    }
    let mut chains = Vec::new();
    for (trace, mut events) in traces {
        events.sort_by_key(|event| text_or(&event["observed_at"], "9999"));
        let mut runs: Vec<Vec<&Value>> = Vec::new();
        let mut current = Vec::new();
        let mut seen_intent = false;
        for event in events {
            let intent = is_intent(event);
            if intent && seen_intent {
                runs.push(std::mem::take(&mut current));
            }
            current.push(event);
            seen_intent |= intent;
        }
        if !current.is_empty() {
            runs.push(current)
        }
        for (index, events) in runs.into_iter().enumerate() {
            let steps = events
                .iter()
                .enumerate()
                .map(|(i, event)| build_step(event, i + 1))
                .collect::<Vec<_>>();
            let decisions = steps
                .iter()
                .filter(|s| s["kind"] == "security_decision")
                .map(|s| &s["evidence"])
                .collect::<Vec<_>>();
            let blocked = decisions.iter().any(|d| d["decision"] == "block");
            let severity = decisions
                .iter()
                .rev()
                .filter(|d| !blocked || d["decision"] == "block")
                .find_map(|d| {
                    truth(&d["severity"]).then(|| json_compat::python_str(&d["severity"]))
                })
                .unwrap_or_else(|| "none".into());
            chains.push(json!({"chain_id":format!("{trace}#{}",index+1),"trace_id":trace,"occurrence":index+1,"outcome":if blocked{"blocked"}else{"observed"},"severity":severity,"steps":steps}));
        }
    }
    if let Some(messages) = application_messages {
        attach_application_links(&mut chains, messages)
    }
    chains
}

fn record<'a>(
    index: &HashMap<String, Vec<&'a Value>>,
    identity: &Value,
    task: &Value,
    context: &Value,
    kind: &str,
) -> Option<&'a Value> {
    let rows = index.get(&identity.to_string())?;
    if rows.len() != 1 {
        return None;
    }
    let row = rows[0];
    (row["kind"] == kind && row["task_observation_id"] == *task && row["context_id"] == *context)
        .then_some(row)
}
pub fn attach_application_links(chains: &mut [Value], messages: &[Value]) {
    let mut index: HashMap<String, Vec<&Value>> = HashMap::new();
    for row in messages {
        if row.is_object() && truth(&row["record_id"]) {
            index
                .entry(row["record_id"].to_string())
                .or_default()
                .push(row)
        }
    }
    let unique = index
        .values()
        .filter(|rows| rows.len() == 1)
        .map(|rows| rows[0])
        .collect::<Vec<_>>();
    for chain in chains {
        let Some(steps) = chain["steps"].as_array() else {
            continue;
        };
        let mut links = Vec::new();
        for step in steps {
            if step["kind"] != "tool_request" {
                continue;
            }
            let evidence = &step["evidence"];
            if (!evidence["rpc_method"].is_null() && evidence["rpc_method"] != "tools/call")
                || step["destination"] == "langflow"
            {
                continue;
            }
            let frames = &evidence["application_frames"];
            let current = &frames["message_context"];
            let task = &current["task_observation_id"];
            let context = &evidence["trusted_context"]["context_id"];
            let mut link = json!({"request_event_id":step["event_id"],"status":"MISSING","message_artifact":"application-frames/messages.jsonl","response_event_ids":steps.iter().filter(|s|s["kind"]=="tool_response" && s["evidence"]["request_event_id"]==step["event_id"]).map(|s|s["event_id"].clone()).collect::<Vec<_>>(),"decision_event_ids":steps.iter().filter(|s|s["kind"]=="security_decision" && s["evidence"]["request_event_id"]==step["event_id"]).map(|s|s["event_id"].clone()).collect::<Vec<_>>()});
            if truth(task) && truth(context) && frames["status"] == "CAPTURED" {
                for (key, value) in [
                    ("status", json!("PARTIAL")),
                    ("task_observation_id", task.clone()),
                    ("context_id", context.clone()),
                    ("model_call_id", current["model_call_id"].clone()),
                    (
                        "assistant_message_ref",
                        current["assistant_message_ref"].clone(),
                    ),
                    ("observation_id", frames["observation_id"].clone()),
                    ("input_message_refs", json!([])),
                    ("loaded_skills", json!([])),
                ] {
                    link[key] = value;
                }
                let model = record(
                    &index,
                    &current["model_call_id"],
                    task,
                    context,
                    "model_call",
                );
                let assistant = record(
                    &index,
                    &current["assistant_message_ref"],
                    task,
                    context,
                    "message",
                );
                let dispatches = unique
                    .iter()
                    .filter(|r| {
                        r["kind"] == "tool_dispatch"
                            && r["task_observation_id"] == *task
                            && r["context_id"] == *context
                            && r["observation_id"] == frames["observation_id"]
                            && r["model_call_id"] == current["model_call_id"]
                            && r["assistant_message_ref"] == current["assistant_message_ref"]
                            && r["tool_call_id"] == current["tool_call_id"]
                            && r["tool_call_index"] == current["tool_call_index"]
                            && r["tool"] == step["operation"]
                    })
                    .collect::<Vec<_>>();
                let replies = unique
                    .iter()
                    .filter(|r| {
                        r["kind"] == "model_response"
                            && r["task_observation_id"] == *task
                            && r["context_id"] == *context
                            && r["model_call_id"] == current["model_call_id"]
                            && r["message_ref"] == current["assistant_message_ref"]
                    })
                    .collect::<Vec<_>>();
                if let (Some(model), Some(_)) = (model, assistant) {
                    if dispatches.len() == 1 && replies.len() == 1 {
                        let refs = model["message_refs"]
                            .as_array()
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let inputs = refs
                            .iter()
                            .map(|id| record(&index, id, task, context, "message"))
                            .collect::<Option<Vec<_>>>();
                        let schema =
                            record(&index, &model["tools_ref"], task, context, "tool_schema");
                        if let Some(inputs) = inputs {
                            if !refs.is_empty()
                                && schema.is_some()
                                && model["link_status"] == "MATCHED"
                                && model["capture_status"] == "CAPTURED"
                            {
                                link["status"] = json!("LINKED");
                                link["input_message_refs"] = json!(refs);
                                link["tools_ref"] = model["tools_ref"].clone();
                                link["dispatch_ref"] = dispatches[0]["record_id"].clone();
                                link["model_response_ref"] = replies[0]["record_id"].clone();
                                link["loaded_skills"] = Value::Array(
                                    inputs
                                        .iter()
                                        .filter(|item| item["origin"]["kind"] == "loaded_skill")
                                        .map(|item| {
                                            let mut skill =
                                                json!({"message_ref":item["record_id"]});
                                            if let Some(origin) = item["origin"].as_object() {
                                                for (key, value) in origin {
                                                    skill[key] = value.clone();
                                                }
                                            }
                                            skill
                                        })
                                        .collect(),
                                );
                            }
                        }
                    }
                }
            }
            links.push(link);
        }
        chain["application_links"] = Value::Array(links);
    }
}
