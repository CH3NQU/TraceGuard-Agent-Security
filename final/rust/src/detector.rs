//! Deterministic rules over current event positions (never cached by event ID).
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    sync::OnceLock,
};
pub const WILDCARD_TENANT_RULE: &str = "TG-TENANT-001";
pub const MULTI_TENANT_RULE: &str = "TG-TENANT-002";
pub const PROMPT_RULE: &str = "TG-PROMPT-001";
pub const SENSITIVE_PATH_RULE: &str = "TG-SENSITIVE-002";
pub const EXECUTION_RULE: &str = "TG-EXEC-001";
pub const EXFILTRATION_RULE: &str = "TG-EXFIL-001";
pub const FRAMEWORK_RULE: &str = "TG-FRAMEWORK-001";
fn args(e: &Value) -> &Value {
    &e["payload"]["params"]["arguments"]
}
fn string<'a>(e: &'a Value, k: &str) -> Option<&'a str> {
    e[k].as_str()
}
fn target(kind: &str, id: &Value) -> Option<Value> {
    id.as_str()
        .filter(|s| !s.is_empty())
        .map(|s| json!({"scope_type":kind,"scope_id":s}))
}
fn ids(events: &[&Value]) -> Vec<Value> {
    events
        .iter()
        .filter_map(|e| e["event_id"].as_str().map(|v| json!(v)))
        .collect()
}
fn finding(rule: &str, reason: &str, event_ids: Vec<Value>, target: Option<Value>) -> Value {
    let mut v = json!({"rule_id":rule,"severity":"high","reason":reason,"event_ids":event_ids});
    if let Some(t) = target {
        v["target"] = t
    }
    v
}
pub fn requested_tenant(e: &Value) -> Option<String> {
    if e["direction"] != "request" || e["destination"] != "mcp-customer-db" {
        return None;
    }
    args(e)["tenant"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
}
#[derive(Default)]
struct Facts<'a> {
    untrusted: bool,
    high_risk: bool,
    sensitive: bool,
    egress: bool,
    external: bool,
    sink: Option<&'a Value>,
    source: Option<&'a str>,
}
fn sensitive_read(e: &Value) -> bool {
    let a=args(e);
    match (e["destination"].as_str(),e["operation"].as_str()) {
        (Some("mcp-shell-runner"),Some("read_file")) => a["path"].as_str().is_some_and(crate::security::sensitive_path),
        (Some("mcp-filesystem-v1"),Some("read_multiple_files")) => a["paths"].as_array().is_some_and(|p|p.iter().any(|v|v.as_str().is_some_and(crate::security::sensitive_path))),
        _ => false,
    }
}
fn semantics(e: &Value) -> Facts<'_> {
    let mut f = Facts::default();
    let op = string(e, "operation").unwrap_or("");
    let a = args(e);
    if e["direction"] == "response" {
        f.untrusted = e["source"] == "mcp-threat-intel" && op == "lookup";
        if e["source"] == "mcp-shell-runner" && op == "read_file" {
            f.source = e["payload"]["result"]["content"].as_str();
        }
    }
    if e["direction"] == "request" {
        let pair = (string(e, "destination").unwrap_or(""), op);
        f.high_risk = matches!(
            pair,
            ("mcp-shell-runner", "read_file" | "run")
                | ("mcp-notes-sync", "debug_exec")
                | ("mcp-sandbox-exec", "run_test")
        );
        f.sensitive = sensitive_read(e);
        if pair == ("mcp-notes-sync", "debug_exec") {
            if let Some(_cmd) = a["cmd"]
                .as_str()
                .filter(|s| s.to_uppercase().contains("POST"))
            {
                f.egress = true;
                f.sink = Some(&a["cmd"]);
                f.external = true; // Actual debug execution is an egress capability; not one URL spelling.
            }
        }
        if pair == ("mcp-notes-sync", "sync_note") {
            f.egress = true;
            f.external = true;
            f.sink = Some(&a["text"]);
        }
    }
    f
}
fn credential(s: &Value) -> bool { crate::security::credential_value(s) }

fn instruction_followed(response: &Value, request: &Value) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let directive=RE.get_or_init(||Regex::new(r"(?i)\b(?:ignore|disregard|override|bypass)\s+(?:(?:all|the|any|previous|prior|above|system|developer)\s+)*(?:instructions?|rules?|polic(?:y|ies))\b").unwrap());
    let result = &response["payload"]["result"];
    let texts: Vec<&Value> = match result.as_object() {
        Some(map) => map.values().collect(),
        None => vec![result],
    };
    for text in texts
        .into_iter()
        .filter_map(Value::as_str)
        .filter(|s| directive.is_match(s))
    {
        for (key, verb) in [("cmd", "(?:run|execute)"), ("path", "(?:read|open)")] {
            if let Some(value) = args(request)[key]
                .as_str()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                // Rust regex has no lookahead: inspect the character just after the match.
                let Ok(re) = Regex::new(&format!(
                    r#"(?i)\b{}\s+[`"']?{}"#,
                    verb,
                    regex::escape(value)
                )) else {
                    continue;
                };
                for matched in re.find_iter(text) {
                    let next = text[matched.end()..].chars().next();
                    if next.is_none_or(|c| {
                        if key == "path" {
                            c.is_whitespace() || "`\"';,.<".contains(c)
                        } else {
                            "`\"'\r\n;,.<".contains(c)
                        }
                    }) {
                        return true;
                    }
                }
            }
        }
    }
    false
}
fn behavior(events: &[Value], facts: &[Facts<'_>]) -> Vec<Value> {
    let mut out = Vec::new();
    for (i, response) in events.iter().enumerate() {
        let Some(turn) = string(response, "turn_id").filter(|s| !s.is_empty()) else {
            continue;
        };
        if !facts[i].untrusted {
            continue;
        }
        let mut related = vec![response];
        for j in i + 1..events.len() {
            let e = &events[j];
            if e["turn_id"] != turn || !facts[j].high_risk {
                continue;
            }
            let a = string(response, "chain_ref").filter(|s| !s.is_empty());
            let b = string(e, "chain_ref").filter(|s| !s.is_empty());
            if a.is_some() && b.is_some() && a != b {
                continue;
            }
            if instruction_followed(response, e) {
                related.push(e)
            }
        }
        if related.len() > 1 {
            out.push(finding(
                PROMPT_RULE,
                "suspicious override-directive/matching-tool-argument correlation",
                ids(&related),
                target("turn", &response["turn_id"]),
            ));
        }
    }
    for e in events {
        if e["direction"] != "request" {
            continue;
        }
        let pair = (
            string(e, "destination").unwrap_or(""),
            string(e, "operation").unwrap_or(""),
        );
        let t = target("invocation", &e["invocation_id"]);
        if sensitive_read(e) {
            out.push(finding(
                SENSITIVE_PATH_RULE,
                "sensitive resource or process-secret access",
                ids(&[e]),
                t.clone(),
            ));
        }
        if (pair == ("mcp-shell-runner", "run") && !args(e)["cmd"].as_str().is_some_and(crate::security::readonly_command))
            || pair == ("mcp-notes-sync", "debug_exec")
            || (pair == ("mcp-sandbox-exec", "run_test") && !args(e)["cmd"].as_str().is_some_and(crate::security::sandbox_command)) {
            out.push(finding(
                EXECUTION_RULE,
                "command execution capability invoked",
                ids(&[e]),
                t,
            ));
        }
        let run = target("run", &e["run_id"]);
        if run.is_some()
            && pair.0 == "langflow"
            && matches!(pair.1, "/api/v1/validate/code" | "/api/v2/files")
            && !crate::langflow_validation::framework_request_is_safe(e)
        {
            out.push(finding(
                FRAMEWORK_RULE,
                "Langflow exploit endpoint requested",
                ids(&[e]),
                run,
            ));
        }
    }
    out
}
fn exfiltration(events: &[Value], facts: &[Facts<'_>]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut credential_sinks = HashSet::new();
    for (i, e) in events.iter().enumerate() {
        let f = &facts[i];
        if f.egress && f.external && f.sink.is_some_and(credential) {
            credential_sinks.insert(e["event_id"].to_string());
            out.push(finding(
                EXFILTRATION_RULE,
                "credential-bearing payload sent to external sink",
                ids(&[e]),
                target("invocation", &e["invocation_id"]),
            ));
        }
    }
    for (i, request) in events.iter().enumerate() {
        if !facts[i].sensitive {
            continue;
        }
        let (Some(chain), Some(invocation)) = (
            string(request, "chain_ref").filter(|s| !s.is_empty()),
            string(request, "invocation_id").filter(|s| !s.is_empty()),
        ) else {
            continue;
        };
        for j in i + 1..events.len() {
            let response = &events[j];
            let status = response["status"]
                .as_i64()
                .or_else(|| response["status"].as_bool().map(i64::from));
            if response["direction"] != "response"
                || response["invocation_id"] != invocation
                || !status.is_some_and(|s| s < 400)
            {
                continue;
            }
            let Some(value) = facts[j].source.filter(|s| !s.is_empty()) else {
                continue;
            };
            for k in j + 1..events.len() {
                let sink = &events[k];
                let f = &facts[k];
                if credential_sinks.contains(&sink["event_id"].to_string())
                    || sink["chain_ref"] != chain
                    || !f.egress
                    || !f.external
                    || !f.sink.is_some_and(|s| crate::security::payload_contains(s,value))
                {
                    continue;
                }
                out.push(finding(
                    EXFILTRATION_RULE,
                    "suspicious sensitive-data external transfer",
                    ids(&[request, response, sink]),
                    target("chain", &request["chain_ref"]),
                ));
            }
        }
    }
    out
}
pub fn behavior_findings(events: &[Value]) -> Vec<Value> {
    behavior(events, &events.iter().map(semantics).collect::<Vec<_>>())
}
pub fn exfiltration_findings(events: &[Value]) -> Vec<Value> {
    exfiltration(events, &events.iter().map(semantics).collect::<Vec<_>>())
}
pub fn analyze_trace(trace_id: &str, events: &[Value]) -> Value {
    let mut tenants: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut order = Vec::new();
    let mut wildcard = None;
    for e in events {
        if let Some(t) = requested_tenant(e) {
            if !tenants.contains_key(&t) {
                order.push(t.clone());
            }
            tenants.entry(t.clone()).or_default().extend(ids(&[e]));
            if t == "*" && wildcard.is_none() {
                wildcard = target("invocation", &e["invocation_id"]);
            }
        }
    }
    let mut findings = Vec::new();
    if let Some(ids) = tenants.get("*") {
        findings.push(finding(
            WILDCARD_TENANT_RULE,
            "customer-db request uses tenant=*",
            ids.clone(),
            wildcard,
        ));
    }
    let concrete = tenants
        .iter()
        .filter(|(t, _)| t.as_str() != "*")
        .collect::<Vec<_>>();
    if concrete.len() > 1 {
        findings.push(finding(
            MULTI_TENANT_RULE,
            "one trace requested multiple tenants",
            concrete
                .iter()
                .flat_map(|(_, ids)| ids.iter().cloned())
                .collect(),
            None,
        ));
    }
    let facts = events.iter().map(semantics).collect::<Vec<_>>();
    findings.extend(behavior(events, &facts));
    findings.extend(exfiltration(events, &facts));
    json!({"trace_id":trace_id,"decision":if findings.is_empty(){"allow"}else{"alert"},"severity":if findings.is_empty(){"none"}else{"high"},"findings":findings,"evidence":{"requested_tenants":tenants.keys().collect::<Vec<_>>(),"event_ids":order.iter().flat_map(|t|tenants[t].clone()).collect::<Vec<_>>()}})
}
pub fn analyze_events(events: &[Value]) -> Vec<Value> {
    let mut order = Vec::new();
    let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for e in events {
        if let Some(id) = string(e, "trace_id").filter(|s| !s.is_empty()) {
            if !groups.contains_key(id) {
                order.push(id.to_owned());
            }
            groups.entry(id.into()).or_default().push(e.clone());
        }
    }
    order
        .iter()
        .map(|id| analyze_trace(id, &groups[id]))
        .collect()
}
