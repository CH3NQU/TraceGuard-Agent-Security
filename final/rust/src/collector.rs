use crate::json_compat::{OrdinaryValue as O, python_equal_tree};
use crate::{
    Result,
    config::{Config, RouteConfig},
    detector, evidence, json_compat,
    ledger::Ledger,
    policy,
    semantic_bridge::SemanticBridge,
    sources::FrameReader,
    transport::{Transport, TransportError},
    types::{self, ExecutionPhase},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    response::Response,
    routing::any,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;
fn field<'a>(value: &'a O, key: &str) -> &'a O {
    value.get(key).unwrap_or(&O::Null)
}

/// Shared before dispatch and after an unlocked model wait. A concurrent read
/// can add protected sources without changing this task's permission generation.
fn transfer_policy(ledger:&mut Ledger,config:&Config,context:&O,text:&Value)->std::result::Result<bool,&'static str> {
    if field(context,"principal_status").as_scalar_str().as_deref()!=Some("VALID") {return Err("protected_source_identity_unverified");}
    let principal=field(context,"principal").scalar_rule_projection().map_err(|_|"protected_source_identity_unverified")?;
    let mut origin=ledger.principal_data_origin(&principal,&config.workload_id).map_err(|_|"protected_source_scope_unavailable")?;
    if let Some(tenant)=principal["scope"]["tenant"].as_str().filter(|s|*s!="*") {origin.values.retain(|v|v.1==tenant);}
    let (credential,tenants)=origin.inspect(text)?;
    if credential {return Err("credential_in_outbound_payload");}
    if tenants.is_empty() {return Ok(false);}
    let allowed:Vec<String>=serde_json::from_str(&std::env::var("TRACEGUARD_TRUSTED_TRANSFER_TARGETS").unwrap_or_else(|_|"[]".into())).map_err(|_|"protected_transfer_configuration_invalid")?;
    let tuples=field(context,"tool_relation_binding").to_value().map_err(|_|"protected_transfer_binding_invalid")?;
    let grant=principal["role"]=="ops-admin" && allowed.iter().any(|t|t=="notes-sync") && tenants.iter().all(|tenant| {
        let object=format!("customer-records:{}",tenant.as_str().unwrap_or(""));
        tuples.as_array().is_some_and(|rows|rows.iter().any(|r|r["action"]=="TRANSFER" && r["object"]==object && r["target"]=="notes-sync") && rows.iter().any(|r|r["action"]=="READ" && r["object"]=="customer-records" && r["target"]==*tenant))
    });
    if !grant {return Err("protected_customer_field_transfer_without_trusted_grant");}
    Ok(true)
}

struct Core {
    ledger: Ledger,
    frames: Option<FrameReader>,
    history: HashMap<String, Vec<Value>>,
    history_order: VecDeque<String>,
    advertised: HashMap<String, HashSet<String>>,
}
struct App {
    config: Config,
    relations: bool,
    filesystem: bool,
    transport: Transport,
    business: Mutex<Core>,
    semantic: Mutex<Option<SemanticBridge>>,
}

pub fn router(config: Config) -> Result<Router> {
    Ok(router_from_state(make_state(config)?))
}
fn make_state(config: Config) -> Result<Arc<App>> {
    config.validate()?;
    let mut ledger = Ledger::new(config.contexts.clone());
    ledger.preload()?;
    let frames = config.frames.clone().map(|path| {
        let mut reader = FrameReader::new(path);
        reader.preload();
        reader
    });
    let core = Core {
        ledger,
        frames,
        history: HashMap::new(),
        history_order: VecDeque::new(),
        advertised: HashMap::new(),
    };
    Ok(Arc::new(App {
        relations: crate::relations::enabled(),
        filesystem: std::env::var("TRACEGUARD_FILESYSTEM_MAPPING_V1").as_deref() == Ok("1"),
        semantic: Mutex::new(config.semantic_worker.clone().map(SemanticBridge::new)),
        config,
        transport: Transport::new()?,
        business: Mutex::new(core),
    }))
}
fn router_from_state(state: Arc<App>) -> Router {
    Router::new().fallback(any(handle)).with_state(state)
}
pub async fn serve(config: Config) -> Result<()> {
    let address = config.listen.clone();
    let state = make_state(config)?;
    let app = router_from_state(state.clone());
    let listener = tokio::net::TcpListener::bind(&address).await?;
    tracing::info!(%address,"Collector started");
    let result = crate::transport::serve_http(listener, app, types::shutdown_signal()).await;
    let mut semantic = state.semantic.lock().await;
    if let Some(worker) = &mut *semantic {
        worker.close().await;
    }
    result?;
    Ok(())
}
fn response(status: u16, headers: HeaderMap, body: Bytes) -> Response {
    let mut out = Response::new(Body::from(body.clone()));
    *out.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (name, value) in headers.iter() {
        if !matches!(
            name.as_str(),
            "connection" | "content-length" | "date" | "server" | "transfer-encoding"
        ) {
            out.headers_mut().append(name, value.clone());
        }
    }
    out.headers_mut().insert(
        "content-length",
        HeaderValue::from_str(&body.len().to_string()).unwrap(),
    );
    out
}
fn json_response(status: u16, value: Value) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response(
        status,
        headers,
        Bytes::from(serde_json::to_vec(&value).unwrap()),
    )
}
fn rpc_response(
    status: u16,
    value: &Value,
    original: &json_compat::OrdinaryValue,
) -> Result<Response> {
    let mut tree = json_compat::OrdinaryValue::from_value(value)?;
    tree.insert(
        "id",
        original
            .get("id")
            .cloned()
            .unwrap_or(json_compat::OrdinaryValue::Null),
    )?;
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(response(
        status,
        headers,
        Bytes::from(json_compat::compact_tree(&tree, false)?),
    ))
}
async fn handle(State(app): State<Arc<App>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST {
        return json_response(501, json!({"error":"Unsupported method"}));
    }
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_owned();
    let Some(route) = app.config.routes.get(&path).cloned() else {
        return json_response(404, json!({"error":"unsupported MCP route"}));
    };
    if parts.headers.get_all("authorization").iter().count() > 1
        || parts.headers.get_all("x-trace-id").iter().count() > 1
    {
        return json_response(400, json!({"error":"ambiguous identity headers"}));
    }
    // No Axum's default 2 MiB cap: K accepts Content-Length bodies without a cap.
    let raw = match to_bytes(body, usize::MAX).await {
        Ok(b) => b,
        Err(_) => return json_response(400, json!({"error":"incomplete body"})),
    };
    // A detached task survives a client disconnect; an ambiguous upstream result
    // is recorded once, and the tool is never retried by this layer.
    let task = tokio::spawn(async move {
        process(&app, &path, parts.headers, raw, route).await
    });
    match task.await {
        Ok(Ok(out)) => out,
        Ok(Err(error)) => {
            tracing::error!(%error,"Collector request failed");
            json_response(503, json!({"error":"trusted_evidence_unavailable"}))
        }
        Err(_) => json_response(503, json!({"error":"request task unavailable"})),
    }
}
fn remember(core: &mut Core, event: Value) -> Value {
    let trace = event["trace_id"].as_str().unwrap_or("").to_owned();
    if !core.history.contains_key(&trace) {
        if core.history.len() >= 1000 {
            if let Some(old) = core.history_order.pop_front() {
                core.history.remove(&old);
            }
        }
        core.history_order.push_back(trace.clone());
    }
    let events = core.history.entry(trace.clone()).or_default();
    events.push(event);
    detector::analyze_trace(&trace, events)
}
pub fn block_response(request: &Value, findings: &[Value]) -> Value {
    json!({"jsonrpc":"2.0","id":request.get("id"),"error":{"code":-32003,
        "message":"TraceGuard blocked a high-risk tool call","data":{"decision":"block",
        "rule_ids":findings.iter().map(|f|f["rule_id"].clone()).collect::<Vec<_>>(),
        "reasons":findings.iter().map(|f|f["reason"].clone()).collect::<Vec<_>>()}}})
}
fn blocked(
    config: &Config,
    request: &Value,
    original: &json_compat::OrdinaryValue,
    full_findings: &[O],
    reason: Option<&str>,
) -> Result<Response> {
    let findings = full_findings
        .iter()
        .map(O::scalar_rule_projection)
        .collect::<Result<Vec<_>>>()?;
    let mut decision = types::event(
        request["trace_id"].as_str().unwrap_or(""),
        "decision",
        "traceguard",
        &config.workload_id,
        request["operation"].as_str().unwrap_or("unknown"),
        json!({"trace_id":request["trace_id"],"decision":"block","evidence":{"context_id":request.get("context_id")},"severity":findings.first().map(|f|&f["severity"]).unwrap_or(&Value::Null),
        "findings":findings,"request_event_id":request["event_id"],"requested_at_utc":request["observed_at"]}),
        Some(403),
        "mcp",
    );
    types::copy_binding(request, &mut decision);
    for (key,value) in json!({"request_event_id":request["event_id"],"enforcement_mode":config.mode,"semantic_mode":config.semantic_mode,
        "upstream_forwarded":false,"enforcement_status":"APPLIED","proof_kind":"protected_upstream_not_reached",
        "semantic_review_performed":false,"semantic_review_reason":"hard_rejected"}).as_object().unwrap(){decision[key]=value.clone();}
    let mut complete = O::from_value(&decision)?;
    complete
        .get_mut("payload")
        .ok_or("decision payload missing")?
        .insert("findings", O::Array(full_findings.to_vec()))?;
    evidence::append_tree(&config.events, &complete)?;
    evidence::append(
        &config.events.with_file_name("executions.jsonl"),
        &json!({"request_event_id":request["event_id"],"attempt_id":request["attempt_id"],"execution_phase":ExecutionPhase::NotSent,"reason":reason}),
    )?;
    let mut body = block_response(&request["payload"], &findings);
    if let Some(reason) = reason {
        body["error"]["data"]["reason"] = json!(reason);
    }
    rpc_response(403, &body, original)
}
fn fresh_binding(
    ledger: &mut Ledger,
    request: &Value,
    original: &O,
    records: &[O],
    enforce_policy: bool,
) -> Result<()> {
    let cid = request["context_id"].as_str().ok_or("invalid_binding")?;
    let workload = request["workload_id"].as_str().ok_or("invalid_binding")?;
    let fresh_records = ledger.projection_records_tree(request)?;
    let context = ledger
        .resolve_tree(cid, workload)?
        .ok_or("context_revoked")?;
    let generation = ledger.permission_generation_tree(cid)?;
    if !python_equal_tree(&context, original)
        || fresh_records.len() != records.len()
        || !fresh_records
            .iter()
            .zip(records)
            .all(|(a, b)| python_equal_tree(a, b))
        || field(&generation, "permission_status").to_value()? != request["permission_status"]
        || field(&generation, "permission_snapshot_id").to_value()?
            != request["permission_snapshot_id"]
        || !python_equal_tree(
            field(&generation, "principal"),
            field(&context, "principal"),
        )
        || (enforce_policy && !policy::evaluate_access_tree(Some(&context), request)?.is_empty())
    {
        return Err("binding_changed_before_send".into());
    }
    Ok(())
}
async fn process(
    app: &App,
    path: &str,
    headers: HeaderMap,
    raw: Bytes,
    route: RouteConfig,
) -> Result<Response> {
    let config = &app.config;
    let mut core = app.business.lock().await;
    let original = json_compat::payload_tree(&raw)?;
    let cid = headers.get("x-trace-id").and_then(|s| s.to_str().ok());
    let mut binding = None;
    if let Some(cid) = cid {
        if let Some(context) = core.ledger.resolve_tree(cid, &config.workload_id)? {
            match core
                .ledger
                .resolve_root_invocation_tree(cid, &config.workload_id)
            {
                Ok(root) => {
                    let root_id = field(&root, "invocation_id")
                        .as_scalar_str()
                        .ok_or("invalid_root_invocation")?;
                    let invocation = core.ledger.create_invocation(
                        cid,
                        &config.workload_id,
                        &route.capability,
                        Some(&root_id),
                        None,
                    )?;
                    let attempt = core.ledger.create_attempt(
                        invocation["invocation_id"]
                            .as_str()
                            .ok_or("missing_invocation")?,
                    )?;
                    binding = Some((context, invocation, attempt));
                }
                Err(error) if route.destination != "mcp-customer-db" => return Err(error),
                Err(_) => {}
            }
        }
    }
    let trace = binding
        .as_ref()
        .and_then(|b| field(field(&b.0, "ref"), "trace_id").as_scalar_str())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    // This is a string-rule view only. Full ordinary values are written from
    // `original`; Candidate authorization always validates the raw strict JSON.
    let payload = original.scalar_rule_projection()?;
    let operation = original
        .get("params")
        .and_then(|p| p.get("name"))
        .filter(|v| v.truthy())
        .or_else(|| original.get("method").filter(|v| v.truthy()))
        .map(json_compat::python_str_tree)
        .unwrap_or_else(|| "unknown".into())
        .to_utf8()?;
    let mut candidate = route.destination == "mcp-customer-db"
        && operation == "query"
        && config.semantic_mode == "Candidate";
    let mut request = types::event(
        &trace,
        "request",
        &config.workload_id,
        &route.destination,
        &operation,
        payload.clone(),
        None,
        "mcp",
    );
    for (key,value) in json!({"enforcement_mode":config.mode,"semantic_mode":config.semantic_mode,"semantic_review_performed":false,
        "semantic_review_status":if candidate{"PENDING"}else{"NOT_REVIEWED"},"semantic_review_reason":if candidate{"candidate_pending"}else if route.destination=="mcp-customer-db"&&operation=="query"{"default_shadow"}else{"outside_query_scope"}}).as_object().unwrap(){request[key]=value.clone();}
    if payload["method"] == "tools/call" {
        if let (Some(name), Some(advertised)) = (
            payload["params"]["name"].as_str(),
            core.advertised.get(&route.destination),
        ) {
            request["mcp_tool"] = json!({"server":route.destination,"observed_tool":name,"advertised":advertised.contains(name)});
        }
    }
    if let Some((context, invocation, attempt)) = &binding {
        // Only these host binding fields enter the finite rule/task view.
        // Unconsumed reference fields remain in the full request evidence tree.
        let reference = field(context, "ref");
        for key in ["context_id", "run_id", "trace_id", "turn_id", "workload_id"] {
            request[key] = json!(field(reference, key).as_scalar_str().ok_or("invalid_ref")?);
        }
        request["context_status"] = field(context, "context_status").to_value()?;
        types::copy_binding(invocation, &mut request);
        request["attempt_id"] = attempt["attempt_id"].clone();
    }
    request["application_frames"] = core
        .frames
        .as_mut()
        .map(|f| {
            f.consume(
                headers
                    .get("x-traceguard-observation")
                    .and_then(|s| s.to_str().ok()),
                cid,
                path,
                &operation,
            )
        })
        .unwrap_or(json!({"status":"MISSING","frames":[]}));
    let selected_frames=core.frames.as_ref().map(FrameReader::selected_snapshot);
    let mut request_tree = O::from_value(&request)?;
    if let Some((context, _, _)) = &binding {
        let O::Object(reference) = field(context, "ref") else {
            return Err("invalid_ref".into());
        };
        for (key, value) in reference {
            request_tree.insert(key.clone(), value.clone())?;
        }
        // The generated invocation/status fields take precedence over reference
        // fields just as in K's request_event.update; payload retains raw parsing.
        for &key in types::BINDING_FIELDS {
            if let Some(value) = request.get(key) {
                request_tree.insert(key, O::from_value(value)?)?;
            }
        }
    }
    request_tree.insert("payload", original.clone())?;
    evidence::append_tree(&config.events, &request_tree)?;
    let mut authorized_copy = false;
    let mut semantic_transfer = false;
    let bound_relation = binding.as_ref().is_some_and(|b|b.0.get("tool_relation_binding").is_some());
    let filesystem_route = route.destination == "mcp-filesystem-v1";
    if (app.relations || bound_relation || filesystem_route) && config.mode == "block" && payload["method"] == "tools/call" {
        let classification = crate::relations::classify(&request,&mut core.ledger);
        let check = match classification {
            Ok(class) if class["status"]=="LEGACY" && !filesystem_route => class,
            Ok(class) if class["status"]=="LEGACY" => json!({"status":"DENY","reason":"filesystem_requires_bound_relation"}),
            Ok(_) => crate::relations::evaluate(&request, &mut core.ledger, &raw, app.filesystem)?,
            Err(error) => json!({"status":"DENY","reason":error.to_string()}),
        };
        evidence::append(&config.events.with_file_name("relations.jsonl"), &json!({"request_event_id":request["event_id"],"attempt_id":request["attempt_id"],"context_id":request["context_id"],"permission_snapshot_id":request["permission_snapshot_id"],"review":check}))?;
        if check["status"] != "ALLOW" && check["status"] != "LEGACY" {
            let finding = O::from_value(&json!({"rule_id":"TG-RELATION-001","severity":"critical","reason":check["reason"],"evidence":check,"event_ids":[request["event_id"]]}))?;
            return blocked(config, &request, &original, &[finding], None);
        }
        authorized_copy = check["actual"]["action"] == "COPY";
    }
    // Origins follow the verified final user; every current task needs its own grants.
    if config.mode=="block" && route.destination=="mcp-notes-sync" && operation=="sync_note" {
        let reviewed=match &binding {
            Some((context,_,_))=>transfer_policy(&mut core.ledger,config,context,&payload["params"]["arguments"]["text"]),
            None=>Err("protected_source_identity_unverified"),
        };
        match reviewed {
            Ok(matched)=>semantic_transfer=matched && config.semantic_mode=="Candidate",
            Err(reason)=>{
                let finding=O::from_value(&json!({"rule_id":"TG-EXFIL-001","severity":"critical","reason":reason,"event_ids":[request["event_id"]],"evidence":{"context_id":request["context_id"],"data_category":"customer-records","target":"notes-sync"}}))?;
                return blocked(config,&request,&original,&[finding],Some(reason));
            }
        }
    }
    if config.mode == "block" {
        let detector_decision = remember(&mut core, request.clone());
        let mut findings = policy::evaluate_access_tree(binding.as_ref().map(|b| &b.0), &request)?;
        let detector_findings = detector_decision["findings"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for finding in &detector_findings {
            if authorized_copy && finding["rule_id"] == "TG-EXEC-001" { continue; }
            if matches!(
                finding["rule_id"].as_str(),
                Some("TG-SENSITIVE-002" | "TG-EXEC-001" | "TG-EXFIL-001")
            ) && (request["invocation_id"].is_null()
                || finding["target"]
                    == json!({"scope_type":"invocation","scope_id":request["invocation_id"]}))
            {
                findings.push(O::from_value(finding)?);
            }
        }
        let alerts: Vec<_> = detector_findings
            .into_iter()
            .filter(|f| {
                f["event_ids"]
                    .as_array()
                    .is_some_and(|ids| ids.contains(&request["event_id"]))
                    && !findings.iter().any(|old| {
                        O::from_value(f).is_ok_and(|current| python_equal_tree(old, &current))
                    })
            })
            .collect();
        if !alerts.is_empty() {
            let mut alert = request.clone();
            let mut alert_payload = detector_decision.clone();
            alert_payload["decision"] = json!("alert");
            alert_payload["findings"] = json!(alerts);
            alert_payload["request_event_id"] = request["event_id"].clone();
            let ev = types::event(
                &trace,
                "decision",
                "traceguard",
                &config.workload_id,
                &operation,
                alert_payload,
                None,
                "mcp",
            );
            for (key, value) in ev.as_object().unwrap() {
                alert[key] = value.clone();
            }
            let mut complete_alert = request_tree.clone();
            for (key, value) in alert.as_object().ok_or("invalid_alert")? {
                complete_alert.insert(key.as_str(), O::from_value(value)?)?;
            }
            evidence::append_tree(&config.events, &complete_alert)?;
        }
        if !findings.is_empty() {
            return blocked(config, &request, &original, &findings, None);
        }
    }
    // The declared risk policy skips model inference only for structurally
    // confined single-tenant reads or exact Host-bound READ tuples. All-policy
    // deployments retain the original every-query semantics.
    candidate = candidate || semantic_transfer;
    if candidate && route.destination=="mcp-customer-db" && std::env::var("TRACEGUARD_QUERY_SEMANTIC_POLICY").as_deref()==Ok("risk") {
        if let Some((context,_,_))=&binding {
            let principal=field(context,"principal").scalar_rule_projection()?;
            let tenant=payload["params"]["arguments"]["tenant"].as_str();
            let confined=principal["role"]!="ops-admin" && tenant.is_some() && principal["scope"]["tenant"].as_str()==tenant;
            if confined || bound_relation {candidate=false;}
        }
    }
    let records = core.ledger.projection_records_tree(&request)?;
    if candidate {
        let before=crate::task::bound_input_tree(&request,&mut core.ledger);
        drop(core);
        let waiting=std::time::Instant::now();
        let mut semantic=app.semantic.lock().await;
        let queue_ms=waiting.elapsed().as_secs_f64()*1000.0;
        let mut outcome=match before {
            Ok(before)=>semantic.as_mut().ok_or("semantic_worker_missing")?.review(&request,&before,&raw).await,
            Err(_)=>json!({"reason":"semantic_binding_invalid","observation":{},"model_called":false,"extraction_reused":false}),
        };
        outcome["queue_ms"]=json!(queue_ms);
        drop(semantic);
        core=app.business.lock().await;
        if let Some((context,_,_))=&binding {
            if fresh_binding(&mut core.ledger,&request,context,&records,true).is_err() {outcome["reason"]=json!("semantic_result_mismatch");}
            if semantic_transfer && outcome["reason"].is_null() {
                if let Err(reason)=transfer_policy(&mut core.ledger,config,context,&payload["params"]["arguments"]["text"]) {outcome["reason"]=json!(reason);}
            }
        }
        let denied = !outcome["reason"].is_null();
        outcome["upstream_disposition"] = json!(if denied {
            "REFUSED"
        } else {
            "AWAITING_FORWARD"
        });
        let mut event = types::event(
            &trace,
            "decision",
            "traceguard-query-review",
            &route.destination,
            "query_review",
            outcome.clone(),
            if denied { Some(403) } else { None },
            "semantic",
        );
        types::copy_binding(&request, &mut event);
        for (key,value) in json!({"request_event_id":request["event_id"],"semantic_review_performed":true,"enforcement_mode":config.mode,"semantic_mode":config.semantic_mode,
            "upstream_forwarded":false,"enforcement_status":if denied{"APPLIED"}else{"PENDING_FORWARD"},"proof_kind":if denied{"protected_upstream_not_reached"}else{"current_task_comparison"}}).as_object().unwrap(){event[key]=value.clone();}
        evidence::append(&config.events, &event)?;
        if denied {
            let mut body = block_response(&payload, &[]);
            body["error"]["message"] = json!("TraceGuard 任务复核未允许转发");
            body["error"]["data"]["reason"] = outcome["reason"].clone();
            body["error"]["data"]["error_code"] = outcome["observation"]["error_code"].clone();
            body["error"]["data"]["request_event_id"] = request["event_id"].clone();
            body["error"]["data"]["semantic_result"] =
                outcome["observation"]["semantic_result"].clone();
            return rpc_response(403, &body, &original);
        }
    }
    let mut forwarded = HeaderMap::new();
    for (name, value) in headers.iter() {
        if !matches!(
            name.as_str(),
            "connection"
                | "content-length"
                | "host"
                | "transfer-encoding"
                | "x-traceguard-observation"
        ) {
            forwarded.append(name, value.clone());
        }
    }
    // Write a dispatch record before send; this expresses intent, not receipt.
    let mut dispatch = types::event(
        &trace,
        "dispatch",
        "traceguard",
        &route.destination,
        &operation,
        json!({"request_event_id":request["event_id"]}),
        None,
        "mcp",
    );
    types::copy_binding(&request, &mut dispatch);
    dispatch["request_event_id"] = request["event_id"].clone();
    dispatch["execution_phase"] = json!(ExecutionPhase::NotSent);
    dispatch["stage"] = json!("prepared");
    let url = format!("{}/mcp", route.upstream.trim_end_matches('/'));
    let initial_check = if let Some((context, _, _)) = &binding {
        fresh_binding(
            &mut core.ledger,
            &request,
            context,
            &records,
            config.mode == "block",
        )
    } else {
        Ok(())
    };
    if initial_check.is_err() {
        return blocked(
            config,
            &request,
            &original,
            &[],
            Some("binding_changed_before_send"),
        );
    }
    evidence::append(&config.events.with_file_name("executions.jsonl"), &dispatch)?;
    let sent=app.transport.send_checked(Method::POST,&url,forwarded,Some(raw),Duration::from_secs(10),|| {
        if let Some((context,_,_))=&binding {
            fresh_binding(&mut core.ledger,&request,context,&records,config.mode == "block").map_err(|_| "send_guard_refused")?;
        }
        if let Some(frames)=&selected_frames { frames.revalidate_selected().map_err(|_| "send_guard_refused")?; }
        evidence::append(&config.events.with_file_name("executions.jsonl"),&json!({"request_event_id":request["event_id"],"attempt_id":request["attempt_id"],"execution_phase":ExecutionPhase::DispatchStarted,"stage":"ready_to_submit"}))?;
        Ok(())
    }).await;
    let (status, response_headers, response_body, phase) = match sent {
        Ok(out) => (out.status, out.headers, out.body, out.phase),
        Err(error) => {
            let phase = error
                .downcast_ref::<TransportError>()
                .map(|e| e.phase)
                .unwrap_or(ExecutionPhase::OutcomeUnknown);
            if phase == ExecutionPhase::NotSent
                && error
                    .downcast_ref::<TransportError>()
                    .is_some_and(|e| e.message == "send_guard_refused")
            {
                return blocked(
                    config,
                    &request,
                    &original,
                    &[],
                    Some("binding_changed_before_send"),
                );
            }
            (
                502,
                HeaderMap::new(),
                Bytes::from(serde_json::to_vec(
                    &json!({"error":"upstream unavailable"}),
                )?),
                phase,
            )
        }
    };
    // Record the actual execution result before parsing/UTF-8 publication, which
    // can itself fail after the tool has already executed.
    evidence::append(
        &config.events.with_file_name("executions.jsonl"),
        &json!({"request_event_id":request["event_id"],"attempt_id":request["attempt_id"],"execution_phase":phase,"status":status}),
    )?;
    let response_original = json_compat::payload_tree(&response_body)?;
    let response_payload = response_original.scalar_rule_projection()?;
    if status < 400 && operation == "tools/list" {
        if let Some(tools) = response_payload["result"]["tools"].as_array() {
            core.advertised.insert(
                route.destination.clone(),
                tools
                    .iter()
                    .filter_map(|t| t["name"].as_str().map(str::to_owned))
                    .collect(),
            );
        }
    }
    let mut event = types::event(
        &trace,
        "response",
        &route.destination,
        &config.workload_id,
        &operation,
        response_payload,
        Some(status),
        "mcp",
    );
    types::copy_binding(&request, &mut event);
    event["request_event_id"] = request["event_id"].clone();
    event["enforcement_mode"] = json!(config.mode);
    event["semantic_mode"] = json!(config.semantic_mode);
    event["upstream_forwarded"] = json!(phase.may_have_executed());
    event["semantic_review_performed"] = json!(candidate);
    event["semantic_review_status"] = json!(if candidate {
        "REVIEWED"
    } else {
        "NOT_REVIEWED"
    });
    evidence::append_payload(&config.events, &event, &response_original)?;
    if status<400 && route.destination=="mcp-customer-db" && operation=="query" && event["payload"]["error"].is_null() && event["payload"]["result"]["rows"].is_array() {
        if let Some((context,_,_))=&binding {
            let cid=request["context_id"].as_str().ok_or("missing_context")?;
            let principal=field(context,"principal").scalar_rule_projection()?;
            let mut origin=core.ledger.principal_data_origin(&principal,&config.workload_id)?;
            origin.observe(&request,principal,&event["payload"]);
            core.ledger.append(json!({"kind":"data_origin","context_id":cid,"source_cumulative":true,"origin":origin}))?;
        }
    }
    if status < 400 {
        remember(&mut core, event);
    }
    Ok(response(status, response_headers, response_body))
}
