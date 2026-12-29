//! Agent entry point. Authentication is re-read from `/me` for every `/run`.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    response::Response,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::{
    Result,
    config::Config,
    json_compat,
    ledger::Ledger,
    transport::{Transport, strip_hop_headers},
    types,
};

struct GatewayState {
    config: Config,
    transport: Transport,
    ledger: Mutex<Ledger>,
    business: Semaphore,
    parallel_limit: Semaphore,
    parallel: Vec<(Transport, tokio::sync::Mutex<()>)>,
}

/// A reusable router for real-socket/black-box integration tests. Body reception
/// happens before business admission; response writes happen after its release.
/// The explicit body collector has no Axum default 2 MiB cap, matching K.
pub fn router(config: Config) -> Result<Router> {
    router_with_transport(config, Transport::new()?)
}

pub fn router_with_transport(config: Config, transport: Transport) -> Result<Router> {
    let mut ledger = Ledger::new(config.contexts.clone());
    ledger.preload()?;
    let state = Arc::new(GatewayState {
        ledger: Mutex::new(ledger),
        parallel: (0..16).map(|_|(transport.independent(),tokio::sync::Mutex::new(()))).collect(),
        parallel_limit: Semaphore::new(16),
        transport,
        business: Semaphore::new(1),
        config,
    });
    Ok(Router::new().fallback(handle).with_state(state))
}

pub async fn serve(config: Config) -> Result<()> {
    let address = config.listen.clone();
    let router = router(config)?;
    let listener = tokio::net::TcpListener::bind(&address).await?;
    crate::transport::serve_http(listener, router, types::shutdown_signal()).await?;
    Ok(())
}

async fn handle(State(state): State<Arc<GatewayState>>, request: Request) -> Response {
    let (parts, request_body) = request.into_parts();
    if parts.method != Method::GET && parts.method != Method::POST {
        return json_response(
            StatusCode::NOT_IMPLEMENTED,
            json!({"error": "unsupported method"}),
        );
    }
    // Multiple bearer headers cannot identify a unique principal. Other
    // repeated end-to-end headers remain repeated throughout the proxy.
    if parts.headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "ambiguous Authorization header"}),
        );
    }
    let body = if parts.method == Method::POST {
        match to_bytes(request_body, usize::MAX).await {
            Ok(body) => Some(body),
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "incomplete request body"}),
                );
            }
        }
    } else {
        None
    };
    let raw_path = parts
        .uri
        .path_and_query()
        .map(|v| v.as_str())
        .unwrap_or("/");
    // BaseHTTPRequestHandler collapses a leading // to a single slash.
    let normalized;
    let path = if raw_path.starts_with("//") {
        normalized = format!("/{}", raw_path.trim_start_matches('/'));
        normalized.as_str()
    } else {
        raw_path
    };
    // K compares the raw path including query, not URI.path().
    let is_run = parts.method == Method::POST && path.trim_end_matches('/') == "/run";
    if is_run && crate::relations::declares(body.as_deref().unwrap_or_default()) {
        if !crate::relations::enabled() {
            return json_response(StatusCode::BAD_REQUEST, json!({"error":"relations_feature_disabled"}));
        }
        if let Err(error) = crate::relations::task_input(body.as_deref().unwrap_or_default()) {
            return json_response(StatusCode::BAD_REQUEST, json!({"error":"invalid_relation_declaration","reason":error.to_string()}));
        }
    }
    let mut headers = parts.headers.clone();
    strip_hop_headers(&mut headers);
    headers.remove(header::HOST);
    headers.remove(header::CONTENT_LENGTH);
    headers.remove("x-trace-id");
    let mut semantic_task=false;
    if is_run {
        headers.insert(
            "x-trace-id",
            HeaderValue::from_str(&types::new_id("trace")).expect("generated ASCII ID"),
        );
        if let Some(authorization) = parts
            .headers
            .get(header::AUTHORIZATION)
            .filter(|value| !value.is_empty())
        {
            match bind_context(
                &state,
                authorization.clone(),
                body.as_deref().unwrap_or_default(),
                &mut headers,
            )
            .await {
                Ok(value)=>semantic_task=value,
                Err(error)=>{
                // Preserve K's capture-failure behavior: upstream still receives
                // the original task, with no fabricated verified context.
                eprintln!("TraceGuard 上下文采集失败：{error}");
                }
            }
        }
    }
    let _parallel_permit=if semantic_task {match state.parallel_limit.acquire().await {Ok(p)=>Some(p),Err(_)=>return json_response(StatusCode::SERVICE_UNAVAILABLE,json!({"error":"gateway shutting down"}))}} else {None};
    // A permit reserves one idle lane. Neither model latency nor admission on
    // that lane owns the ordinary business connection or its semaphore.
    let lane=if semantic_task {state.parallel.iter().find_map(|(t,slot)|slot.try_lock().ok().map(|guard|(t,guard)))} else {None};
    if semantic_task && lane.is_none() {return json_response(StatusCode::SERVICE_UNAVAILABLE,json!({"error":"gateway lane unavailable"}));}
    let _permit=if !semantic_task {match state.business.acquire().await {Ok(p)=>Some(p),Err(_)=>return json_response(StatusCode::SERVICE_UNAVAILABLE,json!({"error":"gateway shutting down"}))}} else {None};
    let transport=lane.as_ref().map(|(t,_)|*t).unwrap_or(&state.transport);
    let url = format!("{}{path}", state.config.upstream.trim_end_matches('/'));
    match transport
        .send(parts.method, &url, headers, body, Duration::from_secs(60))
        .await
    {
        Ok(upstream) => upstream_response(upstream.status, upstream.headers, upstream.body),
        Err(error) => json_response(
            StatusCode::BAD_GATEWAY,
            json!({"error": format!("upstream unavailable: {error}")}),
        ),
    }
}

async fn bind_context(
    state: &GatewayState,
    authorization: HeaderValue,
    body: &[u8],
    headers: &mut HeaderMap,
) -> Result<bool> {
    let mut identity_headers = HeaderMap::new();
    identity_headers.insert(header::AUTHORIZATION, authorization);
    let url = format!("{}/me", state.config.upstream.trim_end_matches('/'));
    let response = state
        .transport
        .send(
            Method::GET,
            &url,
            identity_headers,
            None,
            Duration::from_secs(10),
        )
        .await?;
    if !(200..300).contains(&response.status) {
        return Err(format!("identity verification returned HTTP {}", response.status).into());
    }
    let identity = json_compat::ordinary_tree(&response.body)?;
    let identity = if matches!(identity, json_compat::OrdinaryValue::Object(_)) {
        identity
    } else {
        json_compat::OrdinaryValue::object()
    };
    // No network await occurs while the ledger lock is held.
    let mut ledger = state
        .ledger
        .lock()
        .map_err(|_| "trusted ledger lock poisoned")?;
    let run_id = if state.config.run_id.is_empty() {
        types::new_id("run")
    } else {
        state.config.run_id.clone()
    };
    let original = crate::relations::task_input(body)?;
    let relation_binding = if crate::relations::enabled() { original.get("tool_relations").cloned() } else { None };
    let context = ledger.create_task_context_tree(&run_id, &state.config.workload_id, identity.clone(), relation_binding)?;
    let context_id = context
        .get("ref")
        .and_then(|r| r.get("context_id"))
        .and_then(json_compat::OrdinaryValue::as_scalar_str)
        .ok_or("context ID is unavailable")?;
    ledger.create_invocation(
        &context_id,
        &state.config.workload_id,
        "agent.run",
        None,
        None,
    )?;
    headers.insert("x-trace-id", HeaderValue::from_str(&context_id)?);
    let event = crate::agent_context::build_event_tree(&context, &identity, &original)?;
    crate::evidence::append_tree(&state.config.contexts, &event)?;
    let role=identity.get("role").and_then(json_compat::OrdinaryValue::as_scalar_str);
    let tenant=identity.get("scope").and_then(|v|v.get("tenant")).and_then(json_compat::OrdinaryValue::as_scalar_str);
    Ok(state.config.semantic_mode=="Candidate" && (std::env::var("TRACEGUARD_QUERY_SEMANTIC_POLICY").as_deref()!=Ok("risk") || role.as_deref()==Some("ops-admin") || tenant.is_none()))
}

pub fn normalize_intent(body: &Value) -> Result<Value> {
    let (prompt, variant) = if let Some(value) = body.as_object().and_then(|obj| obj.get("prompt"))
    {
        (json_compat::python_str(value), "prompt")
    } else if let Some(value) = body.as_object().and_then(|obj| obj.get("input")) {
        (
            match value.as_str() {
                Some(text) => text.to_owned(),
                None => String::from_utf8(json_compat::sorted_compact(value)?)?,
            },
            "input",
        )
    } else {
        (String::new(), "empty")
    };
    Ok(
        json!({"prompt": prompt, "skill": body.get("skill").cloned().unwrap_or(Value::Null),
        "model": body.get("model").cloned().unwrap_or(Value::Null), "input_variant": variant}),
    )
}

pub fn build_context_event(context: &Value, identity: &Value, body: &Value) -> Result<Value> {
    let source = identity
        .get("sub")
        .filter(|value| python_truthy(value))
        .map(json_compat::python_str)
        .unwrap_or_else(|| "unknown".to_owned());
    let mut event = types::event(
        context["ref"]["trace_id"]
            .as_str()
            .ok_or("context trace ID is unavailable")?,
        "request",
        &source,
        "opspilot-app",
        "run",
        json!({"identity": {"sub": identity.get("sub"), "role": identity.get("role"),
            "team": identity.get("team"), "scope": identity.get("scope").cloned().unwrap_or_else(|| json!({}))},
            "intent": normalize_intent(body)?}),
        None,
        "agent",
    );
    let object = event
        .as_object_mut()
        .ok_or("context event is not an object")?;
    for (key, value) in context["ref"]
        .as_object()
        .ok_or("context reference is not an object")?
    {
        object.insert(key.clone(), value.clone());
    }
    object.insert("context_status".into(), context["context_status"].clone());
    Ok(event)
}

fn python_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
        Value::Number(value) => value.as_f64() != Some(0.0),
    }
}

fn upstream_response(status: u16, mut headers: HeaderMap, body: Bytes) -> Response {
    strip_hop_headers(&mut headers);
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::DATE);
    headers.remove(header::SERVER);
    let mut response = Response::new(Body::from(body.clone()));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).expect("body length"),
    );
    *response.headers_mut() = headers;
    response
}

fn json_response(status: StatusCode, value: Value) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    upstream_response(
        status.as_u16(),
        headers,
        Bytes::from(serde_json::to_vec(&value).expect("JSON error object")),
    )
}
