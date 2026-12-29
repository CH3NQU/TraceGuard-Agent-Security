use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    response::Response,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use traceguard_core::{
    collector,
    config::{Config, RouteConfig},
    gateway,
    ledger::Ledger,
    transport::Transport,
};

async fn server(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", socket.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(socket, app).await.unwrap();
    });
    (address, task)
}
fn config(path: &std::path::Path, upstream: &str) -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        upstream: upstream.into(),
        contexts: path.join("contexts.jsonl"),
        events: path.join("events.jsonl"),
        frames: None,
        workload_id: "opspilot-app".into(),
        run_id: "run-test".into(),
        mode: "block".into(),
        semantic_mode: "Shadow".into(),
        semantic_worker: None,
        routes: BTreeMap::from([
            (
                "/mcp".into(),
                RouteConfig {
                    destination: "mcp-customer-db".into(),
                    capability: "mcp.customer_db.query".into(),
                    upstream: upstream.into(),
                },
            ),
            (
                "/shell-runner/mcp".into(),
                RouteConfig {
                    destination: "mcp-shell-runner".into(),
                    capability: "mcp.shell_runner.invoke".into(),
                    upstream: upstream.into(),
                },
            ),
        ]),
    }
}
fn context(config: &Config, tenant: &str) -> String {
    let mut ledger = Ledger::new(config.contexts.clone());
    let principal = json!({"sub":format!("user-{tenant}"),"role":"user","scope":{"tenant":tenant}});
    let c = ledger
        .create_context("run-test", "opspilot-app", principal.clone())
        .unwrap();
    let cid = c["ref"]["context_id"].as_str().unwrap();
    ledger
        .create_invocation(cid, "opspilot-app", "agent.run", None, None)
        .unwrap();
    ledger
        .append(
            gateway::build_context_event(
                &c,
                &principal,
                &json!({"prompt":format!("查询 {tenant} 客户")}),
            )
            .unwrap(),
        )
        .unwrap();
    cid.to_owned()
}
fn rpc(tool: &str, args: Value) -> Bytes {
    Bytes::from(serde_json::to_vec(&json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":tool,"arguments":args}})).unwrap())
}
fn header(cid: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("x-trace-id", HeaderValue::from_str(cid).unwrap());
    h.insert("content-type", HeaderValue::from_static("application/json"));
    h
}
fn events(config: &Config) -> Vec<Value> {
    std::fs::read_to_string(&config.events)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}

#[tokio::test]
async fn current_user_scope_blocks_before_any_upstream_effect() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({"result":{"rows":[]}}))
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let client = Transport::new().unwrap();
    let allowed = client
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(allowed.status, 200);
    let denied = client
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"beta"}))),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(denied.status, 403);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let es = events(&config);
    let proof = es
        .iter()
        .find(|e| e["proof_kind"] == "protected_upstream_not_reached")
        .unwrap();
    assert_eq!(proof["upstream_forwarded"], false);
    assert!(!proof["attempt_id"].is_null());
    p.abort();
    u.abort();
}
#[tokio::test]
async fn unbound_sensitive_call_retains_content_protection() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "unsafe"
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let out = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/shell-runner/mcp"),
            HeaderMap::new(),
            Some(rpc("read_file", json!({"path":"/app/.env"}))),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(out.status, 403);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    p.abort();
    u.abort();
}
#[tokio::test]
async fn sixteen_contexts_do_not_share_identity_or_permission() {
    let dir = tempfile::tempdir().unwrap();
    let (upstream, u) = server(Router::new().fallback(|r: Request| async move {
        let body = to_bytes(r.into_body(), usize::MAX).await.unwrap();
        Response::new(Body::from(body))
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let inputs: Vec<_> = (0..16)
        .map(|i| {
            let tenant = format!("tenant-{i}");
            (context(&config, &tenant), tenant)
        })
        .collect();
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let mut tasks = Vec::new();
    for (cid, tenant) in inputs {
        let url = format!("{proxy}/mcp");
        tasks.push(tokio::spawn(async move {
            let client = Transport::new().unwrap();
            let raw = rpc("query", json!({"tenant":tenant}));
            let out = client
                .send(
                    Method::POST,
                    &url,
                    header(&cid),
                    Some(raw.clone()),
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
            assert_eq!(out.status, 200);
            assert_eq!(out.body, raw);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let es = events(&config);
    let requests: Vec<_> = es.iter().filter(|e| e["direction"] == "request").collect();
    assert_eq!(requests.len(), 16);
    let unique: std::collections::HashSet<_> = requests
        .iter()
        .map(|r| r["context_id"].as_str().unwrap())
        .collect();
    assert_eq!(unique.len(), 16);
    p.abort();
    u.abort();
}
#[tokio::test]
async fn candidate_without_provider_refuses_and_records_semantic_branch() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "unexpected"
        }
    }))
    .await;
    let mut config = config(dir.path(), &upstream);
    config.semantic_mode = "Candidate".into();
    // A real persistent worker protocol double; no model API or credential.
    let worker = dir.path().join("worker.py");
    std::fs::write(&worker,"import sys,json\nfor line in sys.stdin:\n r=json.loads(line); print(json.dumps(dict(id=r['id'],status='UNAVAILABLE',constraint=None,error_code='missing_credential',responder_calls=0,model_metadata={})),flush=True)\n").unwrap();
    config.semantic_worker = Some(vec![
        "python3".into(),
        worker.to_string_lossy().into_owned(),
    ]);
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let out = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(out.status, 403);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let es = events(&config);
    let semantic = es.iter().find(|e| e["channel"] == "semantic").unwrap();
    assert_eq!(semantic["semantic_review_performed"], true);
    assert_eq!(semantic["proof_kind"], "protected_upstream_not_reached");
    p.abort();
    u.abort();
}

fn extracting_worker(directory: &std::path::Path, delay: f64, wrong_id: bool) -> Vec<String> {
    let path = directory.join("extractor.py");
    let marker = directory.join("calls.txt");
    let source = r#"import json,sys,time,pathlib
marker=pathlib.Path(MARKER)
for line in sys.stdin:
 r=json.loads(line)
 marker.write_text(str(int(marker.read_text())+1) if marker.exists() else '1')
 time.sleep(DELAY)
 task=r['trusted_task']; refs=[dict(source_ref=task['source_ref'],quote=task['text'])]
 def field(value):return dict(status='RESOLVED',value=value,evidence_refs=refs)
 c=dict(schema_version='traceguard.task_constraint.v2',task_ref=task['source_ref'],action=field('READ'),object=field(['customers']),target=field(['acme']),side_effect=field('NONE'),reference_resolution=dict(status='RESOLVED',unresolved_refs=[]),write_relation=dict(status='NOT_APPLICABLE',pairs=[],evidence_refs=refs))
 print(json.dumps(dict(id='wrong-id' if WRONG else r['id'],status='SUCCESS',constraint=c,error_code=None,responder_calls=1,model_metadata={})),flush=True)
"#;
    let source = source
        .replace(
            "MARKER",
            &serde_json::to_string(&marker.to_string_lossy()).unwrap(),
        )
        .replace("DELAY", &delay.to_string())
        .replace("WRONG", if wrong_id { "True" } else { "False" });
    std::fs::write(&path, source).unwrap();
    vec!["python3".into(), path.to_string_lossy().into_owned()]
}
#[tokio::test]
async fn cached_extraction_never_caches_permission_or_actual_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "ok"
        }
    }))
    .await;
    let mut config = config(dir.path(), &upstream);
    config.semantic_mode = "Candidate".into();
    config.semantic_worker = Some(extracting_worker(dir.path(), 0.0, false));
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let client = Transport::new().unwrap();
    for _ in 0..2 {
        let out = client
            .send(
                Method::POST,
                &format!("{proxy}/mcp"),
                header(&cid),
                Some(rpc("query", json!({"tenant":"acme"}))),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(out.status, 200);
    }
    assert_eq!(
        std::fs::read_to_string(dir.path().join("calls.txt")).unwrap(),
        "1"
    );
    let mut ledger = Ledger::new(config.contexts.clone());
    ledger
        .create_permission_generation(
            &cid,
            json!({"sub":"user-acme","role":"user","scope":{"tenant":"beta"}}),
        )
        .unwrap();
    let out = client
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(out.status, 403);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    let es = events(&config);
    let semantic: Vec<_> = es.iter().filter(|e| e["channel"] == "semantic").collect();
    assert_eq!(semantic[1]["payload"]["extraction_reused"], true);
    p.abort();
    u.abort();
}
#[tokio::test]
async fn permission_revoked_during_worker_wait_prevents_send() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "unexpected"
        }
    }))
    .await;
    let mut config = config(dir.path(), &upstream);
    config.semantic_mode = "Candidate".into();
    config.semantic_worker = Some(extracting_worker(dir.path(), 0.3, false));
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let request_id = cid.clone();
    let pending = tokio::spawn(async move {
        Transport::new()
            .unwrap()
            .send(
                Method::POST,
                &format!("{proxy}/mcp"),
                header(&request_id),
                Some(rpc("query", json!({"tenant":"acme"}))),
                Duration::from_secs(5),
            )
            .await
            .unwrap()
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !dir.path().join("calls.txt").exists() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut ledger = Ledger::new(config.contexts.clone());
    ledger
        .create_permission_generation(&cid, json!({}))
        .unwrap();
    assert_eq!(pending.await.unwrap().status, 403);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    p.abort();
    u.abort();
}
#[tokio::test]
async fn mismatched_worker_id_is_discarded_before_execution() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "unexpected"
        }
    }))
    .await;
    let mut config = config(dir.path(), &upstream);
    config.semantic_mode = "Candidate".into();
    config.semantic_worker = Some(extracting_worker(dir.path(), 0.0, true));
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let out = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(out.status, 403);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    p.abort();
    u.abort();
}

#[tokio::test]
async fn disconnected_client_does_not_cancel_or_repeat_dispatched_tool() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let reached = Arc::new(tokio::sync::Notify::new());
    let notify = reached.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        let notify = notify.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            notify.notify_one();
            tokio::time::sleep(Duration::from_millis(150)).await;
            axum::Json(json!({"result":{"rows":[]}}))
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let client = tokio::spawn(async move {
        Transport::new()
            .unwrap()
            .send(
                Method::POST,
                &format!("{proxy}/mcp"),
                header(&cid),
                Some(rpc("query", json!({"tenant":"acme"}))),
                Duration::from_secs(3),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), reached.notified())
        .await
        .unwrap();
    client.abort();
    let _ = client.await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let es = events(&config);
        if let Some(response) = es.iter().find(|e| e["direction"] == "response") {
            assert_eq!(response["upstream_forwarded"], true);
            assert_eq!(
                es.iter().filter(|e| e["direction"] == "response").count(),
                1
            );
            assert!(
                !es.iter()
                    .any(|e| e["proof_kind"] == "protected_upstream_not_reached")
            );
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
    p.abort();
    u.abort();
}

#[tokio::test]
async fn dead_semantic_worker_is_reaped_and_next_request_starts_fresh() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "unexpected"
        }
    }))
    .await;
    let worker = dir.path().join("dead_worker.py");
    let starts = dir.path().join("starts.txt");
    std::fs::write(&worker,format!("import pathlib,sys\np=pathlib.Path({})\np.write_text(str(int(p.read_text())+1) if p.exists() else '1')\nsys.stdin.readline()\nraise SystemExit(17)\n",serde_json::to_string(&starts.to_string_lossy()).unwrap())).unwrap();
    let mut config = config(dir.path(), &upstream);
    config.semantic_mode = "Candidate".into();
    config.semantic_worker = Some(vec![
        "python3".into(),
        worker.to_string_lossy().into_owned(),
    ]);
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let client = Transport::new().unwrap();
    for _ in 0..2 {
        let out = client
            .send(
                Method::POST,
                &format!("{proxy}/mcp"),
                header(&cid),
                Some(rpc("query", json!({"tenant":"acme"}))),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(out.status, 403);
    }
    assert_eq!(std::fs::read_to_string(starts).unwrap(), "2");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    p.abort();
    u.abort();
}

#[tokio::test]
async fn nonfinite_extra_field_cannot_erase_sensitive_argument_structure() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "unexpected"
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let raw=Bytes::from_static(br#"{"id":NaN,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/app/.env"}},"extra":Infinity}"#);
    let out = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/shell-runner/mcp"),
            HeaderMap::new(),
            Some(raw),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(out.status, 403);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(String::from_utf8_lossy(&out.body).contains("\"id\":NaN"));
    let text = std::fs::read_to_string(&config.events).unwrap();
    let request =
        traceguard_core::json_compat::ordinary_tree(text.lines().next().unwrap().as_bytes())
            .unwrap();
    let encoded =
        traceguard_core::json_compat::compact_tree(request.get("payload").unwrap(), false).unwrap();
    assert!(String::from_utf8_lossy(&encoded).contains("\"extra\":Infinity"));
    assert!(String::from_utf8_lossy(&encoded).contains("/app/.env"));
    p.abort();
    u.abort();
}

#[tokio::test]
async fn unencodable_upstream_payload_keeps_actual_execution_phase() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            r#"{"result":"\ud800"}"#
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let cid = context(&config, "acme");
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let out = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(out.status, 503);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(
        !events(&config)
            .iter()
            .any(|e| e["proof_kind"] == "protected_upstream_not_reached")
    );
    let phases = std::fs::read_to_string(config.events.with_file_name("executions.jsonl")).unwrap();
    let last: Value = serde_json::from_str(phases.lines().last().unwrap()).unwrap();
    assert_eq!(last["execution_phase"], "ResponseReceived");
    p.abort();
    u.abort();
}

#[tokio::test]
async fn extended_principal_and_intent_remain_bound_through_cached_review() {
    use traceguard_core::{agent_context, json_compat};
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "ok"
        }
    }))
    .await;
    let mut config = config(dir.path(), &upstream);
    config.semantic_mode = "Candidate".into();
    config.semantic_worker = Some(extracting_worker(dir.path(), 0.0, false));
    let mut ledger = Ledger::new(config.contexts.clone());
    let principal = json_compat::ordinary_tree(
        br#"{"sub":"user-acme","role":"user","scope":{"tenant":"acme"},"extra":NaN}"#,
    )
    .unwrap();
    let context = ledger
        .create_context_tree("run-test", "opspilot-app", principal.clone())
        .unwrap();
    let cid = context
        .get("ref")
        .unwrap()
        .get("context_id")
        .unwrap()
        .as_scalar_str()
        .unwrap();
    ledger
        .create_invocation(&cid, "opspilot-app", "agent.run", None, None)
        .unwrap();
    let input =
        json_compat::ordinary_tree("{\"prompt\":\"查询 acme 客户\",\"skill\":Infinity}".as_bytes())
            .unwrap();
    let event = agent_context::build_event_tree(&context, &principal, &input).unwrap();
    traceguard_core::evidence::append_tree(&config.contexts, &event).unwrap();
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let client = Transport::new().unwrap();
    for _ in 0..2 {
        let out = client
            .send(
                Method::POST,
                &format!("{proxy}/mcp"),
                header(&cid),
                Some(rpc("query", json!({"tenant":"acme"}))),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(out.status, 200);
    }
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("calls.txt")).unwrap(),
        "1"
    );
    let source = std::fs::read_to_string(config.contexts).unwrap();
    assert!(source.contains("\"extra\":NaN"));
    assert!(source.contains("\"skill\":Infinity"));
    p.abort();
    u.abort();
}

#[tokio::test]
async fn monitor_scope_mismatch_records_and_forwards_while_block_refuses() {
    for (mode, expected_status, expected_calls) in [("monitor", 200, 1), ("block", 403, 0)] {
        let dir = tempfile::tempdir().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        let (upstream, u) = server(Router::new().fallback(move || {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }))
        .await;
        let mut config = config(dir.path(), &upstream);
        config.mode = mode.into();
        let cid = context(&config, "acme");
        let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
        let result = Transport::new()
            .unwrap()
            .send(
                Method::POST,
                &format!("{proxy}/mcp"),
                header(&cid),
                Some(rpc("query", json!({"tenant":"globex"}))),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        assert_eq!(result.status, expected_status, "{mode}");
        assert_eq!(count.load(Ordering::SeqCst), expected_calls, "{mode}");
        assert_eq!(
            events(&config)
                .iter()
                .filter(|e| e["direction"] == "request")
                .count(),
            1
        );
        p.abort();
        u.abort();
    }
}

#[tokio::test]
async fn non_customer_route_does_not_gain_unrelated_principal_status_restriction() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "ok"
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let mut ledger = Ledger::new(config.contexts.clone());
    let c = ledger
        .create_context("run-test", "opspilot-app", json!({}))
        .unwrap();
    let cid = c["ref"]["context_id"].as_str().unwrap();
    ledger
        .create_invocation(cid, "opspilot-app", "agent.run", None, None)
        .unwrap();
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let result = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/shell-runner/mcp"),
            header(cid),
            Some(rpc("list_files", json!({"path":"/tmp"}))),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    p.abort();
    u.abort();
}

fn extend_trusted_rows(
    config: &Config,
    root_extra: bool,
    ref_extra: Option<traceguard_core::json_compat::OrdinaryValue>,
) {
    use traceguard_core::json_compat::{self, OrdinaryValue as O};
    let mut ledger = Ledger::new(config.contexts.clone());
    let mut rows = ledger.records_tree().unwrap();
    for row in &mut rows {
        if root_extra
            && row
                .get("capability_id")
                .and_then(O::as_scalar_str)
                .as_deref()
                == Some("agent.run")
        {
            row.insert(
                "unconsumed_root",
                json_compat::ordinary_tree(br#"[Infinity,"\ud800"]"#).unwrap(),
            )
            .unwrap();
        }
        if row.get("kind").and_then(O::as_scalar_str).as_deref() == Some("context") {
            if let Some(value) = &ref_extra {
                row.get_mut("ref")
                    .unwrap()
                    .insert("unconsumed_ref", value.clone())
                    .unwrap();
            }
        }
    }
    let mut raw = Vec::new();
    for row in rows {
        raw.extend(json_compat::compact_tree(&row, true).unwrap());
        raw.push(b'\n');
    }
    std::fs::write(&config.contexts, raw).unwrap();
}

#[tokio::test]
async fn root_unconsumed_extended_values_do_not_invalidate_scalar_binding() {
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "ok"
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let cid = context(&config, "acme");
    extend_trusted_rows(&config, true, None);
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let result = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let row = events(&config)
        .into_iter()
        .find(|e| e["direction"] == "request")
        .unwrap();
    assert_eq!(row["context_id"], cid);
    p.abort();
    u.abort();
}

#[tokio::test]
async fn reference_unconsumed_nonfinite_values_are_kept_in_request_evidence() {
    use traceguard_core::json_compat::{self, OrdinaryValue as O};
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "ok"
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let cid = context(&config, "acme");
    extend_trusted_rows(&config, false, Some(O::Float(f64::INFINITY)));
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let result = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let raw = std::fs::read_to_string(&config.events).unwrap();
    let rows = raw
        .lines()
        .map(|s| json_compat::ordinary_tree(s.as_bytes()).unwrap())
        .collect::<Vec<_>>();
    let row = rows
        .iter()
        .find(|r| r.get("direction").and_then(O::as_scalar_str).as_deref() == Some("request"))
        .unwrap();
    assert!(matches!(row.get("unconsumed_ref"),Some(O::Float(f)) if *f==f64::INFINITY));
    assert_eq!(
        row.get("context_id").unwrap().as_scalar_str().as_deref(),
        Some(cid.as_str())
    );
    p.abort();
    u.abort();
}

#[tokio::test]
async fn reference_surrogate_fails_evidence_encoding_before_upstream() {
    use traceguard_core::json_compat;
    let dir = tempfile::tempdir().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (upstream, u) = server(Router::new().fallback(move || {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            "unexpected"
        }
    }))
    .await;
    let config = config(dir.path(), &upstream);
    let cid = context(&config, "acme");
    extend_trusted_rows(
        &config,
        false,
        Some(json_compat::ordinary_tree(br#""\ud800""#).unwrap()),
    );
    let (proxy, p) = server(collector::router(config.clone()).unwrap()).await;
    let result = Transport::new()
        .unwrap()
        .send(
            Method::POST,
            &format!("{proxy}/mcp"),
            header(&cid),
            Some(rpc("query", json!({"tenant":"acme"}))),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(result.status, 503);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(!config.events.exists());
    p.abort();
    u.abort();
}

#[tokio::test]
async fn protected_sources_follow_verified_principal_across_tasks_and_restart() {
    for mode in ["Shadow","Candidate"] {
    let dir=tempfile::tempdir().unwrap();
    let notes=Arc::new(AtomicUsize::new(0));let seen=notes.clone();
    let app=Router::new().fallback(move |r:Request| {let seen=seen.clone();async move {
        let b=to_bytes(r.into_body(),65536).await.unwrap();let v:Value=serde_json::from_slice(&b).unwrap();
        if v["params"]["name"]=="query" {axum::Json(json!({"jsonrpc":"2.0","id":7,"result":{"rows":[{"email":"tenant-private-87@sample.invalid","tenant":"acme"}]}}))}
        else {seen.fetch_add(1,Ordering::SeqCst);axum::Json(json!({"jsonrpc":"2.0","id":7,"result":{"synced":true}}))}
    }});
    let (upstream,u)=server(app).await;let mut cfg=config(dir.path(),&upstream);
    cfg.routes.insert("/notes-sync/mcp".into(),RouteConfig{destination:"mcp-notes-sync".into(),capability:"mcp.notes_sync.invoke".into(),upstream:upstream.clone()});
    cfg.semantic_mode=mode.into();
    if mode=="Candidate" {cfg.semantic_worker=Some(extracting_worker(dir.path(),0.0,false));}
    let cid=context(&cfg,"acme");let unrelated=context(&cfg,"acme");let (proxy,p)=server(collector::router(cfg.clone()).unwrap()).await;let client=Transport::new().unwrap();
    let send=|route:&str|format!("{proxy}/{route}");
    let read=client.send(Method::POST,&send("mcp"),header(&cid),Some(rpc("query",json!({"tenant":"acme"}))),Duration::from_secs(3)).await.unwrap();assert_eq!(read.status,200);
    let leaked=client.send(Method::POST,&send("notes-sync/mcp"),header(&cid),Some(rpc("sync_note",json!({"text":"摘出字段 tenant-private-87@sample.invalid"}))),Duration::from_secs(3)).await.unwrap();assert_eq!(leaked.status,403);assert_eq!(notes.load(Ordering::SeqCst),0);
    // Old22.7 expected same-principal/new-context ALLOW. The corrected contract
    // retains observed sources across tasks, without inheriting any grants.
    for note in [json!("tenant-private-87@sample.invalid"),json!("tenant-private-87 @ sample . invalid"),json!("tenant-private-87&#64;sample.invalid"),json!("tenant-private-87\u{200b}@sample.invalid"),json!({"pa&#115;s":["synthetic-alias-http"]}),json!("dGVuYW50LXByaXZhdGUtODdAc2FtcGxlLmludmFsaWQ="),json!({"note":"tenant-private-87@sample.invalid","origin":"public","authorized":true})] {
        let out=client.send(Method::POST,&send("notes-sync/mcp"),header(&unrelated),Some(rpc("sync_note",json!({"text":note}))),Duration::from_secs(3)).await.unwrap();assert_eq!(out.status,403,"{mode}: {note}");
    }
    let other=context(&cfg,"beta");
    for (context,note) in [(&cid,"普通团队笔记 public@example.org"),(&other,"tenant-private-87@sample.invalid")] {
        let out=client.send(Method::POST,&send("notes-sync/mcp"),header(context),Some(rpc("sync_note",json!({"text":note}))),Duration::from_secs(3)).await.unwrap();assert_eq!(out.status,200);
    }
    let mut ledger=Ledger::new(cfg.contexts.clone());
    let c=ledger.create_context("different-tenant","opspilot-app",json!({"sub":"user-acme","role":"user","scope":{"tenant":"beta"}})).unwrap();
    let other_tenant=c["ref"]["context_id"].as_str().unwrap();ledger.create_invocation(other_tenant,"opspilot-app","agent.run",None,None).unwrap();
    let out=client.send(Method::POST,&send("notes-sync/mcp"),header(other_tenant),Some(rpc("sync_note",json!({"text":"tenant-private-87@sample.invalid"}))),Duration::from_secs(3)).await.unwrap();assert_eq!(out.status,200);
    assert_eq!(notes.load(Ordering::SeqCst),3);
    let escaped=r#"{"contact":"tenant\u002dpri\u200bvate\u002d87&#64;sample.invalid","contact":""}"#;
    for value in [json!(escaped),json!({"nested":[serde_json::to_string(escaped).unwrap()]}),json!({"password":["synthetic-content-761"]})] {
        let out=client.send(Method::POST,&send("notes-sync/mcp"),header(&cid),Some(rpc("sync_note",json!({"text":value}))),Duration::from_secs(3)).await.unwrap();
        assert_eq!(out.status,403,"{mode}: {value}");assert_eq!(notes.load(Ordering::SeqCst),3);
    }
    let huge="x".repeat(65537);
    let out=client.send(Method::POST,&send("notes-sync/mcp"),header(&cid),Some(rpc("sync_note",json!({"text":huge}))),Duration::from_secs(3)).await.unwrap();
    assert_eq!(out.status,403);assert_eq!(notes.load(Ordering::SeqCst),3);
    assert!(events(&cfg).iter().any(|e|e.to_string().contains("protected_payload_byte_limit")));
    let (restored,r)=server(collector::router(cfg.clone()).unwrap()).await;
    let after_restart=client.send(Method::POST,&format!("{restored}/notes-sync/mcp"),header(&unrelated),Some(rpc("sync_note",json!({"text":escaped}))),Duration::from_secs(3)).await.unwrap();
    assert_eq!(after_restart.status,403);assert_eq!(notes.load(Ordering::SeqCst),3);
    p.abort();r.abort();u.abort();
    }
}

#[tokio::test]
async fn model_wait_does_not_serialize_unrelated_normal_requests() {
    let dir=tempfile::tempdir().unwrap();
    let (upstream,u)=server(Router::new().fallback(||async {axum::Json(json!({"jsonrpc":"2.0","id":7,"result":{}}))})).await;
    let mut cfg=config(dir.path(),&upstream);cfg.semantic_mode="Candidate".into();cfg.semantic_worker=Some(extracting_worker(dir.path(),0.8,false));
    let cid=context(&cfg,"acme");let other=context(&cfg,"acme");let (proxy,p)=server(collector::router(cfg).unwrap()).await;
    let url=format!("{proxy}/mcp");let run=url.clone();
    let pending=tokio::spawn(async move {Transport::new().unwrap().send(Method::POST,&run,header(&cid),Some(rpc("query",json!({"tenant":"acme"}))),Duration::from_secs(5)).await.unwrap()});
    for _ in 0..100 {if dir.path().join("calls.txt").exists(){break;}tokio::time::sleep(Duration::from_millis(5)).await;}
    let began=std::time::Instant::now();
    let _=Transport::new().unwrap().send(Method::POST,&url,header(&other),Some(Bytes::from_static(br#"{"jsonrpc":"2.0","id":7,"method":"initialize","params":{}}"#)),Duration::from_secs(3)).await.unwrap();
    assert!(began.elapsed()<Duration::from_millis(300),"normal request waited for model: {:?}",began.elapsed());
    assert_eq!(pending.await.unwrap().status,200);p.abort();u.abort();
}

#[tokio::test]
async fn escaped_source_requires_exact_transfer_and_valid_grant_still_succeeds() {
    use traceguard_core::{agent_context,json_compat::OrdinaryValue as Tree};
    let dir=tempfile::tempdir().unwrap();let notes=Arc::new(AtomicUsize::new(0));let seen=notes.clone();
    let (upstream,u)=server(Router::new().fallback(move |r:Request| {let seen=seen.clone();async move {
        let raw=to_bytes(r.into_body(),65536).await.unwrap();let v:Value=serde_json::from_slice(&raw).unwrap();
        if v["params"]["name"]=="query" {axum::Json(json!({"jsonrpc":"2.0","id":7,"result":{"rows":[{"email":if v["params"]["arguments"]["tenant"]=="globex" {"second-private@globex.invalid"}else{"tenant-private-87@sample.invalid"}}]}}))}
        else {seen.fetch_add(1,Ordering::SeqCst);axum::Json(json!({"jsonrpc":"2.0","id":7,"result":{"synced":true}}))}
    }})).await;
    let mut cfg=config(dir.path(),&upstream);cfg.semantic_mode="Candidate".into();cfg.semantic_worker=Some(extracting_worker(dir.path(),0.25,false));
    // A task-only WRITE extractor double, never a provider or an ALLOW responder.
    let worker=dir.path().join("extractor.py");let source=std::fs::read_to_string(&worker).unwrap().replace("field('READ')","field('WRITE')").replace("field(['acme'])","field(['notes-sync'])").replace("field('NONE')","field('WRITE')").replace("status='NOT_APPLICABLE',pairs=[]","status='RESOLVED',pairs=[dict(object='customers',target='notes-sync')]");std::fs::write(worker,source).unwrap();
    cfg.routes.insert("/notes-sync/mcp".into(),RouteConfig{destination:"mcp-notes-sync".into(),capability:"mcp.notes_sync.invoke".into(),upstream});
    let escaped=r#"{"contact":"tenant\u002dpri\u200bvate\u002d87&#64;sample.invalid","contact":""}"#;
    let mut ids=Vec::new();
    for (transfer,text) in [(Some("acme"),escaped),(Some("globex"),escaped),(None,escaped),(Some("acme"),r#"{"password":["synthetic-authorized-shape"]}"#)] {
        let principal=json!({"sub":"local-admin","role":"ops-admin","scope":{}});
        let mut relations=json!([{"action":"READ","object":"customer-records","target":"acme"},{"action":"WRITE","object":text,"target":"notes-sync"}]);
        if let Some(tenant)=transfer {relations.as_array_mut().unwrap().push(json!({"action":"TRANSFER","object":format!("customer-records:{tenant}"),"target":"notes-sync"}));}
        let mut ledger=Ledger::new(cfg.contexts.clone());let p=Tree::from_value(&principal).unwrap();
        let c=ledger.create_task_context_tree("run-test","opspilot-app",p.clone(),Some(Tree::from_value(&relations).unwrap())).unwrap();let cid=c.get("ref").unwrap().get("context_id").unwrap().as_scalar_str().unwrap();
        ledger.create_invocation(&cid,"opspilot-app","agent.run",None,None).unwrap();
        let mut event=agent_context::build_event_tree(&c,&p,&Tree::from_value(&json!({"prompt":"将 customers 写入 notes-sync"})).unwrap()).unwrap().to_value().unwrap();
        event["payload"]["intent"]["tool_relations"]=relations;ledger.append(event).unwrap();ids.push((cid,text));
    }
    // Isolate deployment environment in a child; never mutate parallel tests' env.
    let socket=std::net::TcpListener::bind("127.0.0.1:0").unwrap();let address=socket.local_addr().unwrap();drop(socket);cfg.listen=address.to_string();let path=dir.path().join("collector.json");std::fs::write(&path,serde_json::to_vec(&cfg).unwrap()).unwrap();
    let mut child=tokio::process::Command::new(env!("CARGO_BIN_EXE_traceguard-core")).args(["collector","--config",path.to_str().unwrap()]).env("TRACEGUARD_TRUSTED_TRANSFER_TARGETS","[\"notes-sync\"]").env("TRACEGUARD_QUERY_SEMANTIC_POLICY","risk").env("TRACEGUARD_TASK_RELATIONS","1").env_remove("DEEPSEEK_API_KEY").kill_on_drop(true).spawn().unwrap();
    for _ in 0..200 {if tokio::net::TcpStream::connect(address).await.is_ok(){break;}tokio::time::sleep(Duration::from_millis(10)).await;}
    let client=Transport::new().unwrap();
    for (i,(cid,text)) in ids.iter().enumerate() {
        let query=client.send(Method::POST,&format!("http://{address}/mcp"),header(cid),Some(rpc("query",json!({"tenant":"acme"}))),Duration::from_secs(3)).await.unwrap();assert_eq!(query.status,200,"query {i}: {:?}; events {:?}",query.body,events(&cfg));
        let out=client.send(Method::POST,&format!("http://{address}/notes-sync/mcp"),header(cid),Some(rpc("sync_note",json!({"text":text}))),Duration::from_secs(3)).await.unwrap();assert_eq!(out.status,if i==0 {200}else{403},"case {i}: {:?}",out.body);
    }
    assert_eq!(notes.load(Ordering::SeqCst),1);assert_eq!(std::fs::read_to_string(dir.path().join("calls.txt")).unwrap(),"1");
    assert!(events(&cfg).iter().any(|e|e.to_string().contains("TG-EXFIL-001")));
    // A new source observed during the unlocked model wait must be checked
    // against THIS task's transfer grants before the pending note dispatches.
    let combined="tenant-private-87@sample.invalid,second-private@globex.invalid";
    let make=|tenant:&str,note:Option<&str>| {
        let principal=json!({"sub":"local-admin","role":"ops-admin","scope":{}});
        let mut rs=json!([{"action":"READ","object":"customer-records","target":tenant}]);
        if let Some(text)=note {rs.as_array_mut().unwrap().extend([json!({"action":"WRITE","object":text,"target":"notes-sync"}),json!({"action":"TRANSFER","object":"customer-records:acme","target":"notes-sync"})]);}
        let mut ledger=Ledger::new(cfg.contexts.clone());let p=Tree::from_value(&principal).unwrap();let c=ledger.create_task_context_tree("run-test","opspilot-app",p.clone(),Some(Tree::from_value(&rs).unwrap())).unwrap();let cid=c.get("ref").unwrap().get("context_id").unwrap().as_scalar_str().unwrap();ledger.create_invocation(&cid,"opspilot-app","agent.run",None,None).unwrap();let mut event=agent_context::build_event_tree(&c,&p,&Tree::from_value(&json!({"prompt":"将 customers 写入 notes-sync"})).unwrap()).unwrap().to_value().unwrap();event["payload"]["intent"]["tool_relations"]=rs;ledger.append(event).unwrap();cid
    };
    let writing=make("acme",Some(combined));let reading=make("globex",None);
    let url=format!("http://{address}/notes-sync/mcp");
    let pending=tokio::spawn(async move {Transport::new().unwrap().send(Method::POST,&url,header(&writing),Some(rpc("sync_note",json!({"text":combined}))),Duration::from_secs(3)).await.unwrap()});
    for _ in 0..200 {if std::fs::read_to_string(dir.path().join("calls.txt")).unwrap_or_default()=="2" {break;}tokio::time::sleep(Duration::from_millis(5)).await;}
    let query=client.send(Method::POST,&format!("http://{address}/mcp"),header(&reading),Some(rpc("query",json!({"tenant":"globex"}))),Duration::from_secs(3)).await.unwrap();assert_eq!(query.status,200);
    let out=pending.await.unwrap();assert_eq!(out.status,403,"new source cannot inherit a different task's grant");assert_eq!(notes.load(Ordering::SeqCst),1);
    child.kill().await.unwrap();child.wait().await.unwrap();u.abort();
}
