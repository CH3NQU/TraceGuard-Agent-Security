//! Real wall-clock coverage of SemanticBridge's fixed 30-second budget.
//! A stdio-only worker double schedules success after the deadline; no model API.
use axum::{
    Router,
    body::{Body, to_bytes},
};
use http::{Request, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tower::ServiceExt;
use traceguard_core::{
    collector,
    config::{Config, RouteConfig},
    gateway,
    ledger::Ledger,
};

async fn query(app: &Router, cid: &str) -> (StatusCode, Value) {
    let body = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"query","arguments":{"tenant":"acme"}}})).unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("x-trace-id", cid)
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
#[ignore = "real 30-second worker deadline; run explicitly during a functional-test window"]
async fn real_total_deadline_reaps_late_worker_and_same_task_recovers() {
    let directory = tempfile::tempdir().unwrap();
    let starts = directory.path().join("worker-starts.jsonl");
    let late = directory.path().join("late-success.txt");
    let worker = directory.path().join("deadline-worker.py");
    let source = r#"import json,os,pathlib,sys,time
os.environ['DEEPSEEK_API_KEY']=''
starts=pathlib.Path(STARTS)
first=not starts.exists()
with starts.open('a') as f:
 f.write(json.dumps(dict(pid=os.getpid(),first=first))+'\n'); f.flush()
for line in sys.stdin:
 r=json.loads(line)
 if first:
  time.sleep(31)
  pathlib.Path(LATE).write_text('late success was emitted')
 task=r['trusted_task']; refs=[dict(source_ref=task['source_ref'],quote=task['text'])]
 def field(value):return dict(status='RESOLVED',value=value,evidence_refs=refs)
 c=dict(schema_version='traceguard.task_constraint.v2',task_ref=task['source_ref'],action=field('READ'),object=field(['customers']),target=field(['acme']),side_effect=field('NONE'),reference_resolution=dict(status='RESOLVED',unresolved_refs=[]),write_relation=dict(status='NOT_APPLICABLE',pairs=[],evidence_refs=refs))
 print(json.dumps(dict(id=r['id'],status='SUCCESS',constraint=c,error_code=None,responder_calls=1,model_metadata={})),flush=True)
"#.replace("STARTS", &serde_json::to_string(&starts.to_string_lossy()).unwrap())
        .replace("LATE", &serde_json::to_string(&late.to_string_lossy()).unwrap());
    fs::write(&worker, source).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream_calls = calls.clone();
    let upstream = Router::new().fallback(move || {
        let calls = upstream_calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({"jsonrpc":"2.0","id":7,"result":{"rows":[]}}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let events = directory.path().join("events.jsonl");
    let config = Config {
        listen: "127.0.0.1:0".into(),
        upstream: address.clone(),
        contexts: directory.path().join("contexts.jsonl"),
        events: events.clone(),
        frames: None,
        workload_id: "opspilot-app".into(),
        run_id: "rs1-total-deadline".into(),
        mode: "block".into(),
        semantic_mode: "Candidate".into(),
        semantic_worker: Some(vec![
            "python3".into(),
            worker.to_string_lossy().into_owned(),
        ]),
        routes: BTreeMap::from([(
            "/mcp".into(),
            RouteConfig {
                destination: "mcp-customer-db".into(),
                capability: "mcp.customer_db.query".into(),
                upstream: address,
            },
        )]),
    };
    let mut ledger = Ledger::new(config.contexts.clone());
    let principal = json!({"sub":"deadline-user","role":"user","scope":{"tenant":"acme"}});
    let context = ledger
        .create_context(&config.run_id, &config.workload_id, principal.clone())
        .unwrap();
    let cid = context["ref"]["context_id"].as_str().unwrap();
    ledger
        .create_invocation(cid, &config.workload_id, "agent.run", None, None)
        .unwrap();
    ledger
        .append(
            gateway::build_context_event(&context, &principal, &json!({"prompt":"查询 acme 客户"}))
                .unwrap(),
        )
        .unwrap();
    let app = collector::router(config).unwrap();

    let began = Instant::now();
    let (status, body) = tokio::time::timeout(Duration::from_secs(40), query(&app, cid))
        .await
        .expect("the 30-second budget failed to terminate");
    let elapsed = began.elapsed();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["data"]["reason"], "semantic_timeout");
    assert!(
        elapsed >= Duration::from_secs(29) && elapsed < Duration::from_secs(35),
        "unexpected actual deadline: {elapsed:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "timed-out call reached upstream"
    );
    let first: Value =
        serde_json::from_str(fs::read_to_string(&starts).unwrap().lines().next().unwrap()).unwrap();
    let first_pid = first["pid"].as_u64().unwrap();
    assert!(
        !Path::new(&format!("/proc/{first_pid}")).exists(),
        "timed-out worker was not reaped"
    );
    assert!(!late.exists());

    // Same context/task is deliberate: a cached late allow would skip the new worker.
    let (status, _) = tokio::time::timeout(Duration::from_secs(5), query(&app, cid))
        .await
        .expect("next request failed to recover");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let processes: Vec<Value> = fs::read_to_string(&starts)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(processes.len(), 2);
    assert_ne!(processes[0]["pid"], processes[1]["pid"]);
    let recovery_pid = processes[1]["pid"].as_u64().unwrap();
    if let Some(remaining) = Duration::from_millis(31_300).checked_sub(began.elapsed()) {
        tokio::time::sleep(remaining).await;
    }
    assert!(
        !late.exists(),
        "old worker emitted its scheduled late success"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "late success caused another tool dispatch"
    );

    let rows: Vec<Value> = fs::read_to_string(events)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let semantic: Vec<_> = rows
        .iter()
        .filter(|row| row["channel"] == "semantic")
        .collect();
    assert_eq!(semantic.len(), 2);
    assert_eq!(semantic[0]["payload"]["reason"], "semantic_timeout");
    assert_eq!(semantic[0]["proof_kind"], "protected_upstream_not_reached");
    assert_eq!(semantic[0]["upstream_forwarded"], false);
    assert_eq!(semantic[1]["payload"]["extraction_reused"], false);
    assert_eq!(
        semantic[1]["payload"]["observation"]["semantic_result"],
        "ALIGNED"
    );
    assert_ne!(
        semantic[0]["request_event_id"],
        semantic[1]["request_event_id"]
    );
    assert_ne!(semantic[0]["attempt_id"], semantic[1]["attempt_id"]);
    server.abort();
    drop(app);
    // Worker kill-on-drop also must not leave this test's replacement process alive.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Path::new(&format!("/proc/{recovery_pid}")).exists() {
        assert!(
            Instant::now() < deadline,
            "replacement worker survived test cleanup"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let report = json!({"status":"PASS","scope":"native Collector/SemanticBridge with stdio-only local worker double",
        "deadline_ms":30000,"observed_elapsed_ms":elapsed.as_secs_f64()*1000.0,"first_http_status":403,
        "first_reason":"semantic_timeout","first_worker_reaped":true,"scheduled_late_success_ms":31000,
        "late_success_emitted":false,"next_same_task_status":200,"next_extraction_reused":false,
        "worker_starts":2,"upstream_calls":1,"workers_stopped_after_test":true,"paid_model_calls":0,
        "checked_at":traceguard_core::types::now()});
    let out =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/environment/semantic-deadline.json");
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    fs::write(&out, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    println!("semantic deadline report: {}\n{report}", out.display());
}
