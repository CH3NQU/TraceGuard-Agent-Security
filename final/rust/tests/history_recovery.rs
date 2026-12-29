//! Opt-in recovery of the actual CORE01 K ledger, never the source in place.
//! Run only in an assigned functional-test window, with an explicit source:
//! TRACEGUARD_HISTORY_SOURCE=/.../experiment-artifacts cargo +stable test \
//!   --test history_recovery -- --ignored --nocapture
//! This is ledger/local-Collector coverage, not full container/frame recovery.
use axum::{Router, body::Body};
use http::{Request, StatusCode};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tower::ServiceExt;
use traceguard_core::{
    collector,
    config::{Config, RouteConfig},
    gateway,
    ledger::Ledger,
};

const SOURCE_BYTES: usize = 17_687_510;
const SOURCE_SHA256: &str = "da20fc9039be56ae31fe2149f16e68dbb7b708e164c7237c795c5c9c00498dc6";
const HISTORICAL_CONTEXTS: usize = 5217;
const WORKLOAD: &str = "opspilot-app";
const NEW_TENANT: &str = "rust-recovery";

fn sha256(path: &Path) -> String {
    let output = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("Linux sha256sum is required for this explicit recovery test");
    assert!(output.status.success(), "sha256sum failed: {output:?}");
    let output = String::from_utf8(output.stdout).unwrap();
    output.split_whitespace().next().unwrap().to_owned()
}

async fn query(app: &Router, context: &str, tenant: &str) -> StatusCode {
    let body = serde_json::to_vec(&json!({
        "jsonrpc":"2.0", "id":1, "method":"tools/call",
        "params":{"name":"query","arguments":{"tenant":tenant}}
    }))
    .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("x-trace-id", context)
        .body(Body::from(body))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
#[ignore = "requires explicit TRACEGUARD_HISTORY_SOURCE and an assigned functional-test window"]
async fn actual_k_5217_ledger_recovers_and_continues_without_identity_crossover() {
    let supplied = PathBuf::from(std::env::var_os("TRACEGUARD_HISTORY_SOURCE").expect(
        "set TRACEGUARD_HISTORY_SOURCE to the original CORE01 artifact directory or ledger",
    ));
    let source = if supplied.is_dir() {
        supplied.join("trusted-runtime/contexts.jsonl")
    } else {
        supplied
    }
    .canonicalize()
    .unwrap();
    let original = fs::read(&source).unwrap();
    assert_eq!(
        original.len(),
        SOURCE_BYTES,
        "not the audited CORE01 ledger"
    );
    assert_eq!(sha256(&source), SOURCE_SHA256);
    assert_eq!(original.last(), Some(&b'\n'));

    let artifacts = Path::new(env!("CARGO_MANIFEST_DIR")).join("artifacts/history-recovery");
    fs::create_dir_all(&artifacts).unwrap();
    let directory = tempfile::Builder::new()
        .prefix("ledger-")
        .tempdir_in(&artifacts)
        .unwrap();
    let restored = directory.path().join("contexts.jsonl");
    fs::write(&restored, &original).unwrap();
    assert_eq!(sha256(&restored), SOURCE_SHA256);

    // A brand-new index must discover all historical identities from bytes.
    let mut cold = Ledger::new(restored.clone());
    let records = cold.records().unwrap();
    let historical: Vec<_> = records.iter().filter(|r| r["kind"] == "context").collect();
    let ids: HashSet<_> = historical
        .iter()
        .map(|r| r["ref"]["context_id"].as_str().unwrap())
        .collect();
    assert_eq!(historical.len(), HISTORICAL_CONTEXTS);
    assert_eq!(ids.len(), HISTORICAL_CONTEXTS);
    assert_eq!(records.len(), 33_894);
    let counts = |kind: &str| records.iter().filter(|r| r["kind"] == kind).count();
    assert_eq!(counts("permission_generation"), 5217);
    assert_eq!(counts("invocation"), 11_730);
    assert_eq!(counts("attempt"), 6513);
    for context in &historical {
        let cid = context["ref"]["context_id"].as_str().unwrap();
        assert_eq!(
            cold.resolve(cid, WORKLOAD).unwrap().as_ref(),
            Some(*context)
        );
        let root = cold.resolve_root_invocation(cid, WORKLOAD).unwrap();
        assert!(root["parent_invocation_id"].is_null());
        assert_eq!(root["context_id"], cid);
        assert_eq!(root["run_id"], context["ref"]["run_id"]);
        assert_eq!(
            root["permission_snapshot_id"],
            cold.permission_generation(cid).unwrap()["permission_snapshot_id"]
        );
    }
    let historical_context = historical
        .iter()
        .find(|r| r["principal"]["sub"] == "lwang" && r["principal"]["scope"]["tenant"] == "acme")
        .unwrap();
    let old_id = historical_context["ref"]["context_id"].as_str().unwrap();
    let old_root = cold.resolve_root_invocation(old_id, WORKLOAD).unwrap();
    let old_generation = cold.permission_generation(old_id).unwrap();

    let principal =
        json!({"sub":"rust-recovery-user","role":"support-agent","scope":{"tenant":NEW_TENANT}});
    let current = cold
        .create_context("rust-01-cold-recovery", WORKLOAD, principal.clone())
        .unwrap();
    let current_id = current["ref"]["context_id"].as_str().unwrap();
    assert!(!ids.contains(current_id));
    let current_root = cold
        .create_invocation(current_id, WORKLOAD, "agent.run", None, None)
        .unwrap();
    cold.append(
        gateway::build_context_event(
            &current,
            &principal,
            &json!({"prompt":"查询 rust-recovery 客户"}),
        )
        .unwrap(),
    )
    .unwrap();
    let current_generation = cold.permission_generation(current_id).unwrap();
    assert_ne!(
        current_generation["permission_snapshot_id"],
        old_generation["permission_snapshot_id"]
    );
    let length_before_rejected_parent = fs::metadata(&restored).unwrap().len();
    assert!(
        cold.create_invocation(
            current_id,
            WORKLOAD,
            "mcp.customer_db.query",
            old_root["invocation_id"].as_str(),
            None
        )
        .is_err()
    );
    assert!(
        cold.create_invocation(
            old_id,
            WORKLOAD,
            "mcp.customer_db.query",
            current_root["invocation_id"].as_str(),
            None
        )
        .is_err()
    );
    assert!(
        cold.resolve(current_id, "wrong-workload")
            .unwrap()
            .is_none()
    );
    assert!(cold.resolve(old_id, "wrong-workload").unwrap().is_none());
    assert_eq!(
        fs::metadata(&restored).unwrap().len(),
        length_before_rejected_parent
    );
    drop(cold);

    let reached = Arc::new(AtomicUsize::new(0));
    let counter = reached.clone();
    let upstream = Router::new().fallback(move || {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({"jsonrpc":"2.0","id":1,"result":{"rows":[]}}))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let events = directory.path().join("events.jsonl");
    let config = Config {
        listen: "127.0.0.1:0".into(),
        upstream: address.clone(),
        contexts: restored.clone(),
        events: events.clone(),
        frames: None,
        workload_id: WORKLOAD.into(),
        run_id: "rust-01-cold-recovery".into(),
        mode: "block".into(),
        semantic_mode: "Shadow".into(),
        semantic_worker: None,
        routes: BTreeMap::from([(
            "/mcp".into(),
            RouteConfig {
                destination: "mcp-customer-db".into(),
                capability: "mcp.customer_db.query".into(),
                upstream: address,
            },
        )]),
    };
    // The Collector owns another fresh Ledger and exercises its real send path.
    let app = collector::router(config).unwrap();
    assert_eq!(query(&app, current_id, NEW_TENANT).await, StatusCode::OK);
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert_eq!(query(&app, current_id, "acme").await, StatusCode::FORBIDDEN);
    assert_eq!(query(&app, old_id, NEW_TENANT).await, StatusCode::FORBIDDEN);
    assert_eq!(
        reached.load(Ordering::SeqCst),
        1,
        "cross-identity call reached upstream"
    );
    assert_eq!(query(&app, old_id, "acme").await, StatusCode::OK);
    assert_eq!(reached.load(Ordering::SeqCst), 2);
    server.abort();

    let observed: Vec<Value> = fs::read_to_string(&events)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let requests: Vec<_> = observed
        .iter()
        .filter(|row| row["direction"] == "request")
        .collect();
    assert_eq!(requests.len(), 4);
    for request in requests {
        let expected = if request["context_id"] == current_id {
            &current_generation
        } else {
            assert_eq!(request["context_id"], old_id);
            &old_generation
        };
        assert_eq!(
            request["permission_snapshot_id"],
            expected["permission_snapshot_id"]
        );
    }
    assert_eq!(
        observed
            .iter()
            .filter(|row| row["proof_kind"] == "protected_upstream_not_reached"
                && row["upstream_forwarded"] == false)
            .count(),
        2
    );
    let mut reopened = Ledger::new(restored.clone());
    assert_eq!(
        reopened
            .records()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "context")
            .count(),
        HISTORICAL_CONTEXTS + 1
    );
    assert_eq!(
        reopened
            .resolve_root_invocation(current_id, WORKLOAD)
            .unwrap(),
        current_root
    );
    assert_eq!(
        reopened.resolve_root_invocation(old_id, WORKLOAD).unwrap(),
        old_root
    );
    assert_eq!(
        reopened.resolve(old_id, WORKLOAD).unwrap().as_ref(),
        Some(*historical_context)
    );
    let continued = fs::read(&restored).unwrap();
    assert!(continued.len() > SOURCE_BYTES);
    assert_eq!(
        &continued[..SOURCE_BYTES],
        original.as_slice(),
        "historical prefix changed"
    );
    assert_eq!(fs::metadata(&source).unwrap().len(), SOURCE_BYTES as u64);
    assert_eq!(
        sha256(&source),
        SOURCE_SHA256,
        "original history was changed"
    );
    let report = json!({
        "status":"PASS","scope":"actual K ledger cold recovery and local Collector; not full container/frame recovery",
        "source":source,"source_bytes":SOURCE_BYTES,"source_sha256":SOURCE_SHA256,
        "historical_contexts":HISTORICAL_CONTEXTS,"historical_rows":33894,
        "contexts_after":5218,"new_roots":1,"successful_upstream_calls":2,
        "cross_identity_denials":2,"cross_parent_denials":2,"wrong_workload_denials":2,
        "historical_prefix_byte_identical":true,"original_source_unchanged":true,
        "frames_restored":false,"container_history_restored":false,"semantic_mode":"Shadow",
        "checked_at":traceguard_core::types::now(),"restored_final_bytes":continued.len()
    });
    let report_path = artifacts.join(format!("result-{}.json", uuid::Uuid::new_v4()));
    fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    println!(
        "history recovery report: {}\n{report}",
        report_path.display()
    );
}
