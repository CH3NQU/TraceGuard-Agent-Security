//! Linux kernel read accounting of the unmodified production Ledger.
//! rchar counts read bytes even from page cache; read_bytes alone cannot prove
//! that warm history was not rescanned. Per-thread counters exclude other tests.
#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{fs, fs::OpenOptions, io::Write};
use traceguard_core::{gateway, json_compat, ledger::Ledger, task, types};

fn read_chars() -> u64 {
    let io = fs::read_to_string("/proc/thread-self/io").unwrap();
    io.lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .unwrap()
        .parse()
        .unwrap()
}

fn setup(path: &std::path::Path) -> (Ledger, Value) {
    let mut ledger = Ledger::new(path.to_owned());
    let principal = json!({"sub":"user","role":"support-agent","scope":{"tenant":"acme"}});
    let context = ledger
        .create_context("run", "opspilot-app", principal.clone())
        .unwrap();
    let cid = context["ref"]["context_id"].as_str().unwrap();
    let root = ledger
        .create_invocation(cid, "opspilot-app", "agent.run", None, None)
        .unwrap();
    ledger
        .append(
            gateway::build_context_event(&context, &principal, &json!({"prompt":"查询 acme 客户"}))
                .unwrap(),
        )
        .unwrap();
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
    for (key, value) in context["ref"].as_object().unwrap() {
        request[key] = value.clone();
    }
    types::copy_binding(&invocation, &mut request);
    request["attempt_id"] = attempt["attempt_id"].clone();
    (ledger, request)
}

fn append_unrelated(path: &std::path::Path, start: usize, end: usize) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    for n in start..end {
        let row = json!({"kind":"context","ref":{"context_id":format!("unrelated-{n}"),"workload_id":"other"},"context_status":"ACTIVE","padding":"x".repeat(512)});
        serde_json::to_writer(&mut file, &row).unwrap();
        file.write_all(b"\n").unwrap();
    }
}

#[test]
fn hot_projection_reads_selected_rows_not_unrelated_history() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("contexts.jsonl");
    let (mut ledger, request) = setup(&path);
    let cid = request["context_id"].as_str().unwrap();
    let mut previous = 0;
    let mut measured = Vec::new();
    for count in [40, 4_000, 40_000] {
        append_unrelated(&path, previous, count);
        // Index new history outside the hot-read interval, as in K's original
        // projection test. The tested production path is not instrumented.
        ledger.resolve_tree(cid, "opspilot-app").unwrap().unwrap();
        let selected = ledger.projection_records_tree(&request).unwrap();
        assert_eq!(selected.len(), 4); // context, task, invocation, attempt
        let generation = ledger.permission_generation_tree(cid).unwrap();
        let selected_bytes: u64 = selected
            .iter()
            .chain(std::iter::once(&generation))
            .map(|row| json_compat::compact_tree(row, true).unwrap().len() as u64 + 1)
            .sum();
        let before = read_chars();
        for _ in 0..16 {
            let rows = ledger.projection_records_tree(&request).unwrap();
            assert_eq!(
                task::project_bound_task_tree(&request, &rows).unwrap()["text"],
                "查询 acme 客户"
            );
        }
        let bytes = read_chars() - before;
        // Selected rows must actually be reread; a zero-IO cached answer would
        // satisfy an upper bound but would drop the required tamper check.
        assert!(bytes >= selected_bytes * 16);
        // Allow only the /proc snapshot overhead, not one historical scan.
        assert!(
            bytes <= selected_bytes * 16 + 4096,
            "history={count}, read={bytes}, selected={selected_bytes}"
        );
        measured.push(json!({"unrelated_rows":count,"file_bytes":fs::metadata(&path).unwrap().len(),"repetitions":16,"selected_rows_including_generation":5,"selected_bytes_per_call":selected_bytes,"measured_rchar":bytes}));
        previous = count;
    }
    let first = measured[0]["measured_rchar"].as_u64().unwrap();
    let last = measured[2]["measured_rchar"].as_u64().unwrap();
    assert!(
        last.abs_diff(first) <= 4096,
        "hot IO grew with unrelated history"
    );

    // After the hot index exists, the next lookup may read the newly appended
    // tail and selected rows, but cannot reread all preceding history.
    let before_size = fs::metadata(&path).unwrap().len();
    append_unrelated(&path, previous, previous + 1);
    let tail_bytes = fs::metadata(&path).unwrap().len() - before_size;
    let before = read_chars();
    let rows = ledger.projection_records_tree(&request).unwrap();
    let append_read = read_chars() - before;
    assert_eq!(
        task::project_bound_task_tree(&request, &rows).unwrap()["text"],
        "查询 acme 客户"
    );
    let selected_bytes = measured[2]["selected_bytes_per_call"].as_u64().unwrap();
    assert!(append_read >= tail_bytes + selected_bytes);
    assert!(append_read <= tail_bytes + selected_bytes + 4096);
    println!(
        "{}",
        json!({"status":"PASS","measurement":"Linux /proc/thread-self/io rchar; kernel bytes read, including page-cache reads","hot_projection":measured,"new_tail_bytes":tail_bytes,"after_append_rchar":append_read,"scope":"unchanged production Ledger hot projection IO bound; not latency benchmark or parser allocation count"})
    );
}
