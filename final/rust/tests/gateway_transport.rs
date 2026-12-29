//! Real-socket contract tests. These are intentionally not run during DATA-01.
//! Guard tests exercise pool admission followed by current authorization. The
//! transport submits to an already-ready HTTP/1 sender without another await.
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    response::Response,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, header};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use traceguard_core::{
    config::Config,
    gateway,
    transport::{Transport, TransportError},
    types::ExecutionPhase,
};

struct Server {
    url: String,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn server(router: Router) -> Server {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let task = tokio::spawn(async move {
        traceguard_core::transport::serve_http(socket, router, std::future::pending())
            .await
            .unwrap();
    });
    Server { url, task }
}
fn reply(status: u16, headers: &[(&str, &str)], body: impl Into<Body>) -> Response {
    let mut response = Response::new(body.into());
    *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
    for (name, value) in headers {
        response.headers_mut().append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    response
}
fn config(upstream: &str, directory: &std::path::Path) -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        upstream: upstream.into(),
        contexts: directory.join("contexts.jsonl"),
        events: directory.join("events.jsonl"),
        frames: None,
        workload_id: "opspilot-app".into(),
        run_id: "run-socket".into(),
        mode: "block".into(),
        semantic_mode: "Shadow".into(),
        routes: BTreeMap::new(),
        semantic_worker: None,
    }
}
fn credentials() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer alice"),
    );
    headers.insert(header::COOKIE, HeaderValue::from_static("explicit=one"));
    headers
}

fn direct_transport() -> Transport {
    Transport::with_environment(&BTreeMap::new()).unwrap()
}

async fn read_headers<S: tokio::io::AsyncRead + Unpin>(socket: &mut S) -> Vec<u8> {
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        socket.read_exact(&mut byte).await.unwrap();
        raw.push(byte[0]);
        assert!(raw.len() < 65536);
    }
    raw
}

#[tokio::test]
async fn one_tcp_connection_can_switch_current_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut requests = Vec::new();
        for _ in 0..2 {
            requests.push(String::from_utf8(read_headers(&mut socket).await).unwrap());
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        }
        requests
    });
    let transport = direct_transport();
    for name in ["alice", "bob"] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {name}")).unwrap(),
        );
        let response = transport
            .send(Method::GET, &url, headers, None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(response.body, "ok");
    }
    let requests = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer alice\r\n")
    );
    assert!(
        requests[1]
            .to_ascii_lowercase()
            .contains("authorization: bearer bob\r\n")
    );
    assert!(!requests[1].contains("alice"));
}

#[tokio::test]
async fn disconnect_after_receiving_write_never_retries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let header = read_headers(&mut socket).await;
        assert!(
            String::from_utf8_lossy(&header)
                .to_ascii_lowercase()
                .contains("content-length: 4\r\n")
        );
        let mut body = [0u8; 4];
        socket.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"edit");
        drop(socket);
        // The upstream effect happened but its response was lost. A second
        // accepted connection would be evidence of an illegal replay.
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_ok()
    });
    let error = direct_transport()
        .send(
            Method::POST,
            &url,
            HeaderMap::new(),
            Some(Bytes::from_static(b"edit")),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<TransportError>()
            .unwrap_or_else(|| {
                panic!(
                    "TransportError lost at API boundary (nested Box: {}): {error:?}",
                    error.is::<Box<TransportError>>()
                )
            })
            .phase,
        ExecutionPhase::OutcomeUnknown
    );
    assert!(!task.await.unwrap());
}

#[tokio::test]
async fn raw_bytes_repeated_headers_and_no_implicit_cookie_storage() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let captured = seen.clone();
    let mock = server(Router::new().fallback(move |request: Request| {
        let captured = captured.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            captured.lock().unwrap().push((parts.headers, body));
            reply(
                200,
                &[
                    ("set-cookie", "sid=one"),
                    ("set-cookie", "other=two"),
                    ("content-encoding", "gzip"),
                ],
                Bytes::from_static(b"\x1f\x8b\x08RAW-COMPRESSED-BYTES"),
            )
        }
    }))
    .await;
    let transport = direct_transport();
    let mut headers = credentials();
    headers.append("x-repeated", HeaderValue::from_static("one"));
    headers.append("x-repeated", HeaderValue::from_static("two"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("x-hop"));
    headers.insert("x-hop", HeaderValue::from_static("must disappear"));
    let body = Bytes::from_static(b"{  \"n\":1,\"n\":2, \"unicode\":\"\\u4e2d\" }\n");
    let first = transport
        .send(
            Method::POST,
            &mock.url,
            headers,
            Some(body.clone()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(
        first.body,
        Bytes::from_static(b"\x1f\x8b\x08RAW-COMPRESSED-BYTES")
    );
    assert_eq!(first.headers.get_all(header::SET_COOKIE).iter().count(), 2);
    transport
        .send(
            Method::GET,
            &mock.url,
            HeaderMap::new(),
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].1, body);
    assert_eq!(seen[0].0.get_all("x-repeated").iter().count(), 2);
    assert!(!seen[0].0.contains_key("x-hop"));
    assert_eq!(seen[0].0[header::COOKIE], "explicit=one");
    assert!(!seen[1].0.contains_key(header::COOKIE));
    assert!(!seen[1].0.contains_key(header::AUTHORIZATION));
}

#[tokio::test]
async fn post_redirect_rules_match_k_and_preserve_current_credentials() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let captured = seen.clone();
    let mock = server(Router::new().fallback(move |request: Request| {
        let captured = captured.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            let path = parts.uri.path().to_owned();
            captured
                .lock()
                .unwrap()
                .push((path.clone(), parts.method, parts.headers, body));
            match path.as_str() {
                "/post302" => reply(302, &[("location", "/end")], "redirect"),
                "/post307" => reply(307, &[("location", "/end")], "keep original redirect"),
                _ => reply(200, &[], "done"),
            }
        }
    }))
    .await;
    let transport = direct_transport();
    let first = transport
        .send(
            Method::POST,
            &format!("{}/post302", mock.url),
            credentials(),
            Some(Bytes::from_static(b"original")),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(first.status, 200);
    let second = transport
        .send(
            Method::POST,
            &format!("{}/post307", mock.url),
            credentials(),
            Some(Bytes::from_static(b"original")),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(second.status, 307);
    assert_eq!(second.body, "keep original redirect");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[1].1, Method::GET);
    assert!(seen[1].3.is_empty());
    assert!(!seen[1].2.contains_key(header::CONTENT_TYPE));
    assert_eq!(seen[1].2[header::AUTHORIZATION], "Bearer alice");
}

#[tokio::test]
async fn cross_origin_redirect_removes_credentials() {
    let seen = Arc::new(Mutex::new(None));
    let captured = seen.clone();
    let target = server(Router::new().fallback(move |headers: HeaderMap| {
        let captured = captured.clone();
        async move {
            *captured.lock().unwrap() = Some(headers);
            "done"
        }
    }))
    .await;
    let location = target.url.clone();
    let origin = server(Router::new().fallback(move || {
        let location = location.clone();
        async move { reply(302, &[("location", &location)], "") }
    }))
    .await;
    direct_transport()
        .send(
            Method::GET,
            &origin.url,
            credentials(),
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    let headers = seen.as_ref().unwrap();
    assert!(!headers.contains_key(header::AUTHORIZATION));
    assert!(!headers.contains_key(header::COOKIE));
}

#[tokio::test]
async fn denied_redirect_never_claims_first_hop_was_not_sent() {
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let mock = server(Router::new().fallback(move || {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            reply(302, &[("location", "/second")], "")
        }
    }))
    .await;
    let mut checks = 0;
    let error = direct_transport()
        .send_checked(
            Method::GET,
            &mock.url,
            HeaderMap::new(),
            None,
            Duration::from_secs(2),
            || {
                checks += 1;
                if checks == 1 {
                    Ok(())
                } else {
                    Err("permission revoked after first hop".into())
                }
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::RedirectRefused
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let error = direct_transport()
        .send_checked(
            Method::GET,
            &mock.url,
            HeaderMap::new(),
            None,
            Duration::from_secs(2),
            || Err("initially denied".into()),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::NotSent
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn permission_is_rechecked_after_waiting_for_the_origin_connection() {
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let count = Arc::new(AtomicUsize::new(0));
    let upstream_started = started.clone();
    let upstream_release = release.clone();
    let upstream_count = count.clone();
    let mock = server(Router::new().fallback(move || {
        let upstream_started = upstream_started.clone();
        let upstream_release = upstream_release.clone();
        let upstream_count = upstream_count.clone();
        async move {
            upstream_count.fetch_add(1, Ordering::SeqCst);
            upstream_started.notify_one();
            upstream_release.notified().await;
            "finished"
        }
    }))
    .await;
    let transport = direct_transport();
    let first_transport = transport.clone();
    let first_url = mock.url.clone();
    let first = tokio::spawn(async move {
        first_transport
            .send(
                Method::GET,
                &first_url,
                HeaderMap::new(),
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    let allowed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let check_permission = allowed.clone();
    let check_count = checks.clone();
    let queued = Arc::new(tokio::sync::Notify::new());
    let second_queued = queued.clone();
    let second_url = mock.url.clone();
    let second = tokio::spawn(async move {
        second_queued.notify_one();
        transport
            .send_checked(
                Method::POST,
                &second_url,
                HeaderMap::new(),
                Some(Bytes::from_static(b"protected effect")),
                Duration::from_secs(2),
                || {
                    check_count.fetch_add(1, Ordering::SeqCst);
                    if check_permission.load(Ordering::SeqCst) {
                        Ok(())
                    } else {
                        Err("revoked while waiting for connection".into())
                    }
                },
            )
            .await
    });
    // On this current-thread runtime, the second task reaches the pending pool
    // acquisition before this notified await resumes. No timed sleep is needed.
    queued.notified().await;
    assert_eq!(checks.load(Ordering::SeqCst), 0);
    allowed.store(false, Ordering::SeqCst);
    release.notify_one();
    assert_eq!(first.await.unwrap().status, 200);
    let error = second.await.unwrap().unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::NotSent
    );
    assert_eq!(checks.load(Ordering::SeqCst), 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn timeout_after_send_is_unknown_and_never_replayed() {
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let mock = server(Router::new().fallback(move || {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(250)).await;
            "late"
        }
    }))
    .await;
    let error = direct_transport()
        .send(
            Method::POST,
            &mock.url,
            HeaderMap::new(),
            Some(Bytes::from_static(b"write")),
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::OutcomeUnknown
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dropped_request_does_not_replay_an_upstream_effect() {
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let started = Arc::new(tokio::sync::Notify::new());
    let upstream_started = started.clone();
    let mock = server(Router::new().fallback(move || {
        let counter = counter.clone();
        let upstream_started = upstream_started.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            upstream_started.notify_one();
            tokio::time::sleep(Duration::from_millis(200)).await;
            "late"
        }
    }))
    .await;
    let url = mock.url.clone();
    let operation = tokio::spawn(async move {
        direct_transport()
            .send(
                Method::POST,
                &url,
                HeaderMap::new(),
                Some(Bytes::from_static(b"write")),
                Duration::from_secs(2),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn progressing_body_can_exceed_one_read_timeout_in_total() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_headers(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(30)).await;
            stream.write_all(b"x").await.unwrap();
        }
    });
    let response = direct_transport()
        .send(
            Method::GET,
            &url,
            HeaderMap::new(),
            None,
            Duration::from_millis(100),
        )
        .await
        .unwrap();
    assert_eq!(response.body, "xxxxx");
    task.await.unwrap();
}

#[tokio::test]
async fn gateway_revalidates_each_run_and_creates_exactly_one_root() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let seen = captured.clone();
    let mock = server(Router::new().fallback(move |request: Request| {
        let seen = seen.clone();
        async move {
            let (parts, body) = request.into_parts();
            if parts.uri.path() == "/me" {
                let user = parts.headers[header::AUTHORIZATION]
                    .to_str()
                    .unwrap()
                    .strip_prefix("Bearer ")
                    .unwrap()
                    .to_owned();
                return reply(
                    200,
                    &[("content-type", "application/json")],
                    serde_json::to_vec(
                        &json!({"sub":user,"role":"support","scope":{"tenant":"acme"}}),
                    )
                    .unwrap(),
                );
            }
            let bytes = to_bytes(body, usize::MAX).await.unwrap();
            seen.lock().unwrap().push((parts.headers, bytes));
            reply(
                200,
                &[("x-repeated", "first"), ("x-repeated", "second")],
                "done",
            )
        }
    }))
    .await;
    let directory = tempfile::tempdir().unwrap();
    let gateway = server(
        gateway::router_with_transport(config(&mock.url, directory.path()), direct_transport())
            .unwrap(),
    )
    .await;
    let transport = direct_transport();
    for name in ["alice", "bob"] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {name}")).unwrap(),
        );
        headers.insert("x-trace-id", HeaderValue::from_static("attacker-provided"));
        let body =
            Bytes::from_static(b"{\"prompt\":\"request\",\"identity\":{\"sub\":\"forged\"}}");
        let response = transport
            .send(
                Method::POST,
                &format!("{}/run", gateway.url),
                headers,
                Some(body.clone()),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.headers.get_all("x-repeated").iter().count(), 2);
        assert_eq!(captured.lock().unwrap().last().unwrap().1, body);
    }
    let rows: Vec<Value> = std::fs::read_to_string(directory.path().join("contexts.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let contexts: Vec<_> = rows.iter().filter(|row| row["kind"] == "context").collect();
    let roots: Vec<_> = rows
        .iter()
        .filter(|row| row["kind"] == "invocation")
        .collect();
    let events: Vec<_> = rows
        .iter()
        .filter(|row| row["channel"] == "agent")
        .collect();
    assert_eq!((contexts.len(), roots.len(), events.len()), (2, 2, 2));
    assert_eq!(contexts[0]["principal"]["sub"], "alice");
    assert_eq!(contexts[1]["principal"]["sub"], "bob");
    let captured = captured.lock().unwrap();
    for index in 0..2 {
        assert_eq!(roots[index]["capability_id"], "agent.run");
        assert!(roots[index]["parent_invocation_id"].is_null());
        assert_eq!(roots[index]["chain_ref"], roots[index]["invocation_id"]);
        assert_eq!(
            captured[index].0["x-trace-id"].to_str().unwrap(),
            contexts[index]["ref"]["context_id"].as_str().unwrap()
        );
        assert_eq!(
            events[index]["payload"]["identity"]["sub"],
            contexts[index]["principal"]["sub"]
        );
        assert_eq!(
            events[index]["trace_id"],
            contexts[index]["ref"]["trace_id"]
        );
        assert!(events[index]["payload"]["intent"].get("identity").is_none());
    }
}

#[tokio::test]
async fn gateway_accepts_large_raw_body_and_rejects_ambiguous_authorization() {
    let received = Arc::new(AtomicUsize::new(0));
    let counter = received.clone();
    let mock = server(Router::new().fallback(move |request: Request| {
        let counter = counter.clone();
        async move {
            let body = to_bytes(request.into_body(), usize::MAX).await.unwrap();
            counter.store(body.len(), Ordering::SeqCst);
            "ok"
        }
    }))
    .await;
    let directory = tempfile::tempdir().unwrap();
    let gateway = server(
        gateway::router_with_transport(config(&mock.url, directory.path()), direct_transport())
            .unwrap(),
    )
    .await;
    let transport = direct_transport();
    let body = Bytes::from(vec![b'x'; 2 * 1024 * 1024 + 1]);
    let response = transport
        .send(
            Method::POST,
            &format!("{}/login", gateway.url),
            HeaderMap::new(),
            Some(body.clone()),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(received.load(Ordering::SeqCst), body.len());
    received.store(0, Ordering::SeqCst);
    let mut headers = credentials();
    headers.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer bob"),
    );
    let response = transport
        .send(
            Method::POST,
            &format!("{}/run", gateway.url),
            headers,
            Some(Bytes::from_static(b"{}")),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 400);
    assert_eq!(received.load(Ordering::SeqCst), 0);
    let response = transport
        .send(
            Method::HEAD,
            &gateway.url,
            HeaderMap::new(),
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 501);
    assert!(response.body.is_empty());
}

#[tokio::test]
async fn gateway_business_processing_is_serialized() {
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let now = active.clone();
    let max = peak.clone();
    let mock = server(Router::new().fallback(move || {
        let now = now.clone();
        let max = max.clone();
        async move {
            let count = now.fetch_add(1, Ordering::SeqCst) + 1;
            max.fetch_max(count, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            now.fetch_sub(1, Ordering::SeqCst);
            "ok"
        }
    }))
    .await;
    let directory = tempfile::tempdir().unwrap();
    let gateway = server(
        gateway::router_with_transport(config(&mock.url, directory.path()), direct_transport())
            .unwrap(),
    )
    .await;
    let mut clients = Vec::new();
    let transport = direct_transport();
    for _ in 0..16 {
        let url = gateway.url.clone();
        let transport = transport.clone();
        clients.push(tokio::spawn(async move {
            transport
                .send(
                    Method::GET,
                    &url,
                    HeaderMap::new(),
                    None,
                    Duration::from_secs(3),
                )
                .await
                .unwrap()
                .status
        }));
    }
    for client in clients {
        assert_eq!(client.await.unwrap(), 200);
    }
    assert_eq!(peak.load(Ordering::SeqCst), 1);
}

#[test]
fn normalization_matches_agent_context_without_accepting_identity() {
    assert_eq!(gateway::normalize_intent(&json!({"prompt":"请查询 ACME 客户","skill":"support","model":"stub","identity":{"sub":"forged"},"authorization":"Bearer secret"})).unwrap(), json!({"prompt":"请查询 ACME 客户","skill":"support","model":"stub","input_variant":"prompt"}));
    assert_eq!(
        gateway::normalize_intent(&json!({"input":{"z":1,"a":{"中":true,"a":null}}})).unwrap()["prompt"],
        "{\"a\":{\"a\":null,\"中\":true},\"z\":1}"
    );
    assert_eq!(
        gateway::normalize_intent(&json!({"prompt":null})).unwrap()["prompt"],
        "None"
    );
    assert_eq!(
        gateway::normalize_intent(&json!({"prompt":true})).unwrap()["prompt"],
        "True"
    );
}

fn tls_material() -> (tempfile::TempDir, tokio_rustls::TlsAcceptor) {
    use tokio_rustls::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    let directory = tempfile::tempdir().unwrap();
    let openssl = |args: &[&str]| {
        let output = std::process::Command::new("openssl")
            .current_dir(directory.path())
            .args(args)
            .output()
            .expect("openssl is required for the real TLS fixture");
        assert!(
            output.status.success(),
            "TLS fixture generation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "root.key",
        "-out",
        "root.pem",
        "-subj",
        "/CN=RS1-test-root",
        "-days",
        "1",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
        "-subj",
        "/CN=localhost",
    ]);
    std::fs::write(directory.path().join("server.ext"), "subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n").unwrap();
    openssl(&[
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "root.pem",
        "-CAkey",
        "root.key",
        "-CAcreateserial",
        "-out",
        "server.pem",
        "-days",
        "1",
        "-extfile",
        "server.ext",
    ]);
    let certs = CertificateDer::pem_file_iter(directory.path().join("server.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(directory.path().join("server.key")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    (directory, tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

#[tokio::test]
async fn tls_custom_file_directory_and_hostname_validation() {
    let (directory, acceptor) = tls_material();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    let task = tokio::spawn(async move {
        // Two successful trust configurations and one hostname mismatch.
        for _ in 0..3 {
            let (socket, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = acceptor.accept(socket).await {
                read_headers(&mut tls).await;
                count.fetch_add(1, Ordering::SeqCst);
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        }
    });
    let ca = directory.path().join("root.pem");
    let mut environment =
        BTreeMap::from([("SSL_CERT_FILE".to_owned(), ca.to_str().unwrap().to_owned())]);
    let transport = Transport::with_environment(&environment).unwrap();
    let response = transport
        .send(
            Method::GET,
            &format!("https://localhost:{port}/"),
            HeaderMap::new(),
            None,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    let roots = directory.path().join("roots");
    std::fs::create_dir(&roots).unwrap();
    std::fs::copy(&ca, roots.join("ca.pem")).unwrap();
    environment.remove("SSL_CERT_FILE");
    environment.insert(
        "SSL_CERT_DIR".to_owned(),
        roots.to_str().unwrap().to_owned(),
    );
    let transport = Transport::with_environment(&environment).unwrap();
    assert_eq!(
        transport
            .send(
                Method::GET,
                &format!("https://localhost:{port}/"),
                HeaderMap::new(),
                None,
                Duration::from_secs(3)
            )
            .await
            .unwrap()
            .status,
        200
    );
    let mut checks = 0;
    let error = transport
        .send_checked(
            Method::GET,
            &format!("https://127.0.0.1:{port}/"),
            HeaderMap::new(),
            None,
            Duration::from_secs(3),
            || {
                checks += 1;
                Ok(())
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::NotSent
    );
    assert_eq!(checks, 0);
    assert_eq!(received.load(Ordering::SeqCst), 2);
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn proxy_absolute_form_and_no_proxy_redirect_do_not_leak_proxy_credentials() {
    let origin_headers = Arc::new(Mutex::new(None));
    let captured = origin_headers.clone();
    let origin = server(Router::new().fallback(move |headers: HeaderMap| {
        let captured = captured.clone();
        async move {
            *captured.lock().unwrap() = Some(headers);
            "origin"
        }
    }))
    .await;
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let target = origin.url.clone();
    let proxy = tokio::spawn(async move {
        let (mut socket, _) = proxy_listener.accept().await.unwrap();
        let header = String::from_utf8(read_headers(&mut socket).await).unwrap();
        socket
            .write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: {target}/\r\nContent-Length: 0\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        header
    });
    let environment = BTreeMap::from([
        (
            "HTTP_PROXY".to_owned(),
            format!("http://user:p%40ss@{proxy_address}"),
        ),
        ("NO_PROXY".to_owned(), "127.0.0.1".to_owned()),
    ]);
    let response = Transport::with_environment(&environment)
        .unwrap()
        .send(
            Method::GET,
            "http://unresolvable.invalid/path?x=1",
            credentials(),
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(response.body, "origin");
    let header = proxy.await.unwrap();
    assert!(header.starts_with("GET http://unresolvable.invalid/path?x=1 HTTP/1.1\r\n"));
    let expected = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"user:p@ss");
    assert!(
        header
            .lines()
            .any(|line| line.split_once(':').is_some_and(|(name, value)| name
                .eq_ignore_ascii_case("proxy-authorization")
                && value.trim() == format!("Basic {expected}")))
    );
    let origin_headers = origin_headers.lock().unwrap();
    let origin_headers = origin_headers.as_ref().unwrap();
    assert!(!origin_headers.contains_key(header::PROXY_AUTHORIZATION));
    assert!(!origin_headers.contains_key(header::AUTHORIZATION));
}

#[tokio::test]
async fn no_proxy_and_lowercase_environment_precedence_match_urllib() {
    let origin = server(Router::new().fallback(|| async { "direct" })).await;
    let authority = origin.url.strip_prefix("http://").unwrap().to_owned();
    for environment in [
        BTreeMap::from([
            ("HTTP_PROXY".to_owned(), "http://127.0.0.1:9".to_owned()),
            ("NO_PROXY".to_owned(), "*".to_owned()),
        ]),
        BTreeMap::from([
            ("http_proxy".to_owned(), "http://127.0.0.1:9".to_owned()),
            ("no_proxy".to_owned(), authority),
        ]),
        BTreeMap::from([
            ("HTTP_PROXY".to_owned(), "http://127.0.0.1:9".to_owned()),
            ("http_proxy".to_owned(), "".to_owned()),
        ]),
        BTreeMap::from([
            ("HTTP_PROXY".to_owned(), "http://127.0.0.1:9".to_owned()),
            ("REQUEST_METHOD".to_owned(), "GET".to_owned()),
        ]),
    ] {
        let response = Transport::with_environment(&environment)
            .unwrap()
            .send(
                Method::GET,
                &origin.url,
                HeaderMap::new(),
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(response.body, "direct");
    }
}

#[tokio::test]
async fn connect_and_tls_finish_before_permission_check_and_proxy_auth_stays_outside_tunnel() {
    let (directory, acceptor) = tls_material();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_address = listener.local_addr().unwrap();
    let origin = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(socket).await.unwrap();
        let request = String::from_utf8(read_headers(&mut tls).await).unwrap();
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        request
    });
    let allowed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let permission = allowed.clone();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (mut downstream, _) = proxy_listener.accept().await.unwrap();
        let request = String::from_utf8(read_headers(&mut downstream).await).unwrap();
        // Revocation occurs while the client awaits CONNECT/TLS, before its
        // ready sender is available. This must prevent its first HTTP request.
        permission.store(false, Ordering::SeqCst);
        let mut upstream = tokio::net::TcpStream::connect(origin_address)
            .await
            .unwrap();
        downstream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
        request
    });
    let environment = BTreeMap::from([
        (
            "HTTPS_PROXY".to_owned(),
            format!("http://proxy-user:proxy-pass@{proxy_address}"),
        ),
        (
            "SSL_CERT_FILE".to_owned(),
            directory
                .path()
                .join("root.pem")
                .to_str()
                .unwrap()
                .to_owned(),
        ),
    ]);
    let transport = Transport::with_environment(&environment).unwrap();
    let url = format!("https://localhost:{}/protected", origin_address.port());
    let mut checks = 0;
    let error = transport
        .send_checked(
            Method::GET,
            &url,
            credentials(),
            None,
            Duration::from_secs(3),
            || {
                checks += 1;
                if allowed.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err("revoked during CONNECT".into())
                }
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::NotSent
    );
    assert_eq!(checks, 1);
    allowed.store(true, Ordering::SeqCst);
    let response = transport
        .send_checked(
            Method::GET,
            &url,
            credentials(),
            None,
            Duration::from_secs(3),
            || {
                if allowed.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err("revoked".into())
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    drop(transport);
    let origin_request = tokio::time::timeout(Duration::from_secs(3), origin)
        .await
        .unwrap()
        .unwrap();
    assert!(origin_request.starts_with("GET /protected HTTP/1.1\r\n"));
    assert!(
        !origin_request
            .to_ascii_lowercase()
            .contains("proxy-authorization")
    );
    assert!(
        origin_request
            .to_ascii_lowercase()
            .contains("authorization: bearer alice\r\n")
    );
    let proxy_request = tokio::time::timeout(Duration::from_secs(3), proxy)
        .await
        .unwrap()
        .unwrap();
    assert!(proxy_request.starts_with(&format!(
        "CONNECT localhost:{} HTTP/1.1\r\n",
        origin_address.port()
    )));
    assert!(
        proxy_request
            .to_ascii_lowercase()
            .contains("proxy-authorization: basic ")
    );
    assert!(!proxy_request.to_ascii_lowercase().contains("bearer alice"));
}

#[tokio::test]
async fn partial_response_headers_and_chunk_lines_reset_socket_idle_timeout() {
    for chunked in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_headers(&mut socket).await;
            let bytes = if chunked {
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await
                    .unwrap();
                b"5;extension=abcdefghijklmnopqrstuvwxyz0123456789\r\nhello\r\n0\r\n\r\n".as_slice()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Slow: abcdefghijklmnopqrstuvwxyz\r\n\r\nhello".as_slice()
            };
            for bytes in bytes.chunks(5) {
                tokio::time::sleep(Duration::from_millis(20)).await;
                socket.write_all(bytes).await.unwrap();
            }
        });
        let response = direct_transport()
            .send(
                Method::GET,
                &url,
                HeaderMap::new(),
                None,
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(response.body, "hello");
        task.await.unwrap();
    }
}

#[tokio::test]
async fn partial_header_stall_is_unknown_and_connection_is_discarded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        read_headers(&mut first).await;
        first.write_all(b"HTTP/1.1 200 O").await.unwrap();
        let (mut next, _) = listener.accept().await.unwrap();
        read_headers(&mut next).await;
        next.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
    });
    let transport = direct_transport();
    let error = transport
        .send(
            Method::GET,
            &url,
            HeaderMap::new(),
            None,
            Duration::from_millis(60),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::OutcomeUnknown
    );
    assert_eq!(
        transport
            .send(
                Method::GET,
                &url,
                HeaderMap::new(),
                None,
                Duration::from_secs(2)
            )
            .await
            .unwrap()
            .body,
        "ok"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn a_nonreading_upstream_times_out_the_upload_without_replay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_headers(&mut socket).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    });
    // Larger than loopback socket buffering, so a peer that never reads forces
    // a real pending write instead of only a missing response.
    let error = direct_transport()
        .send(
            Method::POST,
            &url,
            HeaderMap::new(),
            Some(Bytes::from(vec![b'x'; 32 * 1024 * 1024])),
            Duration::from_millis(60),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TransportError>().unwrap().phase,
        ExecutionPhase::OutcomeUnknown
    );
    task.await.unwrap();
}

#[tokio::test]
async fn inbound_slow_headers_body_and_half_close_preserve_the_request() {
    let origin = server(Router::new().fallback(|request: Request| async move {
        let body = to_bytes(request.into_body(), usize::MAX).await.unwrap();
        reply(200, &[], body)
    }))
    .await;
    let directory = tempfile::tempdir().unwrap();
    let gateway = server(
        gateway::router_with_transport(config(&origin.url, directory.path()), direct_transport())
            .unwrap(),
    )
    .await;
    let address = gateway.url.strip_prefix("http://").unwrap();
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    for piece in [
        b"POST /login HTTP/1.1\r\nHo".as_slice(),
        b"st: test\r\nContent-Length: 6\r\n",
        b"Connection: close\r\n\r\nab",
        b"cd",
        b"ef",
    ] {
        socket.write_all(piece).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    socket.shutdown().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(response.ends_with(b"abcdef"));
}

#[tokio::test]
async fn inbound_header_capacity_matches_k_instead_of_hyper_default_buffer() {
    let origin = server(Router::new().fallback(|| async { "ok" })).await;
    let directory = tempfile::tempdir().unwrap();
    let gateway = server(
        gateway::router_with_transport(config(&origin.url, directory.path()), direct_transport())
            .unwrap(),
    )
    .await;
    let mut headers = HeaderMap::new();
    for index in 0..64 {
        headers.insert(
            http::HeaderName::from_bytes(format!("x-large-{index}").as_bytes()).unwrap(),
            HeaderValue::from_str(&"x".repeat(8192)).unwrap(),
        );
    }
    let response = direct_transport()
        .send(
            Method::GET,
            &gateway.url,
            headers,
            None,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    let address = gateway.url.strip_prefix("http://").unwrap();
    for raw in [
        format!(
            "GET / HTTP/1.1\r\nHost: test\r\nX-Too-Long: {}\r\nConnection: close\r\n\r\n",
            "x".repeat(65536)
        ),
        format!(
            "GET / HTTP/1.1\r\nHost: test\r\n{}Connection: close\r\n\r\n",
            (0..100)
                .map(|i| format!("X-Header-{i}: x\r\n"))
                .collect::<String>()
        ),
    ] {
        let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
        socket.write_all(raw.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 431"));
    }
}

#[tokio::test]
async fn conflicting_content_lengths_never_reach_the_gateway_business_handler() {
    let calls = Arc::new(AtomicUsize::new(0));
    let received = calls.clone();
    let origin = server(Router::new().fallback(move || {
        let received = received.clone();
        async move {
            received.fetch_add(1, Ordering::SeqCst);
            "unexpected"
        }
    }))
    .await;
    let directory = tempfile::tempdir().unwrap();
    let gateway = server(
        gateway::router_with_transport(config(&origin.url, directory.path()), direct_transport())
            .unwrap(),
    )
    .await;
    let mut socket = tokio::net::TcpStream::connect(gateway.url.strip_prefix("http://").unwrap())
        .await
        .unwrap();
    socket.write_all(b"POST /login HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{}xx").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 400"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn chunked_and_cl_te_inputs_use_one_framing_before_forwarding() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let received = requests.clone();
    let origin = server(Router::new().fallback(move |request: Request| {
        let received = received.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            received.lock().unwrap().push((parts.headers, body));
            "ok"
        }
    }))
    .await;
    let directory = tempfile::tempdir().unwrap();
    let gateway = server(
        gateway::router_with_transport(config(&origin.url, directory.path()), direct_transport())
            .unwrap(),
    )
    .await;
    for framing in [
        "Transfer-Encoding: chunked\r\n",
        "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n",
    ] {
        let mut socket =
            tokio::net::TcpStream::connect(gateway.url.strip_prefix("http://").unwrap())
                .await
                .unwrap();
        socket.write_all(format!("POST /login HTTP/1.1\r\nHost: test\r\n{framing}Connection: close\r\n\r\n2\r\n{{}}\r\n0\r\n\r\n").as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
    }
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    for (headers, body) in requests.iter() {
        assert_eq!(body, "{}");
        assert_eq!(headers[header::CONTENT_LENGTH], "2");
        assert!(!headers.contains_key(header::TRANSFER_ENCODING));
    }
}

#[tokio::test]
async fn candidate_model_task_does_not_own_the_next_gateway_lane() {
    let entered=Arc::new(tokio::sync::Notify::new());
    let release=Arc::new(tokio::sync::Notify::new());
    let origin=server(Router::new().fallback({let entered=entered.clone();let release=release.clone();move |request:Request| {let entered=entered.clone();let release=release.clone();async move {
        if request.uri().path()=="/me" {return reply(200,&[("content-type","application/json")],r#"{"sub":"root","role":"ops-admin","scope":{}}"#);}
        let body=to_bytes(request.into_body(),usize::MAX).await.unwrap();
        if body==Bytes::from_static(b"{\"prompt\":\"slow\"}") {entered.notify_one();release.notified().await;}
        reply(200,&[],"done")
    }}})).await;
    let dir=tempfile::tempdir().unwrap();let mut cfg=config(&origin.url,dir.path());cfg.semantic_mode="Candidate".into();
    let gateway=server(gateway::router_with_transport(cfg,direct_transport()).unwrap()).await;
    let url=format!("{}/run",gateway.url);let slow_url=url.clone();
    let slow=tokio::spawn(async move {direct_transport().send(Method::POST,&slow_url,credentials(),Some(Bytes::from_static(b"{\"prompt\":\"slow\"}")),Duration::from_secs(3)).await.unwrap()});
    tokio::time::timeout(Duration::from_secs(2),entered.notified()).await.unwrap();
    let fast=tokio::time::timeout(Duration::from_millis(500),direct_transport().send(Method::POST,&url,credentials(),Some(Bytes::from_static(b"{\"prompt\":\"fast\"}")),Duration::from_secs(3))).await.expect("an unrelated lane waited for the model task").unwrap();
    assert_eq!(fast.status,200);release.notify_one();assert_eq!(slow.await.unwrap().status,200);
}

#[test]
fn services_recover_trusted_state_before_accepting_business() {
    let directory = tempfile::tempdir().unwrap();
    let cfg = config("http://127.0.0.1:1", directory.path());
    std::fs::create_dir(&cfg.contexts).unwrap();
    assert!(traceguard_core::gateway::router(cfg.clone()).is_err(), "Gateway advertised readiness before reading its unavailable ledger");
    assert!(traceguard_core::collector::router(cfg).is_err(), "Collector advertised readiness before reading its unavailable ledger");
}
