//! Long-lived HTTP/1 connections with a post-connect, post-ready send guard.
//!
//! Authorization checks execute synchronously after pool admission, TCP/TLS
//! establishment and sender readiness. There is no await between that check and
//! Hyper's send_request. Once submitted, requests are never replayed. Dropping
//! an in-flight send drops its connection and aborts its driver, but cannot undo
//! an upstream side effect.
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    future::Future,
    io,
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use base64::Engine;
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::Mutex as AsyncMutex,
    task::JoinHandle,
    time::{Instant, Sleep},
};
use tokio_rustls::{TlsConnector, rustls};
use url::Url;

use crate::{Result, types::ExecutionPhase};

#[derive(Debug)]
pub struct ForwardResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub phase: ExecutionPhase,
}

#[derive(Debug)]
pub struct TransportError {
    pub phase: ExecutionPhase,
    pub message: String,
}
impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for TransportError {}
// Return the public error type here. A concrete Box<TransportError> passed
// through `?` would use From<E> and become Box<Box<TransportError>>, hiding
// the execution phase from Collector's downcast at the transport boundary.
fn failure(
    phase: ExecutionPhase,
    message: impl ToString,
) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(TransportError {
        phase,
        message: message.to_string(),
    })
}
fn before_send_phase(sent_hops: usize) -> ExecutionPhase {
    if sent_hops == 0 {
        ExecutionPhase::NotSent
    } else {
        ExecutionPhase::OutcomeUnknown
    }
}

trait NetworkIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> NetworkIo for T {}

struct ProgressState {
    last: Instant,
    timeout: Duration,
    generation: u64,
}
#[derive(Clone)]
struct IoProgress(Arc<Mutex<ProgressState>>);
impl IoProgress {
    fn new(timeout: Duration) -> Self {
        Self(Arc::new(Mutex::new(ProgressState {
            last: Instant::now(),
            timeout,
            generation: 0,
        })))
    }
    fn start(&self, timeout: Duration) {
        let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        state.last = Instant::now();
        state.timeout = timeout;
        state.generation += 1;
    }
    fn note(&self) {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .last = Instant::now();
    }
    fn snapshot(&self) -> (Instant, Duration, u64) {
        let state = self.0.lock().unwrap_or_else(|error| error.into_inner());
        (state.last, state.timeout, state.generation)
    }
}

/// Observe actual TCP reads/writes, including partial headers, chunk framing,
/// TLS records and large upload progress. Frame completion is not a clock.
struct ProgressIo<S> {
    inner: S,
    progress: IoProgress,
    write_deadline: Option<(u64, Pin<Box<Sleep>>)>,
}
impl<S> ProgressIo<S> {
    fn new(inner: S, progress: IoProgress) -> Self {
        Self {
            inner,
            progress,
            write_deadline: None,
        }
    }
    fn pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let (_, timeout, generation) = self.progress.snapshot();
        if self
            .write_deadline
            .as_ref()
            .is_none_or(|(old, _)| *old != generation)
        {
            self.write_deadline = Some((generation, Box::pin(tokio::time::sleep(timeout))));
        }
        if self
            .write_deadline
            .as_mut()
            .unwrap()
            .1
            .as_mut()
            .poll(cx)
            .is_ready()
        {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream socket write made no progress",
            )))
        } else {
            Poll::Pending
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for ProgressIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            this.progress.note();
        }
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ProgressIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, bytes) {
            Poll::Ready(Ok(count)) => {
                this.write_deadline = None;
                if count > 0 {
                    this.progress.note();
                }
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => this.pending_write(cx),
        }
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bytes) {
            Poll::Ready(Ok(count)) => {
                this.write_deadline = None;
                if count > 0 {
                    this.progress.note();
                }
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => this.pending_write(cx),
        }
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn with_io_idle<F: Future>(future: F, progress: &IoProgress) -> io::Result<F::Output> {
    tokio::pin!(future);
    loop {
        let (last, timeout, _) = progress.snapshot();
        tokio::select! {
            biased;
            output = &mut future => return Ok(output),
            _ = tokio::time::sleep_until(last + timeout) => {
                let (latest, timeout, _) = progress.snapshot();
                if Instant::now().saturating_duration_since(latest) >= timeout {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream socket made no progress"));
                }
            }
        }
    }
}

struct Connection {
    sender: SendRequest<Full<Bytes>>,
    driver: JoinHandle<()>,
    progress: IoProgress,
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
type Slot = Arc<AsyncMutex<Option<Connection>>>;

#[derive(Clone)]
pub struct Transport {
    connections: Arc<Mutex<HashMap<String, Slot>>>,
    tls: TlsConnector,
    proxies: BTreeMap<String, String>,
}
impl Transport {
    /// Independent connections with the same immutable TLS/proxy configuration.
    pub fn independent(&self) -> Self {
        Self { connections: Arc::new(Mutex::new(HashMap::new())), tls: self.tls.clone(), proxies: self.proxies.clone() }
    }
    pub fn new() -> Result<Self> {
        Self::with_environment(
            &std::env::vars_os()
                .filter_map(|(key, value)| {
                    Some((key.into_string().ok()?, value.into_string().ok()?))
                })
                .collect(),
        )
    }

    /// Capture process-owned proxy/CA configuration without mutating globals.
    /// Tests can supply an isolated environment map while running concurrently.
    pub fn with_environment(environment: &BTreeMap<String, String>) -> Result<Self> {
        let roots = load_roots(environment)?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            connections: Arc::new(Mutex::new(HashMap::new())),
            tls: TlsConnector::from(Arc::new(config)),
            proxies: environment_proxies(environment),
        })
    }

    pub async fn send(
        &self,
        method: Method,
        url: &str,
        headers: HeaderMap,
        body: Option<Bytes>,
        timeout: Duration,
    ) -> Result<ForwardResponse> {
        self.send_checked(method, url, headers, body, timeout, || Ok(()))
            .await
    }

    async fn tls_stream(
        &self,
        url: &Url,
        stream: Box<dyn NetworkIo>,
        timeout: Duration,
    ) -> Result<Box<dyn NetworkIo>> {
        let host = url
            .host_str()
            .ok_or("TLS host is unavailable")?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
        Ok(Box::new(
            tokio::time::timeout(timeout, self.tls.connect(name, stream)).await??,
        ))
    }

    async fn connect(
        &self,
        url: &Url,
        proxy: Option<&Proxy>,
        timeout: Duration,
    ) -> Result<Connection> {
        let endpoint = proxy.map(|proxy| &proxy.url).unwrap_or(url);
        let host = endpoint.host_str().ok_or("upstream host is unavailable")?;
        let port = endpoint
            .port_or_known_default()
            .ok_or("upstream port is unavailable")?;
        // URL.host_str may include brackets around IPv6, but socket resolution
        // accepts the address without brackets when the port is separate.
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let socket = tokio::time::timeout(timeout, TcpStream::connect((host, port))).await??;
        socket.set_nodelay(true)?;
        let progress = IoProgress::new(timeout);
        let mut io: Box<dyn NetworkIo> = Box::new(ProgressIo::new(socket, progress.clone()));
        if proxy.is_some() && endpoint.scheme() == "https" {
            io = self.tls_stream(endpoint, io, timeout).await?;
        }
        if let Some(proxy) = proxy.filter(|_| url.scheme() == "https") {
            progress.start(timeout);
            connect_tunnel(&mut io, url, proxy.authorization.as_ref(), &progress).await?;
        }
        if url.scheme() == "https" {
            io = self.tls_stream(url, io, timeout).await?;
        }
        let mut builder = hyper::client::conn::http1::Builder::new();
        // Retain Hyper's stack-backed 100-slot header parser, then enforce K's
        // 99-field limit on the parsed map. A custom count allocates per parse.
        builder.max_buf_size(65536 * 101);
        let (sender, connection) =
            tokio::time::timeout(timeout, builder.handshake(TokioIo::new(io))).await??;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Connection {
            sender,
            driver,
            progress,
        })
    }

    /// The same guarded connection path handles HTTP and HTTPS. Credentials are
    /// supplied only in the current headers; there is no cookie jar, automatic
    /// redirect, HTTP decompressor or retry layer. Process-owned proxy settings
    /// are applied per destination, and proxy credentials never enter a tunnel.
    pub async fn send_checked<F>(
        &self,
        mut method: Method,
        url: &str,
        mut headers: HeaderMap,
        mut body: Option<Bytes>,
        timeout: Duration,
        mut check: F,
    ) -> Result<ForwardResponse>
    where
        F: FnMut() -> Result<()> + Send,
    {
        let mut url = Url::parse(url).map_err(|e| failure(ExecutionPhase::NotSent, e))?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(failure(
                ExecutionPhase::NotSent,
                "upstream requires an HTTP(S) URL without embedded credentials",
            ));
        }
        strip_hop_headers(&mut headers);
        headers.remove(header::HOST);
        headers.remove(header::CONTENT_LENGTH);
        if body.is_some() && !headers.contains_key(header::CONTENT_TYPE) {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
        }
        if !headers.contains_key(header::ACCEPT_ENCODING) {
            headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
        let mut visited: HashMap<String, usize> = HashMap::new();
        let mut sent_hops = 0usize;
        loop {
            let phase = before_send_phase(sent_hops);
            let origin = url.origin().ascii_serialization();
            let proxy = proxy_for(&self.proxies, &url).map_err(|e| failure(phase, e))?;
            let route_key = format!(
                "{origin}|{}",
                proxy.as_ref().map(|p| p.url.as_str()).unwrap_or("direct")
            );
            let slot = {
                let mut pool = self
                    .connections
                    .lock()
                    .map_err(|_| failure(phase, "HTTP connection map poisoned"))?;
                pool.entry(route_key)
                    .or_insert_with(|| Arc::new(AsyncMutex::new(None)))
                    .clone()
            };
            let mut slot = tokio::time::timeout(timeout, slot.lock())
                .await
                .map_err(|_| failure(phase, "upstream connection admission timeout"))?;
            // Keep the connection out of the pool until the body is consumed.
            // Cancellation/error drops it instead of reusing uncertain state.
            let reused = slot.is_some();
            let mut connection = match slot.take() {
                Some(connection) => connection,
                None => self
                    .connect(&url, proxy.as_ref(), timeout)
                    .await
                    .map_err(|e| failure(phase, e))?,
            };
            let ready = tokio::time::timeout(timeout, connection.sender.ready()).await;
            if !matches!(ready, Ok(Ok(()))) {
                if !reused {
                    return Err(failure(phase, "new upstream connection is not ready"));
                }
                drop(connection);
                // Reconnect only before this hop has been submitted, never
                // after a failed send or ambiguous response.
                connection = self
                    .connect(&url, proxy.as_ref(), timeout)
                    .await
                    .map_err(|e| failure(phase, e))?;
                tokio::time::timeout(timeout, connection.sender.ready())
                    .await
                    .map_err(|_| failure(phase, "upstream sender readiness timeout"))?
                    .map_err(|e| failure(phase, e))?;
            }
            let target = if proxy.is_some() && url.scheme() == "http" {
                let mut absolute = url.clone();
                absolute.set_fragment(None);
                absolute.to_string()
            } else {
                url[url::Position::BeforePath..url::Position::AfterQuery].to_owned()
            };
            let mut request = http::Request::builder()
                .method(method.clone())
                .uri(target)
                .body(Full::new(body.clone().unwrap_or_default()))
                .map_err(|e| failure(phase, e))?;
            *request.headers_mut() = headers.clone();
            if url.scheme() == "http" {
                if let Some(auth) = proxy.as_ref().and_then(|proxy| proxy.authorization.clone()) {
                    request
                        .headers_mut()
                        .insert(header::PROXY_AUTHORIZATION, auth);
                }
            }
            request.headers_mut().insert(
                header::HOST,
                HeaderValue::from_str(&url[url::Position::BeforeHost..url::Position::AfterPort])
                    .map_err(|e| failure(phase, e))?,
            );
            if let Some(bytes) = &body {
                request.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&bytes.len().to_string()).expect("body length"),
                );
            }
            if let Err(error) = check() {
                // The first hop might already have caused an upstream effect.
                let phase = if sent_hops == 0 {
                    ExecutionPhase::NotSent
                } else {
                    ExecutionPhase::RedirectRefused
                };
                *slot = Some(connection);
                return Err(failure(phase, error));
            }
            sent_hops += 1;
            // DO NOT insert an await, pool checkout or reconnect between the
            // check above and this synchronous submission to the ready sender.
            connection.progress.start(timeout);
            let response = connection.sender.send_request(request);
            let response = with_io_idle(response, &connection.progress)
                .await
                .map_err(|error| failure(ExecutionPhase::OutcomeUnknown, error))?
                .map_err(|e| failure(ExecutionPhase::OutcomeUnknown, e))?;
            let status = response.status().as_u16();
            let (parts, mut incoming) = response.into_parts();
            if oversized_headers(&parts.headers) {
                return Err(failure(
                    ExecutionPhase::OutcomeUnknown,
                    "upstream response headers exceed K limits",
                ));
            }
            let mut bytes = BytesMut::new();
            loop {
                let frame = with_io_idle(incoming.frame(), &connection.progress)
                    .await
                    .map_err(|error| failure(ExecutionPhase::OutcomeUnknown, error))?;
                match frame {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            bytes.extend_from_slice(&data);
                        }
                    }
                    Some(Err(error)) => return Err(failure(ExecutionPhase::OutcomeUnknown, error)),
                    None => break,
                }
            }
            *slot = Some(connection);
            drop(slot);
            let completed = ForwardResponse {
                status,
                headers: parts.headers,
                body: bytes.freeze(),
                phase: ExecutionPhase::ResponseReceived,
            };
            let allowed = matches!(status, 301 | 302 | 303 | 307 | 308)
                && (method == Method::GET
                    || method == Method::HEAD
                    || (method == Method::POST && matches!(status, 301 | 302 | 303)));
            if !allowed {
                return Ok(completed);
            }
            let Some(location) = completed
                .headers
                .get(header::LOCATION)
                .or_else(|| completed.headers.get("uri"))
            else {
                return Ok(completed);
            };
            let Ok(next) = url.join(&redirect_location(location.as_bytes())) else {
                return Ok(completed);
            };
            if !matches!(next.scheme(), "http" | "https")
                || !next.username().is_empty()
                || next.password().is_some()
            {
                return Ok(completed);
            }
            let count = visited.get(next.as_str()).copied().unwrap_or(0);
            if count >= 4 || visited.len() >= 10 {
                return Ok(completed);
            }
            *visited.entry(next.to_string()).or_default() += 1;
            if url.origin() != next.origin() {
                headers.remove(header::AUTHORIZATION);
                headers.remove(header::COOKIE);
                headers.remove(header::PROXY_AUTHORIZATION);
            }
            headers.remove(header::CONTENT_LENGTH);
            headers.remove(header::CONTENT_TYPE);
            body = None;
            if method != Method::HEAD {
                method = Method::GET;
            }
            url = next;
        }
    }
}

fn load_roots(environment: &BTreeMap<String, String>) -> Result<rustls::RootCertStore> {
    let file = environment.get("SSL_CERT_FILE");
    let dirs = environment.get("SSL_CERT_DIR");
    let mut loaded = if file.is_some() || dirs.is_some() {
        rustls_native_certs::load_certs_from_paths(file.map(|path| Path::new(path)), None)
    } else {
        rustls_native_certs::load_native_certs()
    };
    if let Some(dirs) = dirs {
        for dir in std::env::split_paths(dirs) {
            let mut extra = rustls_native_certs::load_certs_from_paths(None, Some(&dir));
            loaded.certs.append(&mut extra.certs);
            loaded.errors.append(&mut extra.errors);
        }
    }
    // Explicit trust-store errors never silently fall back to public roots.
    if (file.is_some() || dirs.is_some()) && !loaded.errors.is_empty() {
        return Err(format!(
            "configured TLS root store could not be loaded: {}",
            loaded.errors[0]
        )
        .into());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(loaded.certs);
    Ok(roots)
}

/// urllib gives lowercase environment entries precedence, including empty
/// lowercase values removing uppercase settings. CGI ignores HTTP_PROXY.
fn environment_proxies(environment: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut proxies = BTreeMap::new();
    for (name, value) in environment {
        if let Some(scheme) = name.to_ascii_lowercase().strip_suffix("_proxy") {
            if !value.is_empty() {
                proxies.insert(scheme.to_owned(), value.clone());
            }
        }
    }
    if environment.contains_key("REQUEST_METHOD") {
        proxies.remove("http");
    }
    for (name, value) in environment {
        if let Some(scheme) = name.strip_suffix("_proxy") {
            let scheme = scheme.to_ascii_lowercase();
            if value.is_empty() {
                proxies.remove(&scheme);
            } else {
                proxies.insert(scheme, value.clone());
            }
        }
    }
    proxies
}

struct Proxy {
    url: Url,
    authorization: Option<HeaderValue>,
}
fn proxy_for(proxies: &BTreeMap<String, String>, url: &Url) -> Result<Option<Proxy>> {
    let host = url
        .host_str()
        .ok_or("upstream host is unavailable")?
        .to_ascii_lowercase();
    let authority = url[url::Position::BeforeHost..url::Position::AfterPort].to_ascii_lowercase();
    if let Some(no_proxy) = proxies.get("no") {
        if no_proxy == "*"
            || no_proxy.split(',').any(|name| {
                let name = name.trim().trim_start_matches('.').to_ascii_lowercase();
                !name.is_empty()
                    && (host == name
                        || authority == name
                        || host.ends_with(&format!(".{name}"))
                        || authority.ends_with(&format!(".{name}")))
            })
        {
            return Ok(None);
        }
    }
    let Some(raw) = proxies.get(url.scheme()) else {
        return Ok(None);
    };
    let full = if raw.contains("://") {
        raw.clone()
    } else {
        format!("http://{raw}")
    };
    // Do not return parser errors containing a proxy URL with credentials.
    let mut proxy = Url::parse(&full).map_err(|_| "invalid proxy URL")?;
    if !matches!(proxy.scheme(), "http" | "https") || proxy.host_str().is_none() {
        return Err("proxy requires an HTTP(S) endpoint".into());
    }
    let authorization = if !proxy.username().is_empty()
        && proxy
            .password()
            .is_some_and(|password| !password.is_empty())
    {
        let credentials = format!(
            "{}:{}",
            unquote(proxy.username()),
            unquote(proxy.password().unwrap_or_default())
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
        let mut value = HeaderValue::from_str(&format!("Basic {encoded}"))?;
        value.set_sensitive(true);
        Some(value)
    } else {
        None
    };
    let _ = proxy.set_username("");
    let _ = proxy.set_password(None);
    proxy.set_path("/");
    proxy.set_query(None);
    proxy.set_fragment(None);
    Ok(Some(Proxy {
        url: proxy,
        authorization,
    }))
}

fn unquote(value: &str) -> String {
    let mut decoded = Vec::new();
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut candidate = bytes.clone();
            if let (Some(high), Some(low)) = (candidate.next(), candidate.next()) {
                if let (Some(high), Some(low)) =
                    ((high as char).to_digit(16), (low as char).to_digit(16))
                {
                    decoded.push((high * 16 + low) as u8);
                    bytes = candidate;
                    continue;
                }
            }
        }
        decoded.push(byte);
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

async fn connect_tunnel(
    stream: &mut Box<dyn NetworkIo>,
    url: &Url,
    authorization: Option<&HeaderValue>,
    progress: &IoProgress,
) -> Result<()> {
    let host = url.host_str().ok_or("tunnel host is unavailable")?;
    let port = url
        .port_or_known_default()
        .ok_or("tunnel port is unavailable")?;
    let authority = format!("{host}:{port}");
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    if let Some(authorization) = authorization {
        request.extend_from_slice(b"Proxy-Authorization: ");
        request.extend_from_slice(authorization.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    with_io_idle(stream.write_all(&request), progress).await??;
    let mut response = Vec::new();
    with_io_idle(
        async {
            while !response.ends_with(b"\r\n\r\n") {
                if response.len() >= 65536 {
                    return Err(std::io::Error::other(
                        "proxy CONNECT response headers too large",
                    ));
                }
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
                response.push(byte[0]);
            }
            Ok::<_, std::io::Error>(())
        },
        progress,
    )
    .await??;
    let status = response
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let status = String::from_utf8_lossy(status);
    let mut fields = status.split_ascii_whitespace();
    let version = fields.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") || fields.next() != Some("200") {
        return Err("proxy CONNECT did not establish a tunnel".into());
    }
    Ok(())
}

/// Match urllib's percent encoding of raw Latin-1 Location header bytes.
fn redirect_location(bytes: &[u8]) -> String {
    let mut encoded = String::new();
    for &byte in bytes {
        if byte.is_ascii_graphic() {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Preserve repeated end-to-end fields and remove Connection-nominated fields.
pub fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// K has no inbound idle deadline, connection-count cap or body-byte cap.
/// Make that choice explicit while keeping concurrent socket I/O and a single
/// business sequence in each role. Shared by Gateway and Collector.
pub async fn serve_http<F>(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    use hyper::service::Service;
    use hyper_util::service::TowerToHyperService;
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            socket = listener.accept() => {
                let (socket, _) = socket?;
                socket.set_nodelay(true)?;
                let router = TowerToHyperService::new(router.clone());
                let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let router = router.clone();
                    async move {
                        if let Some(status) = inbound_header_status(&request) {
                            let mut response = http::Response::new(axum::body::Body::from("HTTP request headers exceed K limits"));
                            *response.status_mut() = status;
                            response.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
                            return Ok::<_, std::convert::Infallible>(response);
                        }
                        router.call(request).await
                    }
                });
                let mut stopping = stopping.clone();
                connections.spawn(async move {
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder.keep_alive(true).half_close(true).header_read_timeout(None)
                        .max_buf_size(65536 * 101);
                    let connection = builder.serve_connection(TokioIo::new(socket), service);
                    tokio::pin!(connection);
                    tokio::select! {
                        _ = &mut connection => {},
                        _ = stopping.changed() => {
                            connection.as_mut().graceful_shutdown();
                            let _ = connection.await;
                        }
                    }
                });
            },
            _ = connections.join_next(), if !connections.is_empty() => {},
        }
    }
    let _ = stop.send(true);
    while connections.join_next().await.is_some() {}
    Ok(())
}

fn inbound_header_status<B>(request: &http::Request<B>) -> Option<http::StatusCode> {
    // Parsing strips optional whitespace; these checks reject definite K
    // violations without inventing a tighter bound for valid header values.
    if request.method().as_str().len() + request.uri().to_string().len() + 12 > 65536 {
        return Some(http::StatusCode::URI_TOO_LONG);
    }
    if oversized_headers(request.headers()) {
        return Some(http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    None
}

fn oversized_headers(headers: &HeaderMap) -> bool {
    // CPython counts the terminating blank line toward its 100-line limit.
    headers.len() > 99
        || headers
            .iter()
            .any(|(name, value)| name.as_str().len() + value.as_bytes().len() + 3 > 65536)
}
