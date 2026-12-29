use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionPhase {
    NotSent,
    DispatchStarted,
    ResponseReceived,
    OutcomeUnknown,
    RedirectRefused,
}
impl ExecutionPhase {
    pub fn may_have_executed(self) -> bool {
        self != Self::NotSent
    }
}
pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
pub fn new_id(kind: &str) -> String {
    format!("{kind}-{}", uuid::Uuid::new_v4().simple())
}
pub fn clock_boot_id() -> &'static str {
    static BOOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BOOT.get_or_init(|| std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .expect("Linux boot identity unavailable").trim().to_owned())
}

#[allow(clippy::too_many_arguments)]
pub fn event(
    trace_id: &str,
    direction: &str,
    source: &str,
    destination: &str,
    operation: &str,
    payload: Value,
    status: Option<u16>,
    channel: &str,
) -> Value {
    let ns = monotonic_ns();
    json!({"event_id":uuid::Uuid::new_v4().to_string(), "observed_at":now(),
        "observed_monotonic_ns":ns,"clock_boot_id":clock_boot_id(),"trace_id":trace_id,"channel":channel,
        "direction":direction,"source":source,"destination":destination,
        "operation":operation,"payload":payload,"status":status})
}
pub const BINDING_FIELDS: &[&str] = &[
    "context_id",
    "run_id",
    "turn_id",
    "workload_id",
    "invocation_id",
    "attempt_id",
    "parent_invocation_id",
    "chain_ref",
    "capability_id",
    "permission_snapshot_id",
    "permission_status",
    "context_status",
];
pub fn copy_binding(from: &Value, to: &mut Value) {
    for &key in BINDING_FIELDS {
        if let Some(value) = from.get(key) {
            to[key] = value.clone();
        }
    }
}

/// Linux CLOCK_MONOTONIC shares the same epoch as Python time.monotonic_ns.
pub fn monotonic_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes exactly one initialized timespec.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    assert_eq!(result, 0, "CLOCK_MONOTONIC unavailable");
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

/// Catch Docker's SIGTERM as well as interactive SIGINT.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
