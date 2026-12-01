use super::super::middleware::ClientIp;
use super::super::state::{AdminState, YaraRateLimitOp};
use axum::{
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// YARA requests that reached the limiter without a resolved `ClientIp`
/// (audit finding S1).
///
/// Non-zero means the limiter ran before `extract_client_ip_middleware` and
/// is therefore keying every peer on the literal `"unknown"`. Exported as
/// both the metric `synvoid.admin_yara_missing_client_ip` and a
/// process-local atomic, so a router-level test can assert it without a
/// metrics recorder.
static MISSING_CLIENT_IP: AtomicU64 = AtomicU64::new(0);

/// Number of requests counted by [`MISSING_CLIENT_IP`] so far.
///
/// `cfg(test)`: the router-level regression test is the only reader; the
/// metric is the production surface.
#[cfg(test)]
pub(crate) fn missing_client_ip_count() -> u64 {
    MISSING_CLIENT_IP.load(Ordering::Relaxed)
}

fn record_missing_client_ip(path: &str) {
    MISSING_CLIENT_IP.fetch_add(1, Ordering::Relaxed);
    metrics::counter!("synvoid.admin_yara_missing_client_ip").increment(1);
    tracing::warn!(
        path = path,
        "YARA rate limiter ran without a resolved client IP; all peers share one bucket"
    );
}

fn path_to_op(path: &str) -> Option<YaraRateLimitOp> {
    match path {
        "/api/yara/submit" => Some(YaraRateLimitOp::Submit),
        "/api/yara/broadcast" | "/api/yara/apply" | "/api/yara/sync" => {
            Some(YaraRateLimitOp::BroadcastApply)
        }
        "/api/yara/status" | "/api/yara/submissions" => Some(YaraRateLimitOp::StatusList),
        _ if path.starts_with("/api/yara/submissions/") => {
            if path.ends_with("/approve") || path.ends_with("/reject") {
                Some(YaraRateLimitOp::ApproveReject)
            } else {
                Some(YaraRateLimitOp::StatusList)
            }
        }
        _ => None,
    }
}

pub async fn yara_rate_limit_middleware(
    axum::extract::State(state): axum::extract::State<Arc<AdminState>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();

    if let Some(op) = path_to_op(&path) {
        let client_ip = match request.extensions().get::<ClientIp>() {
            Some(ip) => ip.0.as_str(),
            None => {
                record_missing_client_ip(&path);
                "unknown"
            }
        };

        if let Some(ref limiter) = state.security.yara_rate_limiter {
            if !limiter.check(client_ip, op) {
                tracing::warn!("YARA rate limit exceeded for IP: {} on {}", client_ip, path);
                return (StatusCode::TOO_MANY_REQUESTS, "Too Many Requests").into_response();
            }
        }
    }

    next.run(request).await
}
