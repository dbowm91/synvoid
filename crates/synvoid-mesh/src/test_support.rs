//! CI / integration-test probes for mesh egress. Enabled only with `test-utils`.
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::service_target::ClientMetadata;

static ROUTE_REQUEST_CALLS: AtomicUsize = AtomicUsize::new(0);

static LAST_META: Mutex<Option<ClientMetadata>> = Mutex::new(None);

/// Names of client forwarding headers observed on the last mesh egress request.
static LAST_FORWARDING_HEADER_NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub fn reset_route_request_probe() {
    ROUTE_REQUEST_CALLS.store(0, Ordering::SeqCst);
    if let Ok(mut meta) = LAST_META.lock() {
        *meta = None;
    }
    if let Ok(mut names) = LAST_FORWARDING_HEADER_NAMES.lock() {
        names.clear();
    }
}

pub fn route_request_call_count() -> usize {
    ROUTE_REQUEST_CALLS.load(Ordering::SeqCst)
}

pub fn last_route_client_metadata() -> Option<ClientMetadata> {
    LAST_META.lock().ok().and_then(|g| g.clone())
}

pub fn last_route_forwarding_header_names() -> Vec<String> {
    LAST_FORWARDING_HEADER_NAMES
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn record_route_request(meta: Option<&ClientMetadata>, forwarding_names: Vec<String>) {
    ROUTE_REQUEST_CALLS.fetch_add(1, Ordering::SeqCst);
    if let Ok(mut slot) = LAST_META.lock() {
        *slot = meta.copied();
    }
    if let Ok(mut names) = LAST_FORWARDING_HEADER_NAMES.lock() {
        *names = forwarding_names;
    }
}

/// Extract spoof-sensitive header names from an HTTP request.
pub fn forwarding_header_names<B>(req: &http::Request<B>) -> Vec<String> {
    const FORWARDING: &[&str] = &[
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
        "x-forwarded-proto",
        "x-forwarded-host",
    ];
    req.headers()
        .iter()
        .filter_map(|(name, _)| {
            let lower = name.as_str().to_ascii_lowercase();
            FORWARDING.contains(&lower.as_str()).then_some(lower)
        })
        .collect()
}

pub fn client_ip_from_metadata(meta: &ClientMetadata) -> IpAddr {
    meta.client_ip
}
