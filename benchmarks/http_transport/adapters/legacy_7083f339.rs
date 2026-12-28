//! Legacy Hyper adapter pinned to immutable revision `7083f339`.
//!
//! Small requests use `create_upstream_client` +
//! `send_request_with_body_and_timeout`; streaming uses
//! `create_upstream_streaming_client` + `send_request_streaming_generic`.
//!
//! The legacy lane requires erased streaming bodies. Wrapping the shared
//! `FixtureBody` preserves frame geometry without buffering or re-chunking.
//! Only APIs shared by the pinned and current trees are used, so the harness
//! compiles unchanged in both worktrees.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use synvoid_http_client::{
    create_upstream_client, create_upstream_streaming_client, send_request_streaming_generic,
    send_request_with_body_and_timeout, ErasedBodyImpl, HttpClient, StreamingHttpClient,
    UpstreamTlsConfig,
};

use crate::common::{drain_body, FixtureBody};

pub const LANE: &str = "legacy";
pub const ADAPTER_FILE: &str = "adapters/legacy_7083f339.rs";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub fn plaintext_tls() -> UpstreamTlsConfig {
    UpstreamTlsConfig {
        allow_plaintext: true,
        ..UpstreamTlsConfig::default()
    }
}

pub fn ca_tls(ca_path: &str) -> UpstreamTlsConfig {
    UpstreamTlsConfig {
        ca_cert_path: Some(ca_path.to_string()),
        ..UpstreamTlsConfig::default()
    }
}

pub fn small_client() -> HttpClient {
    create_upstream_client(
        CONNECT_TIMEOUT,
        100,
        Duration::from_secs(30),
        &plaintext_tls(),
    )
}

pub fn h2_client(ca_path: &str) -> HttpClient {
    create_upstream_client(
        CONNECT_TIMEOUT,
        100,
        Duration::from_secs(30),
        &ca_tls(ca_path),
    )
}

pub fn stream_client() -> StreamingHttpClient {
    create_upstream_streaming_client(
        CONNECT_TIMEOUT,
        100,
        Duration::from_secs(30),
        &plaintext_tls(),
    )
}

/// Buffered small GET; returns response body bytes on 200.
pub async fn small_get(client: &HttpClient, url: &str, timeout: Duration) -> Result<u64> {
    let resp =
        send_request_with_body_and_timeout(client, http::Method::GET, url, None, Some(timeout))
            .await?;
    if resp.status != http::StatusCode::OK {
        anyhow::bail!("unexpected status {}", resp.status);
    }
    Ok(resp.body.len() as u64)
}

/// True streaming POST with the common multi-frame body; drains the full
/// response body (same measurement boundary as the eggfetch lane).
pub async fn stream_post(
    client: &StreamingHttpClient,
    url: String,
    body: FixtureBody,
    timeout: Duration,
) -> Result<u64> {
    let erased = ErasedBodyImpl::new(body);
    let resp = send_request_streaming_generic(
        client.clone(),
        http::Method::POST,
        url,
        erased,
        http::HeaderMap::new(),
        Some(timeout),
    )
    .await
    .context("legacy streaming request")?;
    if resp.status() != http::StatusCode::OK {
        anyhow::bail!("unexpected status {}", resp.status());
    }
    drain_body(resp.into_body()).await
}

/// Phased streaming POST (diagnostic): returns `(body_bytes, tth_us)` where
/// the phase boundary — response headers received — is the same semantic
/// point as the eggfetch phased variant.
pub async fn stream_post_phased(
    client: &StreamingHttpClient,
    url: String,
    body: FixtureBody,
    timeout: Duration,
) -> Result<(u64, u64)> {
    use std::time::Instant;
    let erased = ErasedBodyImpl::new(body);
    let t0 = Instant::now();
    let resp = send_request_streaming_generic(
        client.clone(),
        http::Method::POST,
        url,
        erased,
        http::HeaderMap::new(),
        Some(timeout),
    )
    .await
    .context("legacy streaming request (phased)")?;
    if resp.status() != http::StatusCode::OK {
        anyhow::bail!("unexpected status {}", resp.status());
    }
    let tth_us = t0.elapsed().as_micros() as u64;
    let bytes = drain_body(resp.into_body()).await?;
    Ok((bytes, tth_us))
}

/// Streaming request stopped at response headers; the caller drops the body
/// (early-drop workload). Returns time-to-headers; the response body is
/// returned unconsumed for the caller to drop.
pub async fn stream_headers(
    client: &StreamingHttpClient,
    url: String,
    body: FixtureBody,
    timeout: Duration,
) -> Result<hyper::Response<hyper::body::Incoming>> {
    let erased = ErasedBodyImpl::new(body);
    let resp = send_request_streaming_generic(
        client.clone(),
        http::Method::POST,
        url,
        erased,
        http::HeaderMap::new(),
        Some(timeout),
    )
    .await
    .context("legacy streaming request (headers)")?;
    if resp.status() != http::StatusCode::OK {
        anyhow::bail!("unexpected status {}", resp.status());
    }
    Ok(resp)
}

/// Cold construction probe (informational, non-hot-path): unique SNI per
/// iteration forces a real build behind the policy-keyed client cache
/// instead of a cache hit. Performs no I/O.
pub fn cold_construct(iters: usize, salt: usize) -> Duration {
    let start = Instant::now();
    for i in 0..iters {
        let tls = UpstreamTlsConfig {
            server_name: Some(format!("cold-{salt}-{i}.bench.invalid")),
            ..UpstreamTlsConfig::default()
        };
        let _client =
            create_upstream_streaming_client(CONNECT_TIMEOUT, 100, Duration::from_secs(30), &tls);
    }
    start.elapsed()
}
