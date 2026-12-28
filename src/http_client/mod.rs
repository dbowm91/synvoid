// Compatibility shim re-exporting the `synvoid_http_client` API; canonical
// code lives in `crates/synvoid-http-client`. Explicit re-exports keep the
// frozen compatibility surface stable
// (`architecture/eggfetch_0_2_compatibility_matrix.md` §4). Root retains
// `quic_tunnel_dispatch` and the operator eggfetch lane; domain converts live
// in `synvoid-upstream` and `synvoid-http`.

pub use synvoid_http_client::{
    create_http_client, create_http_client_with_config, create_simple_http_client,
    create_upstream_client, create_upstream_streaming_client, get, get_with_auth, get_with_timeout,
    head_with_auth, post_json, post_json_response, post_json_response_with_timeout,
    post_json_with_timeout, send_request, send_request_erased_streaming, send_request_streaming,
    send_request_streaming_generic, send_request_with_body_and_timeout,
    send_request_with_body_and_timeout_with_limit, send_request_with_body_headers_and_timeout,
    send_request_with_timeout, send_request_with_timeout_and_headers, BoxErasedBody, EmptyBody,
    ErasedBody, ErasedBodyImpl, ErasedConnectionPool, ErasedHttpClient, HttpClient, HttpResponse,
    PoolKey, StreamingHttpClient, UpstreamTlsConfig,
};
#[cfg(unix)]
pub use synvoid_http_client::{
    create_unix_http_client, is_unix_socket_url, send_unix_request_with_body,
    send_unix_request_with_timeout, UnixHttpClient,
};

pub mod quic_tunnel_dispatch;
pub mod streaming_waf_body;

pub use quic_tunnel_dispatch::{is_quictunnel_url, send_request_via_quic_tunnel};
pub use synvoid_http_client::eggfetch_transport::EggfetchUpstreamClient;

/// Operator-plane eggfetch lane handle.
///
/// Alert webhooks and rule/IP/threat feeds fetch operator-configured URLs
/// (often plaintext internal endpoints): 5s connect, 100 idle/host, 30s pool
/// idle, plaintext allowed. `cached` shares one underlying pool.
pub fn operator_lane_client() -> EggfetchUpstreamClient {
    let plaintext_default = synvoid_http_client::UpstreamTlsConfig {
        allow_plaintext: true,
        ..synvoid_http_client::UpstreamTlsConfig::default()
    };
    EggfetchUpstreamClient::cached(
        std::time::Duration::from_secs(5),
        100,
        std::time::Duration::from_secs(30),
        &plaintext_default,
    )
    .expect("eggfetch lane must build for default policy")
}
