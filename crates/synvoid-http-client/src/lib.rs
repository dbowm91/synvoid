//! Generic HTTP/1.1 and HTTP/2 transport for upstream connections, with
//! configurable TLS, pooling, and timeouts.
//!
//! Site TLS conversion and WAF body adapters live in `synvoid-upstream` and
//! `synvoid-http`; tunnel dispatch remains in the application layer.
//!
//! `is_quictunnel_url` is a dependency-free scheme predicate; it performs no
//! I/O and owns no tunnel state.

mod client;
#[cfg(test)]
mod eggfetch_differential;
mod eggfetch_policy;
pub mod eggfetch_transport;
mod erased_pool;
mod pool;
mod request;
mod response;
mod tls;
#[cfg(unix)]
mod unix;

pub use erased_pool::{
    ErasedBody, ErasedBodyImpl, ErasedConnectionPool, ErasedHttpClient, PoolKey,
};

pub use client::{
    create_http_client, create_http_client_with_config, create_simple_http_client,
    create_upstream_client, create_upstream_streaming_client, is_quictunnel_url, EmptyBody,
    HttpClient, StreamingHttpClient,
};
#[cfg(unix)]
pub use client::{create_unix_http_client, UnixHttpClient};

pub use erased_pool::BoxErasedBody;

pub use tls::UpstreamTlsConfig;

#[cfg(unix)]
pub use unix::{is_unix_socket_url, send_unix_request_with_body, send_unix_request_with_timeout};

pub use response::HttpResponse;

pub use request::{
    get, get_with_auth, get_with_timeout, head_with_auth, post_json, post_json_response,
    post_json_response_with_timeout, post_json_with_timeout, send_request,
    send_request_erased_streaming, send_request_streaming, send_request_streaming_generic,
    send_request_with_body_and_timeout, send_request_with_body_and_timeout_with_limit,
    send_request_with_body_headers_and_timeout, send_request_with_timeout,
    send_request_with_timeout_and_headers,
};
