//! FastCGI streaming backend dispatch (`execute_stream` wiring).

use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http::Response;
use http_body::Frame;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, StreamBody};

use synvoid_config::MainConfig;
use synvoid_proxy::{BackendType, RouteTarget};

use crate::fastcgi_php_backend_dispatch::FORBIDDEN_RESPONSE_HEADERS;
use crate::fastcgi_streaming_policy::should_stream_fastcgi_response;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_streaming_fastcgi_or_php_backend(
    target: &RouteTarget,
    site_id: &str,
    method: &http::Method,
    parts: &http::request::Parts,
    full_body: Bytes,
    alt_svc: &Option<String>,
    main_config: &Arc<MainConfig>,
    render_error_page: impl Fn(u16, Option<&str>) -> String,
) -> Option<Response<BoxBody<Bytes, Infallible>>> {
    use synvoid_app_handlers::fastcgi::get_pool;
    use synvoid_app_handlers::php::create_php_client;

    if !matches!(target.backend_type, BackendType::FastCgi | BackendType::Php) {
        return None;
    }

    let socket = target.backend_socket.as_ref()?;
    let fcgi_config = target.site_config.proxy.fastcgi.clone().unwrap_or_default();

    if !should_stream_fastcgi_response(&fcgi_config, &target.site_config) {
        return None;
    }

    let stream_result = if matches!(target.backend_type, BackendType::Php) {
        if let Some(php_client) =
            create_php_client(&target.site_config, target.php_location_config.as_ref())
        {
            php_client
                .execute_stream(method, &parts.uri, &parts.headers, full_body)
                .await
        } else {
            tracing::warn!(
                "PHP streaming for site {} but no PHP client could be created",
                site_id
            );
            return None;
        }
    } else {
        let pool = get_pool(socket.as_ref(), &fcgi_config);
        pool.execute_stream(method, &parts.uri, &parts.headers, full_body, &fcgi_config)
            .await
    };

    match stream_result {
        Ok(stream) => {
            let (status, headers, body_chunks) = stream.into_http_parts();

            let byte_stream = futures::stream::iter(
                body_chunks
                    .into_iter()
                    .map(|chunk| Ok::<Frame<Bytes>, Infallible>(Frame::data(chunk))),
            );
            let body = BodyExt::boxed(StreamBody::new(byte_stream));

            let mut builder = http::Response::builder().status(status);
            for (name, value) in headers {
                let name_lower = name.to_ascii_lowercase();
                if FORBIDDEN_RESPONSE_HEADERS.contains(&name_lower.as_str()) {
                    continue;
                }
                if let (Ok(name), Ok(value)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(&value),
                ) {
                    builder = builder.header(name, value);
                }
            }

            builder = crate::apply_security_headers(
                builder,
                &target.site_config.security_headers,
                main_config.security.global_security_headers,
            );

            Some(builder.body(body).unwrap_or_else(|_| {
                crate::response_builder::build_response_with_alt_svc(
                    500,
                    crate::reason_phrase(500).to_string(),
                    "text/plain",
                    alt_svc,
                    main_config,
                )
            }))
        }
        Err(e) => {
            tracing::warn!(
                "FastCGI streaming backend error for site {}: {}",
                site_id,
                e
            );
            let body = render_error_page(502, Some(&format!("Backend Error: {}", e)));
            Some(crate::response_builder::build_response_with_alt_svc(
                502,
                body,
                "text/html",
                alt_svc,
                main_config,
            ))
        }
    }
}
