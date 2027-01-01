use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use http::Response;
use http_body_util::combinators::BoxBody;
use metrics::counter;

use synvoid_config::MainConfig;
use synvoid_waf::{ConnectionLimitError, ConnectionLimiter, ConnectionToken};

use crate::response_builder::build_response_with_alt_svc;

pub struct ConnectionTokenGuard {
    limiter: Arc<ConnectionLimiter>,
    token: Arc<Mutex<Option<ConnectionToken>>>,
}

impl ConnectionTokenGuard {
    pub fn new(limiter: Arc<ConnectionLimiter>, token: ConnectionToken) -> Self {
        Self {
            limiter,
            token: Arc::new(Mutex::new(Some(token))),
        }
    }

    pub async fn maybe_enforce_site_connection_limits(
        &self,
        _current_limiter: Option<&Arc<ConnectionLimiter>>,
        site_id: &str,
        client_ip: IpAddr,
        site_max_connections: Option<u32>,
        site_max_per_ip: Option<u32>,
    ) -> Result<(), ConnectionLimitError> {
        let mut guard = self
            .token
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let token = guard
            .as_mut()
            .ok_or(ConnectionLimitError::InvalidAttribution)?;
        // A reloaded WAF may expose a different limiter. Attribute only on
        // the generation that owns the original global lease.
        self.limiter.attribute_site(
            token,
            site_id,
            client_ip,
            site_max_connections,
            site_max_per_ip,
        )
    }
}

impl Drop for ConnectionTokenGuard {
    fn drop(&mut self) {
        if let Some(token) = self
            .token
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            self.limiter.release(token);
        }
    }
}

struct GuardedBody<B> {
    inner: B,
    guard: Option<ConnectionTokenGuard>,
}

impl<B: http_body::Body + Unpin> http_body::Body for GuardedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_frame(cx);
        if matches!(&result, std::task::Poll::Ready(None | Some(Err(_))))
            || this.inner.is_end_stream()
        {
            this.guard.take();
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) fn hold_box_body<E: 'static>(
    body: BoxBody<Bytes, E>,
    guard: Option<ConnectionTokenGuard>,
) -> BoxBody<Bytes, E> {
    match guard {
        Some(guard) => http_body_util::BodyExt::boxed(GuardedBody {
            inner: body,
            guard: Some(guard),
        }),
        None => body,
    }
}

pub(crate) fn hold_wire_response(
    response: crate::response_helpers::WireResponse,
    guard: Option<ConnectionTokenGuard>,
) -> crate::response_helpers::WireResponse {
    use crate::response_helpers::WireBody;
    response.map(|body| match body {
        WireBody::Plain(body) => WireBody::Plain(hold_box_body(body, guard)),
        WireBody::Event(body) => WireBody::Event(hold_box_body(body, guard)),
    })
}

pub enum TrafficControlOutcome {
    Continue {
        conn_guard: Option<ConnectionTokenGuard>,
    },
    Respond(Response<BoxBody<Bytes, Infallible>>),
}

#[allow(clippy::too_many_arguments)]
pub async fn maybe_enforce_request_traffic_limits<LogFn>(
    connection_limiter: Option<Arc<ConnectionLimiter>>,
    client_ip: IpAddr,
    path: String,
    start: Instant,
    is_over_bandwidth_limit: bool,
    alt_svc: Option<String>,
    main_config: Arc<MainConfig>,
    mut on_log: LogFn,
) -> TrafficControlOutcome
where
    LogFn: FnMut(u16, u64, &str, &str, &str, Option<&str>, bool) + Send + 'static,
{
    let connection_token = if let Some(ref conn_limiter) = connection_limiter {
        match conn_limiter.try_acquire("_http_", client_ip).await {
            Ok(token) => Some(token),
            Err(e) => {
                tracing::warn!("Connection limit exceeded for {}: {}", client_ip, e);
                counter!("synvoid.traffic.connection_limited").increment(1);
                on_log(
                    503,
                    start.elapsed().as_millis() as u64,
                    "internal",
                    "UNKNOWN",
                    &path,
                    None,
                    true,
                );
                return TrafficControlOutcome::Respond(build_response_with_alt_svc(
                    503,
                    "Too Many Connections".to_string(),
                    "application/json",
                    &alt_svc,
                    main_config.as_ref(),
                ));
            }
        }
    } else {
        None
    };

    let conn_guard = if let (Some(limiter), Some(token)) = (connection_limiter, connection_token) {
        Some(ConnectionTokenGuard::new(limiter, token))
    } else {
        None
    };

    if is_over_bandwidth_limit {
        tracing::warn!("Monthly bandwidth limit exceeded - returning 503");
        counter!("synvoid.bandwidth.limit_exceeded").increment(1);
        on_log(
            503,
            start.elapsed().as_millis() as u64,
            "internal",
            "UNKNOWN",
            &path,
            None,
            true,
        );
        return TrafficControlOutcome::Respond(build_response_with_alt_svc(
            503,
            "Monthly Bandwidth Limit Exceeded".to_string(),
            "text/plain",
            &alt_svc,
            main_config.as_ref(),
        ));
    }

    TrafficControlOutcome::Continue { conn_guard }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn guard_uses_pinned_limiter_despite_reload_and_releases_body_on_disconnect() {
        let old = ConnectionLimiter::new(synvoid_config::ConnectionLimitsConfig {
            max_connections: 1,
            ..Default::default()
        });
        let new = ConnectionLimiter::new(Default::default());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let guard =
            ConnectionTokenGuard::new(old.clone(), old.try_acquire("_http3_", ip).await.unwrap());
        guard
            .maybe_enforce_site_connection_limits(Some(&new), "site-a", ip, Some(1), None)
            .await
            .unwrap();
        assert_eq!(old.active_connections(), 1);
        assert_eq!(new.active_connections(), 0);
        let stream = futures::stream::once(async {
            Ok::<_, Infallible>(http_body::Frame::data(Bytes::from_static(b"first")))
        })
        .chain(futures::stream::pending());
        use futures::StreamExt;
        let body =
            http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(Box::pin(stream)));
        let mut response = hold_box_body(body, Some(guard));
        assert_eq!(
            response
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            Bytes::from_static(b"first")
        );
        assert_eq!(old.active_connections(), 1);
        drop(response);
        assert_eq!(old.active_connections(), 0);
        assert!(old.check_site_limit("site-a", Some(1)).await.is_ok());
    }

    #[tokio::test]
    async fn guard_releases_at_response_eof_without_waiting_for_body_drop() {
        let limiter = ConnectionLimiter::new(Default::default());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let guard = ConnectionTokenGuard::new(
            limiter.clone(),
            limiter.try_acquire("_http_", ip).await.unwrap(),
        );
        let mut response = hold_box_body(
            http_body_util::Full::new(Bytes::from_static(b"ok")).boxed(),
            Some(guard),
        );
        assert_eq!(limiter.active_connections(), 1);
        assert_eq!(
            response
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            Bytes::from_static(b"ok")
        );
        assert_eq!(limiter.active_connections(), 0);
    }
    #[tokio::test]
    async fn wire_wrapper_preserves_trailers_and_releases_on_event_error() {
        use crate::response_helpers::{WireBody, WireBodyError};
        let limiter = ConnectionLimiter::new(Default::default());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let guard = ConnectionTokenGuard::new(
            limiter.clone(),
            limiter.try_acquire("_http_", ip).await.unwrap(),
        );
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-test", http::HeaderValue::from_static("trailer"));
        let body = http_body_util::StreamBody::new(futures::stream::iter([
            Ok::<_, Infallible>(http_body::Frame::data(Bytes::from_static(b"ok"))),
            Ok(http_body::Frame::trailers(trailers)),
        ]))
        .boxed();
        let mut wire = hold_wire_response(Response::new(WireBody::Plain(body)), Some(guard));
        assert_eq!(
            wire.body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            Bytes::from_static(b"ok")
        );
        assert_eq!(limiter.active_connections(), 1);
        assert_eq!(
            wire.body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_trailers()
                .unwrap()["x-test"],
            "trailer"
        );
        assert!(wire.body_mut().frame().await.is_none());
        assert_eq!(limiter.active_connections(), 0);

        let guard = ConnectionTokenGuard::new(
            limiter.clone(),
            limiter.try_acquire("_http_", ip).await.unwrap(),
        );
        let body = http_body_util::StreamBody::new(futures::stream::iter([Err::<
            http_body::Frame<Bytes>,
            _,
        >(
            WireBodyError::UpstreamInterrupted,
        )]))
        .boxed();
        let mut wire = hold_wire_response(Response::new(WireBody::Event(body)), Some(guard));
        assert!(matches!(
            wire.body_mut().frame().await.unwrap(),
            Err(WireBodyError::UpstreamInterrupted)
        ));
        assert_eq!(limiter.active_connections(), 0);
    }
}
