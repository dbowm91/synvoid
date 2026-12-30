//! Worker composition-root IP admission (block store + configured IP feeds).
//!
//! Runs in canonical HTTP preflight before routing/WAF body work. The WAF
//! pipeline itself does not read block state; this boundary owns those checks.

use std::convert::Infallible;
use std::net::IpAddr;

use bytes::Bytes;
use http::Response;
use http_body_util::combinators::BoxBody;
use metrics::counter;
use synvoid_config::MainConfig;
use synvoid_core::enforcement::{
    EnforcementCandidate, EnforcementClass, EnforcementReason, EnforcementSource,
};

use crate::request_preparation::BufferedRequestWaf;
use crate::response_builder::build_response_with_alt_svc;

/// Which admission source denied the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerAdmissionDeny {
    BlockStore,
    IpFeed,
}

/// Narrow hook implemented by the composition-root WAF (`WafCore`).
pub trait WorkerIpAdmission: Send + Sync {
    /// Returns `Some` when the client must be denied before WAF evaluation.
    fn worker_ip_admission_denied(
        &self,
        _ip: &IpAddr,
        _site_scope: &str,
    ) -> Option<WorkerAdmissionDeny> {
        None
    }
}

fn record_admission_denial(deny: WorkerAdmissionDeny) {
    let (source, reason) = match deny {
        WorkerAdmissionDeny::BlockStore => (
            EnforcementSource::BlockStore,
            EnforcementReason::Blocklisted,
        ),
        WorkerAdmissionDeny::IpFeed => {
            (EnforcementSource::IpFeed, EnforcementReason::IpFeedBlocked)
        }
    };
    let candidate = EnforcementCandidate::new(EnforcementClass::Block, source, reason);
    counter!(
        "synvoid_request_enforcement_source_total",
        "source" => candidate.source.as_str()
    )
    .increment(1);
    counter!(
        "synvoid_request_enforcement_reason_total",
        "reason" => candidate.reason.as_str()
    )
    .increment(1);
    counter!(
        "synvoid.http.worker_admission_denied_total",
        "source" => candidate.source.as_str()
    )
    .increment(1);
}

/// Fail-closed deny when block store or enabled IP feeds match `client_ip`.
pub fn maybe_deny_worker_ip_admission<W>(
    waf: &W,
    client_ip: IpAddr,
    site_scope: &str,
    alt_svc: &Option<String>,
    main_config: &MainConfig,
) -> Option<Response<BoxBody<Bytes, Infallible>>>
where
    W: BufferedRequestWaf + WorkerIpAdmission,
{
    let deny = waf.worker_ip_admission_denied(&client_ip, site_scope)?;
    record_admission_denial(deny);
    let body = waf.render_page_with_theme(403, Some("Access denied"), None);
    Some(build_response_with_alt_svc(
        403,
        body,
        "text/html",
        alt_svc,
        main_config,
    ))
}

/// Scope for the pre-routing global admission probe.
pub const GLOBAL_ADMISSION_SCOPE: &str = "global";

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use http::HeaderMap;
    use std::sync::Arc;

    struct AdmissionStub {
        deny: Option<WorkerAdmissionDeny>,
    }

    #[async_trait]
    impl BufferedRequestWaf for AdmissionStub {
        fn error_page_theme(&self) -> Arc<synvoid_config::theme::ThemeConfig> {
            Arc::new(synvoid_config::theme::ThemeConfig::default())
        }

        fn render_page_with_theme(
            &self,
            status: u16,
            message: Option<&str>,
            _override_theme: Option<&synvoid_config::theme::ThemeConfig>,
        ) -> String {
            format!("{status} {}", message.unwrap_or("denied"))
        }

        fn connection_limiter(&self) -> Option<Arc<synvoid_waf::ConnectionLimiter>> {
            None
        }

        fn is_over_bandwidth_limit(&self) -> bool {
            false
        }

        fn honeypot_ban_duration_secs(&self) -> u64 {
            0
        }

        fn stream_tarpit(
            &self,
            _path: &str,
            _user_agent: Option<&str>,
        ) -> crate::streaming_waf_decision::TarpitStream {
            Box::pin(futures::stream::empty())
        }

        fn generate_tarpit_response(&self, _path: &str) -> String {
            String::new()
        }

        async fn check_request_full(
            &self,
            _site_id: Option<&str>,
            _ip: IpAddr,
            _method: &str,
            _path: &str,
            _query: Option<&str>,
            _headers: &HeaderMap,
            _body: Option<&[u8]>,
            _ua: Option<&str>,
            _ja4_hash: Option<&str>,
            _site_bot_config: Option<&synvoid_config::site::SiteBotConfig>,
            _site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
        ) -> synvoid_proxy::WafDecision {
            synvoid_proxy::WafDecision::Pass
        }

        async fn check_request_full_owned(
            self: Arc<Self>,
            _site_id: Option<String>,
            _ip: IpAddr,
            _method: String,
            _path: String,
            _query: Option<String>,
            _headers: http::HeaderMap,
            _body: Option<bytes::Bytes>,
            _ua: Option<String>,
            _ja4_hash: Option<String>,
            _site_bot_config: Option<synvoid_config::site::SiteBotConfig>,
            _site_attack_config: Option<synvoid_config::site::SiteAttackDetectionConfig>,
        ) -> synvoid_proxy::WafDecision {
            synvoid_proxy::WafDecision::Pass
        }
    }

    impl crate::EarlyWafHooks for AdmissionStub {
        fn verify_trust_token(&self, _client_ip: IpAddr, _token: &str) -> bool {
            false
        }
    }

    impl crate::RequestBodyWaf for AdmissionStub {
        fn streaming(&self) -> Option<Box<dyn crate::shared_handler::StreamingWafScanner>> {
            None
        }

        fn check_request_body(&self, _chunk: &[u8]) -> (bool, Option<synvoid_waf::WafDecision>) {
            (true, None)
        }
    }

    impl crate::ChallengePathWaf for AdmissionStub {
        fn generate_challenge_page(
            &self,
            _ip: &IpAddr,
            _app_path: Option<&str>,
        ) -> (String, Option<String>) {
            (String::new(), None)
        }

        fn css_enabled(&self) -> bool {
            false
        }

        fn css_session_cookie_name(&self) -> String {
            String::new()
        }

        fn record_css_asset_request(
            &self,
            _session_id: &str,
            _asset_name: &str,
        ) -> (
            synvoid_challenge::css::AssetRequestResult,
            synvoid_challenge::css::CssAssetAction,
        ) {
            (
                synvoid_challenge::css::AssetRequestResult::UnknownAsset,
                synvoid_challenge::css::CssAssetAction::DropConnection,
            )
        }

        fn css_verified_cookie_name(&self) -> String {
            String::new()
        }

        fn css_window_secs(&self) -> u64 {
            0
        }
    }

    impl WorkerIpAdmission for AdmissionStub {
        fn worker_ip_admission_denied(
            &self,
            _ip: &IpAddr,
            _site_scope: &str,
        ) -> Option<WorkerAdmissionDeny> {
            self.deny
        }
    }

    #[test]
    fn admission_allows_when_hook_passes() {
        let waf = AdmissionStub { deny: None };
        let ip = IpAddr::from([203, 0, 113, 7]);
        assert!(
            maybe_deny_worker_ip_admission(&waf, ip, "global", &None, &MainConfig::default(),)
                .is_none()
        );
    }

    #[test]
    fn admission_denies_block_store_matches() {
        let waf = AdmissionStub {
            deny: Some(WorkerAdmissionDeny::BlockStore),
        };
        let ip = IpAddr::from([203, 0, 113, 8]);
        let response =
            maybe_deny_worker_ip_admission(&waf, ip, "global", &None, &MainConfig::default())
                .expect("blocked");
        assert_eq!(response.status(), 403);
    }

    #[test]
    fn reason_phrase_for_403_is_defined() {
        assert_eq!(crate::response_builder::reason_phrase(403), "Forbidden");
    }
}
