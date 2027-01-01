use bytes::Bytes;
use http_body_util::BodyExt;
use metrics::counter;
use std::net::IpAddr;

use crate::inbound::InboundBody;
use crate::shared_handler::{collect_body_with_chunk_waf, BodyCollectionProtocol};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyPolicyError {
    BlockedByWaf,
    BodyTooLarge,
    /// The declared body could not be read to completion.
    ///
    /// This is a terminal client/protocol failure, not a scan verdict. It
    /// exists so a mid-read error can never be substituted with an empty
    /// body: doing so silently truncated the request and skipped every
    /// downstream WAF scan.
    BodyReadFailed,
}

impl BodyPolicyError {
    /// HTTP status rendered for a body-policy rejection.
    ///
    /// Phase 03 (W5c): this is the single mapping for the request-body cap, so
    /// "too large" has exactly one owner and the 413 literal is not repeated at
    /// the render site.
    pub const fn status(self) -> u16 {
        match self {
            Self::BlockedByWaf => 403,
            Self::BodyTooLarge => 413,
            Self::BodyReadFailed => 400,
        }
    }

    /// Operator-facing message paired with [BodyPolicyError::status].
    pub const fn message(self) -> &'static str {
        match self {
            Self::BlockedByWaf => "Request blocked by WAF",
            Self::BodyTooLarge => "Request body too large",
            Self::BodyReadFailed => "Request body could not be read",
        }
    }

    /// Project a body-policy failure onto the canonical enforcement contract.
    ///
    /// Both variants deny the request (fail closed): `BlockedByWaf` renders
    /// 403, `BodyTooLarge` renders 413, `BodyReadFailed` renders 400. The
    /// mapping is exhaustive so a new variant cannot silently become an allow.
    pub const fn candidate(&self) -> synvoid_core::enforcement::EnforcementCandidate {
        use synvoid_core::enforcement::{
            EnforcementCandidate, EnforcementClass, EnforcementReason, EnforcementSource,
        };
        match self {
            Self::BlockedByWaf => EnforcementCandidate::new(
                EnforcementClass::Block,
                EnforcementSource::StreamingBodyScan,
                EnforcementReason::BodyBlocked,
            ),
            Self::BodyTooLarge => EnforcementCandidate::new(
                EnforcementClass::Block,
                EnforcementSource::StreamingBodyScan,
                EnforcementReason::BodyTooLarge,
            ),
            // An unreadable body is a malformed outcome, and the fail-closed
            // bucket for that is `UnsupportedOutcome` — never `Allowed`.
            Self::BodyReadFailed => EnforcementCandidate::new(
                EnforcementClass::Block,
                EnforcementSource::StreamingBodyScan,
                EnforcementReason::UnsupportedOutcome,
            ),
        }
    }
}

pub trait RequestBodyWaf {
    fn streaming(&self) -> Option<Box<dyn crate::shared_handler::StreamingWafScanner>>;
    fn streaming_for_path(
        &self,
        _path: &str,
        _site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
    ) -> Option<Box<dyn crate::shared_handler::StreamingWafScanner>> {
        self.streaming()
    }

    /// Streaming scanner with an explicit request-body cap.
    ///
    /// The default delegates to [`RequestBodyWaf::streaming_for_path`] so
    /// existing implementations keep their behavior. The application WAF
    /// overrides it so the scanner's internal byte limit matches the resolved
    /// per-site/global body policy instead of a second, unrelated default.
    fn streaming_for_path_with_limit(
        &self,
        path: &str,
        site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
        _max_body_size: usize,
    ) -> Option<Box<dyn crate::shared_handler::StreamingWafScanner>> {
        self.streaming_for_path(path, site_attack_config)
    }
    fn check_request_body(&self, chunk: &[u8]) -> (bool, Option<synvoid_waf::WafDecision>);
}

pub(crate) const MAX_WAF_BODY_SIZE: usize = 1024 * 1024;
const CHUNK_WAF_SCAN_SIZE: usize = 64 * 1024;
const CHUNK_WAF_THRESHOLD: usize = 256 * 1024;

fn body_too_large() -> BodyPolicyError {
    counter!("synvoid.http.body_too_large").increment(1);
    BodyPolicyError::BodyTooLarge
}

fn map_collection_error(error: std::io::Error) -> BodyPolicyError {
    match error.kind() {
        std::io::ErrorKind::InvalidData => body_too_large(),
        std::io::ErrorKind::PermissionDenied => BodyPolicyError::BlockedByWaf,
        _ => BodyPolicyError::BodyReadFailed,
    }
}

pub async fn collect_and_scan_request_body<W>(
    body: InboundBody,
    waf: &W,
    client_ip: IpAddr,
    content_length: Option<usize>,
    max_streaming_body_size: usize,
    path: &str,
    site_attack_config: Option<&synvoid_config::site::SiteAttackDetectionConfig>,
) -> Result<(Bytes, u64), BodyPolicyError>
where
    W: RequestBodyWaf,
{
    let mut request_body_size: u64 = 0;
    if let Some(cl) = content_length {
        if cl > max_streaming_body_size {
            tracing::warn!(
                client_ip = %client_ip,
                declared = cl,
                limit = max_streaming_body_size,
                "Rejecting request body above the configured cap"
            );
            return Err(body_too_large());
        }
    }

    let full_body = if let Some(cl) = content_length {
        if cl > CHUNK_WAF_THRESHOLD {
            match collect_body_with_chunk_waf(
                body,
                waf.streaming_for_path_with_limit(
                    path,
                    site_attack_config,
                    max_streaming_body_size,
                ),
                client_ip,
                BodyCollectionProtocol::Http,
                Some(&mut request_body_size),
                content_length,
                max_streaming_body_size,
            )
            .await
            {
                Ok(body) => body,
                Err(error) => return Err(map_collection_error(error)),
            }
        } else {
            match body.collect().await {
                Ok(collected) => {
                    let collected = collected.to_bytes();
                    if collected.len() > max_streaming_body_size {
                        return Err(body_too_large());
                    }
                    collected
                }
                Err(_) => {
                    // Never substitute an empty body here: the declared
                    // Content-Length would be silently dropped and the
                    // post-collect scan below would be skipped, so a body that
                    // errors mid-read would reach the upstream as empty-and-
                    // clean. Fail closed instead.
                    return Err(BodyPolicyError::BodyReadFailed);
                }
            }
        }
    } else {
        match collect_body_with_chunk_waf(
            body,
            waf.streaming_for_path_with_limit(path, site_attack_config, max_streaming_body_size),
            client_ip,
            BodyCollectionProtocol::Http,
            Some(&mut request_body_size),
            content_length,
            max_streaming_body_size,
        )
        .await
        {
            Ok(body) => body,
            Err(error) => return Err(map_collection_error(error)),
        }
    };

    if full_body.len() > MAX_WAF_BODY_SIZE && !full_body.is_empty() {
        let body_len = full_body.len();
        for offset in (0..body_len).step_by(CHUNK_WAF_SCAN_SIZE) {
            let end = std::cmp::min(offset + CHUNK_WAF_SCAN_SIZE, body_len);
            let chunk = &full_body[offset..end];
            let (_, body_decision) = waf.check_request_body(chunk);
            if let Some(synvoid_waf::WafDecision::Drop | synvoid_waf::WafDecision::Block(_, _)) =
                body_decision
            {
                tracing::warn!(
                    client_ip = %client_ip,
                    offset = offset,
                    size = body_len,
                    "Large request body blocked by WAF at offset {}",
                    offset
                );
                counter!("synvoid.http.large_body_blocked").increment(1);
                return Err(BodyPolicyError::BlockedByWaf);
            }
        }
        tracing::debug!(
            client_ip = %client_ip,
            size = body_len,
            "Large request body scanned by WAF ({} chunks)",
            body_len.div_ceil(CHUNK_WAF_SCAN_SIZE)
        );
    }

    Ok((full_body, request_body_size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_core::enforcement::{EnforcementClass, EnforcementSource};

    #[tokio::test]
    async fn declared_content_length_above_cap_is_body_too_large() {
        struct NoopWaf;
        impl RequestBodyWaf for NoopWaf {
            fn streaming(&self) -> Option<Box<dyn crate::shared_handler::StreamingWafScanner>> {
                None
            }
            fn check_request_body(
                &self,
                _chunk: &[u8],
            ) -> (bool, Option<synvoid_waf::WafDecision>) {
                (false, None)
            }
        }

        let body = crate::inbound::InboundBody::from_bytes(Bytes::from_static(b"hello"));
        let error = collect_and_scan_request_body(
            body,
            &NoopWaf,
            IpAddr::from([127, 0, 0, 1]),
            Some(5),
            4,
            "/",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error, BodyPolicyError::BodyTooLarge);
    }

    /// W5c: the pipeline is the only owner of the request-body cap. It renders
    /// 413 from its own error mapping and never hands an oversize body to the
    /// attack scanners, so "too large" can never also be counted as an attack.
    #[tokio::test]
    async fn oversize_body_is_413_from_the_pipeline_and_is_not_counted_as_an_attack() {
        struct PanicIfScannedWaf;
        impl RequestBodyWaf for PanicIfScannedWaf {
            fn streaming(&self) -> Option<Box<dyn crate::shared_handler::StreamingWafScanner>> {
                None
            }
            fn check_request_body(
                &self,
                _chunk: &[u8],
            ) -> (bool, Option<synvoid_waf::WafDecision>) {
                panic!("an oversize body must be rejected before any attack scan");
            }
        }

        let body = crate::inbound::InboundBody::from_bytes(Bytes::from_static(b"hello"));
        let error = collect_and_scan_request_body(
            body,
            &PanicIfScannedWaf,
            IpAddr::from([127, 0, 0, 1]),
            Some(5),
            4,
            "/",
            None,
        )
        .await
        .unwrap_err();

        assert_eq!(error, BodyPolicyError::BodyTooLarge);
        assert_eq!(error.status(), 413, "the pipeline renders exactly one 413");
        assert_eq!(error.message(), "Request body too large");
        assert_eq!(error.candidate().reason.as_str(), "body_too_large");
        assert_eq!(error.candidate().class, EnforcementClass::Block);
    }

    #[test]
    fn body_policy_errors_are_terminal_and_fail_closed() {
        // Every variant must deny: a new BodyPolicyError variant that maps
        // to Allow would be a fail-open regression.
        for error in [
            BodyPolicyError::BlockedByWaf,
            BodyPolicyError::BodyTooLarge,
            BodyPolicyError::BodyReadFailed,
        ] {
            let candidate = error.candidate();
            assert_eq!(candidate.class, EnforcementClass::Block);
            assert!(candidate.class.is_terminal());
            assert_eq!(candidate.source, EnforcementSource::StreamingBodyScan);
        }
        assert_eq!(
            BodyPolicyError::BlockedByWaf.candidate().reason.as_str(),
            "body_blocked"
        );
        assert_eq!(
            BodyPolicyError::BodyTooLarge.candidate().reason.as_str(),
            "body_too_large"
        );
        assert_eq!(
            BodyPolicyError::BodyReadFailed.candidate().reason.as_str(),
            "unsupported_outcome",
            "an unreadable body must land in the fail-closed bucket"
        );
    }
}
