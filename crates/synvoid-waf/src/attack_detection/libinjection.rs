use crate::attack_detection::config::{AttackDetectionResult, AttackType, InputLocation};
use crate::attack_detection::detector_common::{detect_in_headers, HeaderScanPolicy};

pub struct LibInjectionDetector {
    attack_type: AttackType,
    attack_name: &'static str,
}

impl LibInjectionDetector {
    pub fn new(attack_type: AttackType, attack_name: &'static str) -> Self {
        Self {
            attack_type,
            attack_name,
        }
    }

    pub fn detect(&self, input: &[u8], location: InputLocation) -> Option<AttackDetectionResult> {
        match self.attack_type {
            AttackType::Sqli => self.detect_sqli(input, location),
            AttackType::Xss => self.detect_xss(input, location),
            _ => None,
        }
    }

    fn detect_sqli(&self, input: &[u8], location: InputLocation) -> Option<AttackDetectionResult> {
        let result = libinjectionrs::detect_sqli(input);

        if result.is_injection() {
            let fingerprint = result.fingerprint.map(|fp| fp.to_string());

            tracing::warn!(
                attack_type = self.attack_name,
                fingerprint = ?fingerprint,
                location = %location,
                "{} detected",
                self.attack_name
            );

            Some(AttackDetectionResult {
                attack_type: self.attack_type,
                fingerprint,
                matched_pattern: None,
                input_location: location,
            })
        } else {
            None
        }
    }

    fn detect_xss(&self, input: &[u8], location: InputLocation) -> Option<AttackDetectionResult> {
        let result = libinjectionrs::detect_xss(input);

        if result.is_injection() {
            tracing::warn!(
                attack_type = self.attack_name,
                location = %location,
                "{} detected",
                self.attack_name
            );

            Some(AttackDetectionResult {
                attack_type: self.attack_type,
                fingerprint: None,
                matched_pattern: None,
                input_location: location,
            })
        } else {
            None
        }
    }

    /// Scan the headers `policy` admits as payload sinks.
    ///
    /// The caller supplies the configured policy (`AttackDetector` passes its own
    /// `header_scan_policy`); building a default policy here ignored
    /// `[attack_detection.header_scan] scan/skip` entirely.
    pub fn detect_in_headers<F>(
        &self,
        headers: &http::HeaderMap,
        check_header: F,
        policy: &HeaderScanPolicy,
        normalizer: Option<&crate::attack_detection::normalizer::InputNormalizer>,
    ) -> Option<AttackDetectionResult>
    where
        F: FnMut(&str) -> bool,
    {
        detect_in_headers(
            headers,
            check_header,
            policy,
            normalizer,
            |input, location| self.detect(input, location),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack_detection::config::AttackDetectionConfig;

    fn payload_headers() -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-custom", http::HeaderValue::from_static("1' OR '1'='1"));
        headers
    }

    #[test]
    fn libinjection_scans_a_custom_header_and_skips_a_configured_skip_header() {
        let detector = LibInjectionDetector::new(AttackType::Sqli, "sqli");
        let mut config = AttackDetectionConfig::default();
        config.header_scan.scan = vec!["x-custom".to_string()];

        let policy = HeaderScanPolicy::from_config(&config);
        let result = detector
            .detect_in_headers(&payload_headers(), |_| true, &policy, None)
            .expect("a configured scan header is a payload sink");
        assert!(
            matches!(
                result.input_location,
                InputLocation::Header(ref name) if name.as_ref() == "x-custom"
            ),
            "hit must name the configured header, got {:?}",
            result.input_location
        );

        config.header_scan.skip = vec!["x-custom".to_string()];
        let policy = HeaderScanPolicy::from_config(&config);
        assert!(
            detector
                .detect_in_headers(&payload_headers(), |_| true, &policy, None)
                .is_none(),
            "a configured skip must suppress the same header"
        );
    }

    #[test]
    fn default_policy_does_not_scan_an_unlisted_header() {
        let detector = LibInjectionDetector::new(AttackType::Sqli, "sqli");
        let policy = HeaderScanPolicy::default();
        assert!(detector
            .detect_in_headers(&payload_headers(), |_| true, &policy, None)
            .is_none());
    }
}
