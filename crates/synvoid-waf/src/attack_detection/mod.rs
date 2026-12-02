pub mod behavioral;
pub mod cmd_injection;
pub mod config;
pub mod detector_common;
pub mod header_validation;
pub mod jwt;
pub mod ldap_injection;
pub mod libinjection;
pub mod normalizer;
pub mod open_redirect;
pub mod path_traversal;
pub mod patterns;
pub mod request_smuggling;
pub mod rfi;
pub mod sqli;
pub mod ssrf;
pub mod ssti;
pub mod streaming;
pub mod xpath_injection;
pub mod xss;
pub mod xxe;

use std::sync::Arc;

use crate::attack_detection::behavioral::BehavioralEngine;
use crate::attack_detection::detector_common::HeaderScanPolicy;
use crate::attack_detection::normalizer::{InputNormalizer, NormalizationFlags, NormalizedInputs};

pub use cmd_injection::CmdInjectionDetector;
pub use config::{
    AnomalyMode, AnomalyScoringConfig, AttackConfidence, AttackDetectionConfig,
    AttackDetectionResult, AttackType, DetectorConfig, HeaderScanConfig, InputLocation,
    SimpleDetectorConfig,
};
pub use detector_common::{BasePatternDetector, HeaderScanClass, PatternDetector};
pub use header_validation::HeaderValidator;
pub use jwt::JwtDetector;
pub use ldap_injection::LdapInjectionDetector;
pub use libinjection::LibInjectionDetector;
pub use open_redirect::OpenRedirectDetector;
pub use path_traversal::PathTraversalDetector;
pub use request_smuggling::RequestSmugglingDetector;
pub use rfi::RfiDetector;
pub use sqli::SqliDetector;
pub use ssrf::SsrfDetector;
pub use ssti::SstiDetector;
pub use xpath_injection::XPathInjectionDetector;
pub use xss::XssDetector;
pub use xxe::XxeDetector;

pub use streaming::{StreamingWafCore, StreamingWafDecision};

pub struct AttackDetector {
    config: AttackDetectionConfig,
    normalizer: Arc<InputNormalizer>,
    sqli_detector: Arc<SqliDetector>,
    xss_detector: Arc<XssDetector>,
    path_traversal_detector: Arc<PathTraversalDetector>,
    rfi_detector: Arc<RfiDetector>,
    ssrf_detector: Arc<SsrfDetector>,
    ssti_detector: Arc<SstiDetector>,
    cmd_injection_detector: Arc<CmdInjectionDetector>,
    xxe_detector: Arc<XxeDetector>,
    jwt_detector: Arc<JwtDetector>,
    request_smuggling_detector: Arc<RequestSmugglingDetector>,
    header_validator: Arc<HeaderValidator>,
    ldap_injection_detector: Arc<LdapInjectionDetector>,
    xpath_injection_detector: Arc<XPathInjectionDetector>,
    open_redirect_detector: Arc<OpenRedirectDetector>,
    fast_path_detector: Option<regex::RegexSet>,
    behavioral_engine: Arc<BehavioralEngine>,
    header_scan_policy: HeaderScanPolicy,
    /// Resolved once from `config.anomaly_scoring`; drives both scanning and
    /// the decision, so a reload cannot mix modes within one detector.
    anomaly_mode: AnomalyMode,
}

impl AttackDetector {
    pub fn new(config: AttackDetectionConfig) -> Self {
        let sqli_detector = Arc::new(SqliDetector::new(
            config.paranoia_level,
            &config.sqli.custom_patterns,
        ));

        let xss_detector = Arc::new(XssDetector::new(
            config.paranoia_level,
            &config.xss.custom_patterns,
        ));

        let path_traversal_detector = Arc::new(PathTraversalDetector::new(
            config.paranoia_level,
            &config.path_traversal.custom_patterns,
        ));

        let rfi_detector = Arc::new(RfiDetector::new(
            config.paranoia_level,
            &config.rfi.custom_patterns,
        ));

        let ssrf_detector = Arc::new(SsrfDetector::new(
            config.paranoia_level,
            &config.ssrf.custom_patterns,
            config.ssrf.block_private_ips,
            config.ssrf.allowed_domains.clone(),
            config.ssrf.allowlist_only_mode,
        ));

        let ssti_detector = Arc::new(SstiDetector::new(
            config.paranoia_level,
            &config.ssti.custom_patterns,
        ));

        let cmd_injection_detector = Arc::new(CmdInjectionDetector::new(
            config.paranoia_level,
            &config.cmd_injection.custom_patterns,
        ));

        let xxe_detector = Arc::new(XxeDetector::new(
            config.paranoia_level,
            &config.xxe.custom_patterns,
        ));

        let jwt_detector = Arc::new(JwtDetector::new(
            config.paranoia_level,
            &config.jwt.custom_patterns,
        ));

        let request_smuggling_detector = Arc::new(RequestSmugglingDetector::new());

        let normalizer = Arc::new(InputNormalizer::new());

        let header_validator = Arc::new(HeaderValidator::new(
            config.max_header_size,
            config.max_headers,
        ));

        let ldap_injection_detector = Arc::new(LdapInjectionDetector::new(
            config.paranoia_level,
            &config.ldap_injection.custom_patterns,
        ));

        let xpath_injection_detector = Arc::new(XPathInjectionDetector::new(
            config.paranoia_level,
            &config.xpath_injection.custom_patterns,
        ));

        let open_redirect_detector = Arc::new(OpenRedirectDetector::new(
            config.paranoia_level,
            &config.open_redirect.custom_patterns,
        ));

        let fast_path_patterns = vec![
            r#"['";]--"#,
            r#"(?i)union\s+select"#,
            r#"(?i)select\s+.*\s+from"#,
            r#"(?i)drop\s+(table|database|index)"#,
            r#"(?i)insert\s+into"#,
            r#"(?i)update\s+.*\s+set"#,
            r#"(?i)alter\s+"#,
            r#"(?i)'\s+OR\s+'"#,
            r#"(?i)\bAND\s+\d+\s*=\s*\d+"#,
            r#"(?i)\bOR\s+\d+\s*=\s*\d+"#,
            r#"(?i)\bSLEEP\s*\("#,
            r#"(?i)\bBENCHMARK\s*\("#,
            r#"(?i)\bWAITFOR\s+DELAY\b"#,
            r#"(?i)\bCONCAT\s*\("#,
            r#"(?i)\bCHAR\s*\("#,
            r#"(?i)\bCAST\s*\("#,
            r#"(?i)\bCONVERT\s*\("#,
            r#"(?i)\bINTO\s+(OUTFILE|DUMPFILE)"#,
            r#"(?i)\bLOAD_FILE\s*\("#,
            r#"\)\(&"#,
            r#"\)\(\|"#,
            r#"\*\*\*"#,
            r#"\|\|\*"#,
            r#"(?i)//\w+\("#,
            r#"[@]\w+"#,
            r#"<script"#,
            r#"javascript:"#,
            r#"onload="#,
            r#"onerror="#,
            r#"onclick="#,
            r#"\.\./\.\./"#,
            r#"\.\./"#,
            r#"/etc/passwd"#,
            r#"/windows/system32"#,
            r#"/proc/self"#,
            r#"<\?php"#,
            r#"<\?="#,
            r#"\{\{"#,
            r#"\$\{"#,
            r#"\{%\s"#,
            r#";\s*(rm|del|erase)"#,
            r#"\|\s*(cat|ls|curl|wget)"#,
            r#";\s*wget\s+"#,
            r#";\s*curl\s+"#,
            r#"`.*`"#,
            r#"\$\(.*\)"#,
            r#"%00"#,
            r#"%2f"#,
            r#"%0a"#,
            r#"%0d%0a"#,
            r#"http://"#,
            r#"https://"#,
            r#"file://"#,
            r#"<!DOCTYPE"#,
            r#"<!ENTITY"#,
            r#"<!\[CDATA\["#,
            r#"%xxe"#,
            r#"transfer-encoding"#,
            r#"content-length"#,
        ];
        let fast_path_detector = regex::RegexSet::new(fast_path_patterns).ok();
        let header_scan_policy = HeaderScanPolicy::from_config(&config);
        let anomaly_mode = config.anomaly_scoring.resolved_mode();
        metrics::gauge!("synvoid_waf_anomaly_mode").set(f64::from(anomaly_mode.gauge_value()));
        tracing::info!(
            mode = anomaly_mode.as_str(),
            threshold = config.anomaly_scoring.threshold,
            "attack-detection anomaly scoring mode resolved"
        );

        Self {
            config,
            normalizer,
            sqli_detector,
            xss_detector,
            path_traversal_detector,
            rfi_detector,
            ssrf_detector,
            ssti_detector,
            cmd_injection_detector,
            xxe_detector,
            jwt_detector,
            request_smuggling_detector,
            header_validator,
            ldap_injection_detector,
            xpath_injection_detector,
            open_redirect_detector,
            fast_path_detector,
            behavioral_engine: Arc::new(BehavioralEngine::new()),
            header_scan_policy,
            anomaly_mode,
        }
    }

    pub fn is_fast_path_safe(&self, inputs: &NormalizedInputs) -> bool {
        if let Some(ref detector) = self.fast_path_detector {
            for value in inputs.all_values() {
                if detector.is_match(value) {
                    return false;
                }
            }
            for value in inputs.all_raw_values() {
                if detector.is_match(value) {
                    return false;
                }
            }
        }
        true
    }

    pub async fn check_request(
        &self,
        client_ip: std::net::IpAddr,
        _method: &http::Method,
        path: &str,
        query_string: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
    ) -> (Option<AttackDetectionResult>, u32) {
        // Phase 50: synchronous detectors evaluate inline on borrowed inputs.
        // No per-request `JoinSet` fanout, no `Arc` snapshots, no
        // `NormalizedInputs::into_owned()` for task ownership. The async
        // signature is preserved for caller compatibility.
        let outcome = self.check_request_sync(client_ip, path, query_string, headers, body, &[]);
        Self::record_detection_metric(outcome.0.as_ref());
        outcome
    }

    /// Same as [`Self::check_request`], but detectors the site turned off
    /// neither report nor score, so a disabled detector cannot mask a
    /// lower-priority hit for an enabled one. `site_disabled` must only
    /// contain detectors with site subtables (Sqli, Xss, PathTraversal, Rfi,
    /// Ssrf); anything else is ignored by the dispatch gates.
    // The 8-arg signature mirrors `check_request` plus the site-disabled
    // filter; refactoring the shared parameter set is out of scope.
    #[allow(clippy::too_many_arguments)]
    pub async fn check_request_with_site_disabled(
        &self,
        client_ip: std::net::IpAddr,
        _method: &http::Method,
        path: &str,
        query_string: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        site_disabled: &[AttackType],
    ) -> (Option<AttackDetectionResult>, u32) {
        let outcome =
            self.check_request_sync(client_ip, path, query_string, headers, body, site_disabled);
        Self::record_detection_metric(outcome.0.as_ref());
        outcome
    }

    fn record_detection_metric(result: Option<&AttackDetectionResult>) {
        let Some(result) = result else {
            return;
        };
        metrics::counter!(
            "synvoid_waf_attack_detection_total",
            "detector" => result.attack_type.metrics_label(),
            "location" => result.input_location.class(),
            "confidence" => result.confidence().as_str()
        )
        .increment(1);
    }

    /// Borrowed synchronous evaluation core for `check_request`.
    ///
    /// Operates directly on borrowed path/query/headers/body. Detector
    /// coverage, anomaly-scoring totals, `attack_priority` selection, strict
    /// normalization, fast-path, and fail-closed behavior match the previous
    /// task-fanout implementation exactly; only scheduling and ownership
    /// changed. Evaluation order follows the previous spawn order
    /// (smuggling, JWT, then detectors in config order) so the
    /// anomaly-disabled early-terminal path stays outcome-first.
    fn check_request_sync(
        &self,
        client_ip: std::net::IpAddr,
        path: &str,
        query_string: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
        site_disabled: &[AttackType],
    ) -> (Option<AttackDetectionResult>, u32) {
        if !self.config.enabled {
            return (None, 0);
        }

        let mut first_result = None;
        let mut total_score = 0;
        // `Off` is the historical `anomaly_scoring.enabled = false`: stop at the
        // first hit. `Telemetry` and `Enforce` both run the full scan and select
        // by `attack_priority`; only `Enforce` reads `threshold`.
        let anomaly_off = self.anomaly_mode == AnomalyMode::Off;

        // Per-site detector kill-switch: the caller precomputes the set of
        // detectors the site turned off, so they neither report nor score and
        // cannot mask lower-priority hits for enabled detectors.
        let site_on =
            |attack_type: AttackType, global: bool| global && !site_disabled.contains(&attack_type);

        let standalone_features =
            self.behavioral_engine
                .extract_features(client_ip, path, query_string, headers, body);

        if standalone_features.url_entropy > 5.0 || standalone_features.timing_variance_ms < 5 {
            total_score += 20;
            tracing::debug!(
                "Standalone behavioral anomaly detected for {}: entropy={}, variance={}ms",
                client_ip,
                standalone_features.url_entropy,
                standalone_features.timing_variance_ms
            );
        }

        // Standalone cap. The application pipeline owns its own 413 and
        // constructs this detector with `max_request_body_size = None`, so this
        // branch is unreachable there; it stays because a detector built by
        // another caller with an explicit cap must still fail closed (a
        // shipped integration test pins that contract), and because removing a
        // fail-closed check is worse than keeping one the app path never
        // reaches. Phase 03 (W5c) deleted only the application-side copy.
        if let Some(max_size) = self.config.max_request_body_size {
            if let Some(body) = body {
                if body.len() > max_size {
                    let result = AttackDetectionResult {
                        attack_type: AttackType::Other,
                        input_location: InputLocation::PostBody,
                        fingerprint: Some(format!("body_size:{}", body.len())),
                        matched_pattern: Some(format!(
                            "Request body {} bytes exceeds limit {} bytes",
                            body.len(),
                            max_size
                        )),
                    };

                    // A policy denial, not an attack: it blocks, and it does
                    // not add the historical +50 to the anomaly score
                    // (`test_anomaly_scoring_body_size_is_not_an_attack`).
                    // Returning here also skips scanning a body that will be
                    // rejected anyway.
                    return (Some(result), total_score);
                }
            }
        }
        if let Some(result) = self.header_validator.validate(headers) {
            if anomaly_off {
                return (Some(result), 0);
            }

            if first_result.is_none() {
                first_result = Some(result.clone());
            }

            total_score += match result.attack_type {
                AttackType::Other => 30,
                _ => 50,
            };
        }

        // Phase 50: evaluate smuggling + JWT inline on borrowed inputs.
        // `Vec` collects at most two pending (result, score) pairs in spawn
        // order; drained below with the same scoring/priority semantics the
        // `JoinSet` drain previously applied.
        let mut pending: Vec<(AttackDetectionResult, u32)> = Vec::new();

        if self.config.request_smuggling.enabled {
            let smuggling_result = self
                .request_smuggling_detector
                .check_headers(headers)
                // Hyper has already consumed and validated HTTP/2
                // pseudo-headers, so this layer has none to hand over: `None`
                // skips pseudo-header inspection and still runs the three
                // checks that only need the normalized `HeaderMap`.
                .or_else(|| {
                    self.request_smuggling_detector
                        .check_http2_smuggling(headers, None, body)
                })
                .or_else(|| body.and_then(|b| self.request_smuggling_detector.check_body(b)));
            if let Some(result) = smuggling_result {
                if anomaly_off {
                    return (Some(result), 0);
                }
                pending.push((result, 50));
            }
        }

        if self.config.jwt.enabled {
            let jwt_result = self.check_jwt_inline(headers, query_string, body);
            if let Some((result, score)) = jwt_result {
                if anomaly_off {
                    return (Some(result), 0);
                }
                pending.push((result, score));
            }
        }

        let needs_normalized_inputs = self.config.sqli.enabled
            || self.config.xss.enabled
            || self.config.ssti.enabled
            || self.config.cmd_injection.enabled
            || self.config.path_traversal.enabled
            || self.config.rfi.enabled
            || self.config.ssrf.enabled
            || self.config.xxe.enabled
            || self.config.ldap_injection.enabled
            || self.config.xpath_injection.enabled
            || self.config.open_redirect.enabled;

        if needs_normalized_inputs {
            // Phase 50: borrowed normalization — no `into_owned()` for task
            // ownership. `body_bytes` borrows the caller's slice.
            let inputs = NormalizedInputs::normalize_all(
                &self.normalizer,
                Some(path),
                query_string,
                headers,
                body,
                &self.header_scan_policy,
                self.config.strict_normalization,
            );

            if self.is_fast_path_safe(&inputs) {
                tracing::debug!("Fast-path safe for request from {}", client_ip);
                for (result, score) in pending {
                    if anomaly_off {
                        return (Some(result), 0);
                    }
                    if first_result.is_none() {
                        first_result = Some(result);
                    }
                    total_score += score;
                }
                return self.decide_anomaly(first_result, total_score);
            }

            if self.config.strict_normalization {
                if let Some(result) = self.check_strict_normalization(&inputs) {
                    if anomaly_off {
                        return (Some(result), 0);
                    }

                    if first_result.is_none() {
                        first_result = Some(result);
                    }
                    total_score += 100;
                }
            }

            // Phase 50: inline detector evaluation in previous spawn order.
            // Each entry is (detection, score); anomaly-disabled mode returns
            // the first hit (outcome-first, as before).
            let mut inline_results: Vec<(AttackDetectionResult, u32)> = Vec::new();

            if site_on(AttackType::Sqli, self.config.sqli.enabled) {
                if let Some(r) = self.check_sqli_internal(&inputs) {
                    let score = match r.attack_type {
                        AttackType::Sqli => 50,
                        _ => 30,
                    };
                    inline_results.push((r, score));
                }
            }

            if site_on(AttackType::Xss, self.config.xss.enabled) {
                if let Some(r) = self.check_xss_internal(&inputs) {
                    let score = match r.attack_type {
                        AttackType::Xss => 50,
                        _ => 30,
                    };
                    inline_results.push((r, score));
                }
            }

            if self.config.ssti.enabled {
                if let Some(r) = self.check_ssti_internal(&inputs) {
                    inline_results.push((r, 40));
                }
            }

            if self.config.cmd_injection.enabled {
                if let Some(r) = self.check_cmd_injection_internal(&inputs) {
                    inline_results.push((r, 50));
                }
            }

            if site_on(
                AttackType::PathTraversal,
                self.config.path_traversal.enabled,
            ) {
                if let Some(r) = self.check_path_traversal_internal(&inputs) {
                    inline_results.push((r, 40));
                }
            }

            if site_on(AttackType::Rfi, self.config.rfi.enabled) {
                if let Some(r) = self.check_rfi_internal(&inputs) {
                    inline_results.push((r, 50));
                }
            }

            if site_on(AttackType::Ssrf, self.config.ssrf.enabled) {
                if let Some(r) = self.check_ssrf_internal(&inputs) {
                    inline_results.push((r, 50));
                }
            }

            if self.config.xxe.enabled {
                if let Some(r) = self.check_xxe_internal(&inputs) {
                    inline_results.push((r, 50));
                }
            }

            if self.config.ldap_injection.enabled {
                if let Some(r) = self.check_ldap_injection_internal(&inputs) {
                    inline_results.push((r, 40));
                }
            }

            if self.config.xpath_injection.enabled {
                if let Some(r) = self.check_xpath_injection_internal(&inputs) {
                    inline_results.push((r, 40));
                }
            }

            if self.config.open_redirect.enabled {
                if let Some(r) = self.check_open_redirect_internal(&inputs) {
                    inline_results.push((r, 30));
                }
            }

            // Drain in evaluation order with the same scoring/priority
            // semantics the `JoinSet` drain previously applied: smuggling/JWT
            // first (spawn order), then detectors.
            for (result, score) in pending.into_iter().chain(inline_results) {
                if anomaly_off {
                    return (Some(result), 0);
                }

                total_score += score;

                let new_priority = Self::attack_priority(&result.attack_type);
                match &first_result {
                    None => {
                        first_result = Some(result);
                    }
                    Some(existing) => {
                        let existing_priority = Self::attack_priority(&existing.attack_type);
                        if new_priority < existing_priority {
                            first_result = Some(result);
                        }
                    }
                }
            }

            return self.decide_anomaly(first_result, total_score);
        }

        // No normalized detector family enabled: only smuggling/JWT ran.
        for (result, score) in pending {
            if anomaly_off {
                return (Some(result), 0);
            }

            total_score += score;

            let new_priority = Self::attack_priority(&result.attack_type);
            match &first_result {
                None => {
                    first_result = Some(result);
                }
                Some(existing) => {
                    let existing_priority = Self::attack_priority(&existing.attack_type);
                    if new_priority < existing_priority {
                        first_result = Some(result);
                    }
                }
            }
        }

        self.decide_anomaly(first_result, total_score)
    }

    /// Terminal anomaly decision for the two full-scan modes.
    ///
    /// `Off` returns before reaching this point. `Telemetry` records the score
    /// and reports the `attack_priority` winner unchanged. Only `Enforce` turns
    /// the score into a verdict: at or above `threshold` the winner blocks, a
    /// `High`-confidence winner blocks regardless of the score, and a
    /// below-threshold non-`High` winner is dropped so the request is not blocked.
    fn decide_anomaly(
        &self,
        result: Option<AttackDetectionResult>,
        total_score: u32,
    ) -> (Option<AttackDetectionResult>, u32) {
        match self.anomaly_mode {
            AnomalyMode::Off => (result, total_score),
            AnomalyMode::Telemetry => {
                metrics::histogram!("synvoid_waf_anomaly_score").record(f64::from(total_score));
                (result, total_score)
            }
            AnomalyMode::Enforce => {
                metrics::histogram!("synvoid_waf_anomaly_score").record(f64::from(total_score));

                let Some(result) = result else {
                    return (None, total_score);
                };

                let reason = if result.confidence() == AttackConfidence::High {
                    "high_confidence"
                } else if total_score >= self.config.anomaly_scoring.threshold {
                    "score_threshold"
                } else {
                    return (None, total_score);
                };

                metrics::counter!("synvoid_waf_anomaly_enforced_total", "reason" => reason)
                    .increment(1);
                (Some(result), total_score)
            }
        }
    }

    /// Phase 50: borrowed JWT evaluation. Identical detection semantics to the
    /// previous spawned task; operates on borrowed headers/query/body without
    /// `HeaderMap`/`String`/body-vector clones.
    fn check_jwt_inline(
        &self,
        headers: &http::HeaderMap,
        query_string: Option<&str>,
        body: Option<&[u8]>,
    ) -> Option<(AttackDetectionResult, u32)> {
        if let Some(result) = self.jwt_detector.detect_in_headers(headers) {
            return Some((result, 40));
        }

        if let Some(qs) = query_string {
            let normalized = self.normalizer.normalize(qs);
            if let Some(result) = self
                .jwt_detector
                .detect(normalized.as_str(), InputLocation::QueryString)
            {
                return Some((result, 40));
            }
        }

        if let Some(b) = body {
            let s = String::from_utf8_lossy(b);
            let normalized = self.normalizer.normalize(&s);
            if let Some(result) = self
                .jwt_detector
                .detect(normalized.as_str(), InputLocation::PostBody)
            {
                return Some((result, 40));
            }
        }
        None
    }

    fn attack_priority(attack_type: &AttackType) -> u8 {
        match attack_type {
            AttackType::Xxe => 1,
            AttackType::XPathInjection => 2,
            AttackType::LdapInjection => 3,
            AttackType::Sqli => 4,
            AttackType::Xss => 5,
            AttackType::PathTraversal => 6,
            AttackType::CmdInjection => 7,
            AttackType::Ssti => 8,
            AttackType::Rfi => 9,
            AttackType::Ssrf => 10,
            AttackType::OpenRedirect => 11,
            AttackType::RequestSmuggling => 12,
            AttackType::Jwt => 13,
            AttackType::Other => 14,
        }
    }

    fn check_sqli_internal(&self, inputs: &NormalizedInputs) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .sqli_detector
                .detect_normalized(path, InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .sqli_detector
                .detect_normalized(qs, InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .sqli_detector
                .detect_normalized(value, InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .sqli_detector
                .detect_normalized(body, InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if let Some(ref path_raw) = inputs.path_raw {
            if let Some(result) = self
                .sqli_detector
                .detect_raw(path_raw.as_ref().as_bytes(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs_raw) = inputs.query_string_raw {
            if let Some(result) = self
                .sqli_detector
                .detect_raw(qs_raw.as_ref().as_bytes(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, raw) in &inputs.headers_raw {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .sqli_detector
                .detect_raw(raw.as_ref().as_bytes(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(body_bytes) = inputs.body_bytes.as_deref() {
            if let Some(result) = self
                .sqli_detector
                .detect_raw(body_bytes, InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        None
    }

    fn check_xss_internal(&self, inputs: &NormalizedInputs) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .xss_detector
                .detect_normalized(path, InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .xss_detector
                .detect_normalized(qs, InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .xss_detector
                .detect_normalized(value, InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .xss_detector
                .detect_normalized(body, InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if let Some(ref path_raw) = inputs.path_raw {
            if let Some(result) = self
                .xss_detector
                .detect_raw(path_raw.as_ref().as_bytes(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs_raw) = inputs.query_string_raw {
            if let Some(result) = self
                .xss_detector
                .detect_raw(qs_raw.as_ref().as_bytes(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, raw) in &inputs.headers_raw {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .xss_detector
                .detect_raw(raw.as_ref().as_bytes(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(body_bytes) = inputs.body_bytes.as_deref() {
            if let Some(result) = self
                .xss_detector
                .detect_raw(body_bytes, InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        None
    }

    fn check_ssti_internal(&self, inputs: &NormalizedInputs) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .ssti_detector
                .detect(path.as_str(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .ssti_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .ssti_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .ssti_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        None
    }

    /// Byte-safe body pattern pass for detectors whose only text pass runs
    /// over the normalized, lossy rendering (Phase 03, W4/W5b).
    ///
    /// `inputs.body` is the decoded/lossy UTF-8 view. When the original bytes
    /// were not valid UTF-8 that view can splice an ASCII literal across a
    /// replacement character (`b"..\xff/"` no longer contains `../`), so the
    /// text pass can miss a payload the upstream would still execute. This
    /// pass runs the detector's *own* compiled automaton over the caller's
    /// exact bytes — no second pattern set, so a hit is the same rule found in
    /// bytes rather than in the lossy rendering.
    ///
    /// Gated on `NormalizationFlags::INVALID_UTF8`: valid-UTF-8 bodies, the
    /// overwhelming majority, pay one flag test and nothing else. That is the
    /// answer to the plan's double-scanning risk — the extra work only exists
    /// for bodies where the text pass is demonstrably lossy.
    // Generic rather than `&dyn`: `PatternDetector` carries the generic
    // `detect_in_headers<F>` helper, so it has no vtable. Monomorphising per
    // detector is what the five call sites want anyway.
    fn raw_body_pattern_pass<D: PatternDetector>(
        &self,
        inputs: &NormalizedInputs,
        detector: &D,
    ) -> Option<AttackDetectionResult> {
        match inputs.body.as_ref() {
            Some(body) if body.flags.contains(NormalizationFlags::INVALID_UTF8) => {}
            // Valid UTF-8: the lossy view *is* the input, nothing to recover.
            // Absent body: nothing to scan.
            _ => return None,
        }
        let raw = inputs.body_bytes.as_deref()?;
        let mat = detector.patterns().find(raw)?;
        let matched = String::from_utf8_lossy(&raw[mat.start()..mat.end()]).into_owned();
        tracing::warn!(
            attack_type = ?detector.attack_type(),
            matched_pattern = %matched,
            location = %InputLocation::PostBody,
            "Attack pattern matched in non-UTF-8 body bytes"
        );
        Some(AttackDetectionResult {
            attack_type: detector.attack_type(),
            fingerprint: None,
            matched_pattern: Some(matched),
            input_location: InputLocation::PostBody,
        })
    }

    fn check_cmd_injection_internal(
        &self,
        inputs: &NormalizedInputs,
    ) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .cmd_injection_detector
                .detect(path.as_str(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .cmd_injection_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .cmd_injection_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .cmd_injection_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        // Byte-safe second pass over the raw body (Phase 03). No-op unless the
        // body failed UTF-8 validation.
        if let Some(result) =
            self.raw_body_pattern_pass(inputs, self.cmd_injection_detector.as_ref())
        {
            return Some(result);
        }

        None
    }

    fn check_path_traversal_internal(
        &self,
        inputs: &NormalizedInputs,
    ) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .path_traversal_detector
                .detect(path.as_str(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .path_traversal_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .path_traversal_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .path_traversal_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        // Byte-safe second pass over the raw body (Phase 03). No-op unless the
        // body failed UTF-8 validation.
        if let Some(result) =
            self.raw_body_pattern_pass(inputs, self.path_traversal_detector.as_ref())
        {
            return Some(result);
        }

        None
    }

    fn check_rfi_internal(&self, inputs: &NormalizedInputs) -> Option<AttackDetectionResult> {
        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .rfi_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .rfi_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .rfi_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        // Byte-safe second pass over the raw body (Phase 03). No-op unless the
        // body failed UTF-8 validation.
        if let Some(result) = self.raw_body_pattern_pass(inputs, self.rfi_detector.as_ref()) {
            return Some(result);
        }

        None
    }

    fn check_ssrf_internal(&self, inputs: &NormalizedInputs) -> Option<AttackDetectionResult> {
        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .ssrf_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .ssrf_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .ssrf_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        // Byte-safe second pass over the raw body (Phase 03). No-op unless the
        // body failed UTF-8 validation.
        if let Some(result) = self.raw_body_pattern_pass(inputs, self.ssrf_detector.as_ref()) {
            return Some(result);
        }

        None
    }

    fn check_xxe_internal(&self, inputs: &NormalizedInputs) -> Option<AttackDetectionResult> {
        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .xxe_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .xxe_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .xxe_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        // Byte-safe second pass over the raw body (Phase 03). No-op unless the
        // body failed UTF-8 validation.
        if let Some(result) = self.raw_body_pattern_pass(inputs, self.xxe_detector.as_ref()) {
            return Some(result);
        }

        None
    }

    fn check_ldap_injection_internal(
        &self,
        inputs: &NormalizedInputs,
    ) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .ldap_injection_detector
                .detect(path.as_str(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .ldap_injection_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .ldap_injection_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .ldap_injection_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        None
    }

    fn check_xpath_injection_internal(
        &self,
        inputs: &NormalizedInputs,
    ) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .xpath_injection_detector
                .detect(path.as_str(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .xpath_injection_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .xpath_injection_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .xpath_injection_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        None
    }

    fn check_open_redirect_internal(
        &self,
        inputs: &NormalizedInputs,
    ) -> Option<AttackDetectionResult> {
        if let Some(ref path) = inputs.path {
            if let Some(result) = self
                .open_redirect_detector
                .detect(path.as_str(), InputLocation::Path)
            {
                return Some(result);
            }
        }

        if let Some(ref qs) = inputs.query_string {
            if let Some(result) = self
                .open_redirect_detector
                .detect(qs.as_str(), InputLocation::QueryString)
            {
                return Some(result);
            }
        }

        for (name, value) in &inputs.headers {
            if !self.header_scan_policy.allows_payload_scan(name) {
                continue;
            }
            if let Some(result) = self
                .open_redirect_detector
                .detect(value.as_str(), InputLocation::header(name))
            {
                return Some(result);
            }
        }

        if let Some(ref body) = inputs.body {
            if let Some(result) = self
                .open_redirect_detector
                .detect(body.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        None
    }

    pub fn check_body_only(&self, body: &[u8]) -> Option<AttackDetectionResult> {
        self.check_body_fragments(&[body])
    }

    pub fn check_body_fragments(&self, fragments: &[&[u8]]) -> Option<AttackDetectionResult> {
        if !self.config.enabled {
            return None;
        }

        let total_size: usize = fragments.iter().map(|f| f.len()).sum();

        if let Some(max_size) = self.config.max_request_body_size {
            if total_size > max_size {
                return Some(AttackDetectionResult {
                    attack_type: AttackType::Other,
                    input_location: InputLocation::PostBody,
                    fingerprint: Some(format!("body_size:{}", total_size)),
                    matched_pattern: Some(format!(
                        "Request body {} bytes exceeds limit {} bytes",
                        total_size, max_size
                    )),
                });
            }
        }

        let normalized = self.normalizer.normalize_fragments(fragments);

        if self.config.request_smuggling.enabled {
            if let Some(result) = self
                .request_smuggling_detector
                .check_body(normalized.as_bytes())
            {
                return Some(result);
            }
        }

        if self.config.jwt.enabled {
            if let Some(result) = self
                .jwt_detector
                .detect(normalized.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.sqli.enabled {
            if let Some(result) = self
                .sqli_detector
                .detect(normalized.as_bytes(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.xss.enabled {
            if let Some(result) = self
                .xss_detector
                .detect(normalized.as_bytes(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.ssti.enabled {
            if let Some(result) = self
                .ssti_detector
                .detect(normalized.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.cmd_injection.enabled
            || self.config.path_traversal.enabled
            || self.config.rfi.enabled
            || self.config.ssrf.enabled
            || self.config.xxe.enabled
            || self.config.ldap_injection.enabled
            || self.config.xpath_injection.enabled
            || self.config.open_redirect.enabled
        {
            let body_input = normalized.as_str();

            if self.config.cmd_injection.enabled {
                if let Some(result) = self
                    .cmd_injection_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.path_traversal.enabled {
                if let Some(result) = self
                    .path_traversal_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.rfi.enabled {
                if let Some(result) = self
                    .rfi_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.ssrf.enabled {
                if let Some(result) = self
                    .ssrf_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.xxe.enabled {
                if let Some(result) = self
                    .xxe_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.ldap_injection.enabled {
                if let Some(result) = self
                    .ldap_injection_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.xpath_injection.enabled {
                if let Some(result) = self
                    .xpath_injection_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.open_redirect.enabled {
                if let Some(result) = self
                    .open_redirect_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }
        }

        None
    }

    pub fn check_body_only_via_normalized(&self, body_str: &str) -> Option<AttackDetectionResult> {
        if !self.config.enabled {
            return None;
        }

        if let Some(max_size) = self.config.max_request_body_size {
            if body_str.len() > max_size {
                return Some(AttackDetectionResult {
                    attack_type: AttackType::Other,
                    input_location: InputLocation::PostBody,
                    fingerprint: Some(format!("body_size:{}", body_str.len())),
                    matched_pattern: Some(format!(
                        "Request body {} bytes exceeds limit {} bytes",
                        body_str.len(),
                        max_size
                    )),
                });
            }
        }

        let normalized = self.normalizer.normalize(body_str);

        if self.config.request_smuggling.enabled {
            if let Some(result) = self
                .request_smuggling_detector
                .check_body(normalized.as_bytes())
            {
                return Some(result);
            }
        }

        if self.config.jwt.enabled {
            if let Some(result) = self
                .jwt_detector
                .detect(normalized.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.sqli.enabled {
            if let Some(result) = self
                .sqli_detector
                .detect(normalized.as_bytes(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.xss.enabled {
            if let Some(result) = self
                .xss_detector
                .detect(normalized.as_bytes(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.ssti.enabled {
            if let Some(result) = self
                .ssti_detector
                .detect(normalized.as_str(), InputLocation::PostBody)
            {
                return Some(result);
            }
        }

        if self.config.cmd_injection.enabled
            || self.config.path_traversal.enabled
            || self.config.rfi.enabled
            || self.config.ssrf.enabled
            || self.config.xxe.enabled
            || self.config.ldap_injection.enabled
            || self.config.xpath_injection.enabled
            || self.config.open_redirect.enabled
        {
            let body_input = normalized.as_str();

            if self.config.cmd_injection.enabled {
                if let Some(result) = self
                    .cmd_injection_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.path_traversal.enabled {
                if let Some(result) = self
                    .path_traversal_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.rfi.enabled {
                if let Some(result) = self
                    .rfi_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.ssrf.enabled {
                if let Some(result) = self
                    .ssrf_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.xxe.enabled {
                if let Some(result) = self
                    .xxe_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.ldap_injection.enabled {
                if let Some(result) = self
                    .ldap_injection_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.xpath_injection.enabled {
                if let Some(result) = self
                    .xpath_injection_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }

            if self.config.open_redirect.enabled {
                if let Some(result) = self
                    .open_redirect_detector
                    .detect(body_input, InputLocation::PostBody)
                {
                    return Some(result);
                }
            }
        }

        None
    }

    pub fn streaming(self: Arc<Self>) -> StreamingWafCore {
        StreamingWafCore::new(self)
    }

    pub(crate) fn max_body_scan_bytes(&self) -> usize {
        use crate::attack_detection::streaming::DEFAULT_MAX_BUFFERED_BYTES;

        self.config
            .max_request_body_size
            .unwrap_or(DEFAULT_MAX_BUFFERED_BYTES)
    }

    /// Build a streaming scanner with the caller's resolved body cap.
    pub fn streaming_with_body_limit(
        self: Arc<Self>,
        max_buffered_bytes: usize,
    ) -> StreamingWafCore {
        StreamingWafCore::with_body_limit(self, max_buffered_bytes)
    }

    /// Build a streaming scanner using an explicit detector cap when set, or
    /// `fallback` when the detector intentionally leaves the cap to the request
    /// pipeline. Used by composition for scanners that have no per-request
    /// site context.
    pub fn streaming_with_fallback_body_limit(
        self: Arc<Self>,
        fallback: usize,
    ) -> StreamingWafCore {
        let limit = self.config.max_request_body_size.unwrap_or(fallback);
        StreamingWafCore::with_body_limit(self, limit)
    }

    pub fn streaming_with_config(
        self: Arc<Self>,
        chunk_size: usize,
        max_buffered_bytes: usize,
    ) -> StreamingWafCore {
        StreamingWafCore::with_config(self, chunk_size, max_buffered_bytes)
    }

    fn check_strict_normalization(
        &self,
        inputs: &NormalizedInputs,
    ) -> Option<AttackDetectionResult> {
        let risky_flags = NormalizationFlags::NULL_BYTE
            | NormalizationFlags::ZERO_WIDTH
            | NormalizationFlags::OVERLONG
            | NormalizationFlags::OUTPUT_LIMIT;

        if let (Some(norm), Some(raw)) = (&inputs.path, &inputs.path_raw) {
            if norm.flags.intersects(risky_flags) {
                return Some(AttackDetectionResult {
                    attack_type: AttackType::Other,
                    input_location: InputLocation::Path,
                    fingerprint: Some("strict_normalization_violation".to_string()),
                    matched_pattern: Some(format!(
                        "Risky normalization in path: {:?} (normalized delta: {})",
                        norm.flags,
                        raw.len().saturating_sub(norm.as_str().len())
                    )),
                });
            }
        }

        if let (Some(norm), Some(raw)) = (&inputs.query_string, &inputs.query_string_raw) {
            if norm.flags.intersects(risky_flags) {
                return Some(AttackDetectionResult {
                    attack_type: AttackType::Other,
                    input_location: InputLocation::QueryString,
                    fingerprint: Some("strict_normalization_violation".to_string()),
                    matched_pattern: Some(format!(
                        "Risky normalization in query string: {:?} (normalized delta: {})",
                        norm.flags,
                        raw.len().saturating_sub(norm.as_str().len())
                    )),
                });
            }
        }

        for (i, (name, norm)) in inputs.headers.iter().enumerate() {
            if let Some((_, raw)) = inputs.headers_raw.get(i) {
                if norm.flags.intersects(risky_flags) {
                    return Some(AttackDetectionResult {
                        attack_type: AttackType::Other,
                        input_location: InputLocation::header(name),
                        fingerprint: Some("strict_normalization_violation".to_string()),
                        matched_pattern: Some(format!(
                            "Risky normalization in header {}: {:?} (normalized delta: {})",
                            name,
                            norm.flags,
                            raw.len().saturating_sub(norm.as_str().len())
                        )),
                    });
                }
            }
        }

        if let (Some(norm), Some(raw)) = (&inputs.body, &inputs.body_raw) {
            if norm.flags.intersects(risky_flags) {
                return Some(AttackDetectionResult {
                    attack_type: AttackType::Other,
                    input_location: InputLocation::PostBody,
                    fingerprint: Some("strict_normalization_violation".to_string()),
                    matched_pattern: Some(format!(
                        "Risky normalization in body: {:?} (normalized delta: {})",
                        norm.flags,
                        raw.len().saturating_sub(norm.as_str().len())
                    )),
                });
            }
        }

        None
    }
}

#[cfg(test)]
mod anomaly_decision_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    const TEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    fn detector(mode: AnomalyMode, threshold: u32) -> AttackDetector {
        let mut config = AttackDetectionConfig::default();
        config.anomaly_scoring.mode = Some(mode);
        config.anomaly_scoring.threshold = threshold;
        AttackDetector::new(config)
    }

    /// Content-Length + Transfer-Encoding: a `High`-confidence structural hit
    /// worth 50 points, evaluated before every pattern detector.
    fn cl_te_headers() -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert("content-length", http::HeaderValue::from_static("5"));
        headers.insert(
            "transfer-encoding",
            http::HeaderValue::from_static("chunked"),
        );
        headers
    }

    fn detect(
        detector: &AttackDetector,
        headers: &http::HeaderMap,
        query_string: Option<&str>,
    ) -> (Option<AttackDetectionResult>, u32) {
        detector.check_request_sync(TEST_IP, "/search", query_string, headers, None, &[])
    }

    #[test]
    fn anomaly_mode_off_returns_the_first_hit() {
        let detector = detector(AnomalyMode::Off, 100);
        let (result, score) = detect(
            &detector,
            &cl_te_headers(),
            Some("q=<script>alert(1)</script>"),
        );

        let result = result.expect("the first hit is reported");
        assert_eq!(
            result.attack_type,
            AttackType::RequestSmuggling,
            "Off keeps the first evaluated hit, not the priority winner"
        );
        assert_eq!(score, 0, "Off never accumulates a score");
    }

    #[test]
    fn anomaly_mode_telemetry_keeps_the_priority_winner_and_does_not_block_on_score() {
        // A threshold far above the accumulated score: Telemetry must still
        // report the priority winner because the score never decides.
        let detector = detector(AnomalyMode::Telemetry, 1000);
        let (result, score) = detect(
            &detector,
            &cl_te_headers(),
            Some("q=<script>alert(1)</script>"),
        );

        let result = result.expect("telemetry still reports the hit");
        assert_eq!(
            result.attack_type,
            AttackType::Xss,
            "the priority winner replaces the first hit, got {result:?}"
        );
        assert!(score >= 100, "both hits accumulate, got {score}");
        assert!(
            score < 1000,
            "the configured threshold must not gate Telemetry, got {score}"
        );
    }

    #[test]
    fn anomaly_mode_enforce_blocks_at_the_threshold_and_not_below_it() {
        // Libinjection-only SQLi in the query string: medium confidence, 50
        // points, so the threshold decides.
        let query = Some("q=1 AND 2=2");

        let (below, below_score) = detect(
            &detector(AnomalyMode::Enforce, 100),
            &http::HeaderMap::new(),
            query,
        );
        assert!(
            below.is_none(),
            "below threshold and not High must not block (score {below_score})"
        );
        assert!(
            (1..100).contains(&below_score),
            "expected a non-zero sub-threshold score, got {below_score}"
        );

        let (at_threshold, at_score) = detect(
            &detector(AnomalyMode::Enforce, 50),
            &http::HeaderMap::new(),
            query,
        );
        let at_threshold = at_threshold.expect("threshold reached blocks");
        assert_eq!(at_threshold.attack_type, AttackType::Sqli);
        assert_eq!(at_threshold.confidence(), AttackConfidence::Medium);
        assert!(
            at_score >= 50,
            "expected the score to reach 50, got {at_score}"
        );
    }

    #[derive(Default)]
    struct ThresholdCounterRecorder {
        score_threshold: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    struct ThresholdCounter(std::sync::Arc<std::sync::atomic::AtomicU64>);

    impl metrics::CounterFn for ThresholdCounter {
        fn increment(&self, value: u64) {
            self.0
                .fetch_add(value, std::sync::atomic::Ordering::Relaxed);
        }

        fn absolute(&self, value: u64) {
            self.0
                .fetch_max(value, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl metrics::Recorder for ThresholdCounterRecorder {
        fn describe_counter(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_gauge(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_histogram(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn register_counter(
            &self,
            key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            let is_threshold_counter = key.name() == "synvoid_waf_anomaly_enforced_total"
                && key
                    .labels()
                    .any(|label| label.key() == "reason" && label.value() == "score_threshold");
            if is_threshold_counter {
                metrics::Counter::from_arc(std::sync::Arc::new(ThresholdCounter(
                    self.score_threshold.clone(),
                )))
            } else {
                metrics::Counter::noop()
            }
        }

        fn register_gauge(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Gauge {
            metrics::Gauge::noop()
        }

        fn register_histogram(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    #[test]
    fn default_config_resolves_to_telemetry() {
        let detector = AttackDetector::new(AttackDetectionConfig::default());
        assert_eq!(detector.anomaly_mode, AnomalyMode::Telemetry);
        assert_eq!(
            detector
                .config
                .anomaly_scoring
                .resolved_mode()
                .gauge_value(),
            1
        );
    }

    #[test]
    fn enforce_blocks_at_the_configured_threshold_end_to_end() {
        let recorder = ThresholdCounterRecorder::default();
        metrics::with_local_recorder(&recorder, || {
            // Libinjection-only SQLi is a Medium-confidence hit. Discover its
            // score with a threshold just above it, then use that exact score
            // as the configured threshold for the enforcing detector.
            let query = Some("q=1 AND 2=2");
            let (below, score) = detect(
                &detector(AnomalyMode::Enforce, 1000),
                &http::HeaderMap::new(),
                query,
            );
            assert!(score > 0, "the medium-confidence hit must score points");
            assert!(
                below.is_none(),
                "a score below the configured threshold passes"
            );

            let (at_threshold, enforced_score) = detect(
                &detector(AnomalyMode::Enforce, score),
                &http::HeaderMap::new(),
                query,
            );
            let hit = at_threshold.expect("the configured score threshold blocks");
            assert_eq!(hit.attack_type, AttackType::Sqli);
            assert_eq!(hit.confidence(), AttackConfidence::Medium);
            assert!(enforced_score >= score);
            assert_eq!(
                recorder
                    .score_threshold
                    .load(std::sync::atomic::Ordering::Relaxed),
                1,
                "score_threshold enforcement must increment its labeled counter"
            );
        });
    }

    #[test]
    fn anomaly_mode_enforce_still_blocks_a_high_confidence_hit_below_threshold() {
        let detector = detector(AnomalyMode::Enforce, 100);
        let (result, score) = detect(&detector, &cl_te_headers(), None);

        let result = result.expect("a High-confidence hit blocks regardless of the score");
        assert_eq!(result.attack_type, AttackType::RequestSmuggling);
        assert_eq!(result.confidence(), AttackConfidence::High);
        assert!(
            score < 100,
            "the score stays below the threshold, got {score}"
        );
    }

    #[test]
    fn anomaly_mode_enforce_reports_nothing_for_a_clean_request() {
        let detector = detector(AnomalyMode::Enforce, 100);
        let (result, _) = detect(&detector, &http::HeaderMap::new(), Some("q=hello"));

        assert!(result.is_none());
    }
}
#[cfg(test)]
mod body_scanning_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    const TEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

    fn inputs<'a>(headers: &'a http::HeaderMap, body: Option<&'a [u8]>) -> NormalizedInputs<'a> {
        let normalizer = InputNormalizer::new();
        NormalizedInputs::normalize_all(
            &normalizer,
            Some("/upload"),
            None,
            headers,
            body,
            &crate::attack_detection::detector_common::HeaderScanPolicy::default(),
            true,
        )
    }

    /// W5b: the buffered body path must report that it was never valid text.
    /// It previously looked deliberate (the fragment path sets the flag) while
    /// being merely inconsistent.
    #[test]
    fn invalid_utf8_body_sets_the_flag_and_is_bytes_scanned() {
        let headers = http::HeaderMap::new();
        // Lone continuation bytes: no valid UTF-8 interpretation.
        let body: &[u8] = b"' OR '1'='1' -- \xff\xfe";

        let normalized = inputs(&headers, Some(body));
        let text = normalized
            .body
            .as_ref()
            .expect("a body is always represented");
        assert!(
            text.flags.contains(NormalizationFlags::INVALID_UTF8),
            "the invalid-UTF-8 bit must be set, flags = {:?}",
            text.flags
        );
        assert_eq!(
            normalized.body_bytes.as_deref(),
            Some(body),
            "byte-safe scanners must see exactly what arrived"
        );

        // The byte-safe passes still see the payload even though the text view
        // carries replacement characters: SQLi/XSS scan body_bytes directly.
        let detector = AttackDetector::new(AttackDetectionConfig::default());
        let (result, _) =
            detector.check_request_sync(TEST_IP, "/upload", None, &headers, Some(body), &[]);
        let result = result.expect("a body that is not valid UTF-8 is still scanned");
        assert!(
            matches!(result.attack_type, AttackType::Sqli | AttackType::Xss),
            "expected a byte-safe detector hit, got {result:?}"
        );

        // Gated raw pass: it must not duplicate the text pass for a payload no
        // detector pattern matches.
        assert!(
            detector
                .raw_body_pattern_pass(&normalized, detector.path_traversal_detector.as_ref())
                .is_none(),
            "the raw pass must not invent a traversal hit"
        );
    }

    /// The body is never silently rewritten into text: the lossy view is a
    /// presentation for text detectors, while body_bytes stays the exact
    /// caller bytes and a purely binary body raises no fabricated attack.
    #[test]
    fn binary_body_is_not_normalized_as_text() {
        let headers = http::HeaderMap::new();
        let body: &[u8] = &[0x00, 0xff, 0xfe, 0x89, 0x01, 0x02, 0x03, 0x10, 0x7f];

        let normalized = inputs(&headers, Some(body));
        assert_eq!(
            normalized.body_bytes.as_deref(),
            Some(body),
            "the byte view is borrowed, not re-encoded"
        );
        assert_eq!(
            normalized.body_raw.as_deref(),
            Some(String::from_utf8_lossy(body).as_ref()),
            "the text view is the documented lossy rendering"
        );
        assert!(normalized
            .body
            .as_ref()
            .unwrap()
            .flags
            .contains(NormalizationFlags::INVALID_UTF8));

        let detector = AttackDetector::new(AttackDetectionConfig::default());
        let (result, _) =
            detector.check_request_sync(TEST_IP, "/upload", None, &headers, Some(body), &[]);
        assert!(
            result.is_none(),
            "binary noise must not be reported as an attack, got {result:?}"
        );
    }

    /// W4/W5b: Content-Type is client-controlled, so it must never decide
    /// whether the body is inspected.
    #[test]
    fn content_type_does_not_disable_body_scanning() {
        let mut headers = http::HeaderMap::new();
        headers.insert("content-type", http::HeaderValue::from_static("image/png"));

        let detector = AttackDetector::new(AttackDetectionConfig::default());
        let (result, _) = detector.check_request_sync(
            TEST_IP,
            "/upload",
            None,
            &headers,
            Some(b"<script>alert(1)</script>"),
            &[],
        );
        let result = result.expect("a payload behind an image/png label is still scanned");
        assert!(matches!(result.attack_type, AttackType::Xss), "{result:?}");
    }

    /// W5c: the cap keeps exactly one owner. The pipeline renders the 413;
    /// check_request_sync must not synthesise a body_size attack, while the
    /// standalone seam keeps its own limit for direct callers and tests.
    #[test]
    fn standalone_detector_still_honours_its_own_cap() {
        let detector = AttackDetector::new(AttackDetectionConfig {
            max_request_body_size: Some(8),
            ..Default::default()
        });
        let headers = http::HeaderMap::new();
        let body: &[u8] = b"this body is well past the standalone cap";

        let capped = detector
            .check_body_only_via_normalized(std::str::from_utf8(body).unwrap())
            .expect("the standalone seam still enforces its own limit");
        assert!(
            capped
                .fingerprint
                .as_deref()
                .is_some_and(|f| f.starts_with("body_size:")),
            "the standalone seam keeps the historical fingerprint, got {capped:?}"
        );

        // The same cap applies on the request path, which is the contract a
        // standalone caller relies on.
        let (result, _) =
            detector.check_request_sync(TEST_IP, "/upload", None, &headers, Some(body), &[]);
        let reported = result.expect("the standalone cap also applies on the request path");
        assert!(
            reported
                .fingerprint
                .as_deref()
                .is_some_and(|f| f.starts_with("body_size:")),
            "the request path keeps the historical fingerprint, got {reported:?}"
        );

        // The application builds its detector with `None` because the request
        // pipeline owns the only 413, so this branch is unreachable there.
        let app_detector = AttackDetector::new(AttackDetectionConfig {
            max_request_body_size: None,
            ..Default::default()
        });
        let (result, _) =
            app_detector.check_request_sync(TEST_IP, "/upload", None, &headers, Some(body), &[]);
        assert!(
            result
                .as_ref()
                .and_then(|r| r.fingerprint.as_deref())
                .is_none_or(|f| !f.starts_with("body_size:")),
            "the application path must not report body_size, got {result:?}"
        );
    }
}
