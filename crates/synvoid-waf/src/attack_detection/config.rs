use serde::Deserialize;

use synvoid_core::url::default_true;

#[derive(Debug, Clone, Deserialize)]
pub struct DetectorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub custom_patterns: Vec<String>,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            custom_patterns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SimpleDetectorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for SimpleDetectorConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// What anomaly scoring does to a request verdict.
///
/// The three modes differ in scanning strategy *and* in whether the
/// accumulated score decides anything; the historical boolean could only
/// express the first two behaviours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyMode {
    /// No score accumulation: the scan stops at the first hit and that hit
    /// wins. The reported score is always zero.
    Off,
    /// Full scan with `attack_priority` selection so the most specific hit is
    /// reported. The accumulated score is telemetry only: it is never compared
    /// with `threshold` and never changes the verdict.
    #[default]
    Telemetry,
    /// Full scan, then enforce: a hit blocks when the accumulated score is at
    /// least `threshold`, and a `High`-confidence hit blocks regardless of the
    /// score. A below-threshold, non-`High` hit is not escalated.
    Enforce,
}

impl AnomalyMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Telemetry => "telemetry",
            Self::Enforce => "enforce",
        }
    }

    /// Stable value for the `synvoid_waf_anomaly_mode` gauge (0/1/2).
    pub const fn gauge_value(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Telemetry => 1,
            Self::Enforce => 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AnomalyScoringConfig {
    /// Compatibility alias for [`Self::mode`]: `true` maps to
    /// [`AnomalyMode::Telemetry`], `false` to [`AnomalyMode::Off`].
    ///
    /// Modelled as `Option` so [`Self::validate`] can tell "absent" from
    /// `false` and reject a config that sets both this and `mode`. New
    /// configuration should use `mode`.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Explicit mode. When unset, `enabled` decides, and an unset `enabled`
    /// means [`AnomalyMode::Telemetry`] (the historical default).
    #[serde(default)]
    pub mode: Option<AnomalyMode>,
    /// Score at which [`AnomalyMode::Enforce`] blocks. Only read in that mode.
    #[serde(default = "default_anomaly_threshold")]
    pub threshold: u32,
}

fn default_anomaly_threshold() -> u32 {
    100
}

impl Default for AnomalyScoringConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            mode: None,
            threshold: default_anomaly_threshold(),
        }
    }
}

impl AnomalyScoringConfig {
    /// The mode that is actually applied.
    ///
    /// `mode` wins when present, otherwise the `enabled` alias is honoured,
    /// otherwise the default `Telemetry` applies. A config that sets both is
    /// rejected by [`Self::validate`]; this accessor never panics, it resolves.
    pub fn resolved_mode(&self) -> AnomalyMode {
        self.mode.unwrap_or(match self.enabled {
            Some(false) => AnomalyMode::Off,
            Some(true) | None => AnomalyMode::Telemetry,
        })
    }

    /// Reject a config that sets both the `enabled` alias and `mode`.
    ///
    /// Two knobs that can disagree (`enabled = true, mode = "off"`) are an
    /// operator error, not something to resolve silently.
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled.is_some() && self.mode.is_some() {
            return Err(
                "[attack_detection.anomaly_scoring] sets both `enabled` and `mode`; \
                 keep `mode` (`off`/`telemetry`/`enforce`) and remove `enabled`"
                    .to_string(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HeaderScanConfig {
    /// Extra headers to scan as user-controlled payloads. Built-in classes
    /// (Cookie, Referer/Origin) are always scanned; everything else is skipped
    /// unless explicitly listed here.
    #[serde(default)]
    pub scan: Vec<String>,
    /// Headers to exclude from payload scans. Wins over `scan`, but the
    /// structural `HeaderValidator` still validates every header.
    #[serde(default)]
    pub skip: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttackDetectionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_paranoia_level")]
    pub paranoia_level: u8,
    #[serde(default = "default_true")]
    pub strict_normalization: bool,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_max_header_size")]
    pub max_header_size: usize,
    #[serde(default = "default_max_headers")]
    pub max_headers: usize,
    /// Standalone/test body-inspection cap — **not** the request-body limit.
    ///
    /// Phase 03 (W5c): the pipeline (`collect_and_scan_request_body`) is the
    /// single owner of the "too large" answer and the only producer of a 413.
    /// `AttackDetector::detect` no longer reports `body_size`, so this field
    /// only bounds the standalone seams (`check_body_fragments`,
    /// `check_body_only_via_normalized`) and gives tests a knob. Production
    /// startup sets it to `None`; the streaming scanner takes its limit as an
    /// explicit argument instead of reading this field.
    #[serde(default = "default_max_body_size")]
    pub max_request_body_size: Option<usize>,
    #[serde(default)]
    pub header_scan: HeaderScanConfig,
    #[serde(default)]
    pub anomaly_scoring: AnomalyScoringConfig,
    #[serde(default)]
    pub sqli: DetectorConfig,
    #[serde(default)]
    pub xss: DetectorConfig,
    #[serde(default)]
    pub path_traversal: DetectorConfig,
    #[serde(default)]
    pub rfi: DetectorConfig,
    #[serde(default)]
    pub ssrf: SsrfConfig,
    #[serde(default)]
    pub ssti: DetectorConfig,
    #[serde(default)]
    pub cmd_injection: DetectorConfig,
    #[serde(default)]
    pub xxe: DetectorConfig,
    #[serde(default)]
    pub jwt: DetectorConfig,
    #[serde(default)]
    pub request_smuggling: SimpleDetectorConfig,
    #[serde(default)]
    pub ldap_injection: DetectorConfig,
    #[serde(default)]
    pub xpath_injection: DetectorConfig,
    #[serde(default)]
    pub open_redirect: DetectorConfig,
}

fn default_paranoia_level() -> u8 {
    2
}

fn default_action() -> String {
    "block".to_string()
}

fn default_max_header_size() -> usize {
    8192
}

fn default_max_headers() -> usize {
    128
}

fn default_max_body_size() -> Option<usize> {
    // A standalone detector keeps its historical 10 MiB inspection cap for the
    // standalone seams and tests. The application WAF overrides this with
    // `None` because the request pipeline owns the body policy
    // (`[http] max_streaming_body_size` plus an optional
    // `[site.proxy] max_request_body_size`) and is the only producer of a 413;
    // the streaming scanner receives the resolved cap explicitly
    // (`max_body_scan_bytes`).
    Some(10485760)
}

impl Default for AttackDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            paranoia_level: default_paranoia_level(),
            strict_normalization: true,
            action: default_action(),
            max_header_size: default_max_header_size(),
            max_headers: default_max_headers(),
            max_request_body_size: default_max_body_size(),
            header_scan: HeaderScanConfig::default(),
            anomaly_scoring: AnomalyScoringConfig::default(),
            sqli: DetectorConfig::default(),
            xss: DetectorConfig::default(),
            path_traversal: DetectorConfig::default(),
            rfi: DetectorConfig::default(),
            ssrf: SsrfConfig::default(),
            ssti: DetectorConfig::default(),
            cmd_injection: DetectorConfig::default(),
            xxe: DetectorConfig::default(),
            jwt: DetectorConfig::default(),
            request_smuggling: SimpleDetectorConfig::default(),
            ldap_injection: DetectorConfig::default(),
            xpath_injection: DetectorConfig::default(),
            open_redirect: DetectorConfig::default(),
        }
    }
}

impl AttackDetectionConfig {
    /// Validate the combinations `Deserialize` cannot express.
    ///
    /// The application does not load this type from operator TOML today: the
    /// WAF projection builds it from startup defaults
    /// (`startup_attack_detection_config`), so there is no in-tree call site to
    /// hook. Callers that do deserialize a whole `AttackDetectionConfig` (tests,
    /// embedders, fuzz targets) must call this after deserialization; an
    /// invalid anomaly-scoring combination is otherwise resolved rather than
    /// rejected (`mode` wins over the `enabled` alias).
    pub fn validate(&self) -> Result<(), String> {
        self.anomaly_scoring.validate()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SsrfConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub custom_patterns: Vec<String>,
    #[serde(default = "default_block_private_ips")]
    pub block_private_ips: bool,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allowlist_only_mode: bool,
}

impl Default for SsrfConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            custom_patterns: Vec::new(),
            block_private_ips: default_block_private_ips(),
            allowed_domains: Vec::new(),
            allowlist_only_mode: false,
        }
    }
}

fn default_block_private_ips() -> bool {
    true
}

pub type SqliConfig = DetectorConfig;
pub type XssConfig = DetectorConfig;
pub type PathTraversalConfig = DetectorConfig;
pub type RfiConfig = DetectorConfig;
pub type SstiConfig = DetectorConfig;
pub type CmdInjectionConfig = DetectorConfig;
pub type XxeConfig = DetectorConfig;
pub type JwtConfig = DetectorConfig;
pub type RequestSmugglingConfig = SimpleDetectorConfig;
pub type LdapInjectionConfig = DetectorConfig;
pub type XPathInjectionConfig = DetectorConfig;
pub type OpenRedirectConfig = DetectorConfig;

#[derive(Debug, Clone)]
pub struct AttackDetectionResult {
    pub attack_type: AttackType,
    pub fingerprint: Option<String>,
    pub matched_pattern: Option<String>,
    pub input_location: InputLocation,
}

/// Confidence of a detector result, used to calibrate violation escalation.
///
/// Pattern matches and structural validators (request smuggling, XXE, command
/// injection) are high confidence. Libinjection-only hits outside headers are
/// medium confidence, and libinjection-only hits in headers/cookies are low
/// confidence because those inputs routinely contain arbitrary punctuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttackConfidence {
    Low,
    Medium,
    High,
}

impl AttackConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl AttackDetectionResult {
    pub fn confidence(&self) -> AttackConfidence {
        if self.matched_pattern.is_some()
            || matches!(
                self.attack_type,
                AttackType::RequestSmuggling | AttackType::Xxe | AttackType::CmdInjection
            )
        {
            return AttackConfidence::High;
        }

        match self.input_location {
            InputLocation::Header(_) | InputLocation::Cookie(_) => AttackConfidence::Low,
            InputLocation::QueryString | InputLocation::PostBody | InputLocation::Path => {
                AttackConfidence::Medium
            }
        }
    }

    /// Weight applied to violation-based escalation: `0` never records a
    /// violation, `1` records one, `2` is a structural/high-confidence hit.
    pub fn escalation_weight(&self) -> u8 {
        match self.confidence() {
            AttackConfidence::High => 2,
            AttackConfidence::Medium => 1,
            AttackConfidence::Low => 0,
        }
    }

    /// Whether this result may contribute to the IP violation tracker.
    ///
    /// Low-confidence libinjection-only header/URL matches still block when
    /// the resolved action is `block`, but they never accumulate toward a ban.
    pub fn should_record_violation(&self) -> bool {
        self.escalation_weight() > 0
    }
}

/// Attack classification categories returned by the detection engine.
///
/// # Category Contract
///
/// The WAF uses an **outcome-first** contract: the public guarantee is that a
/// malicious request is detected and enforcement (block/challenge/stall) is
/// applied. The specific `AttackType` category is diagnostic and may vary when
/// payloads match multiple detector signatures.
///
/// When a payload matches multiple detectors (e.g., an open redirect that also
/// contains XSS), the detector priority ordering determines which category is
/// reported. Priority: Xxe(1) > XPathInjection(2) > LdapInjection(3) >
/// Sqli(4) > Xss(5) > PathTraversal(6) > CmdInjection(7) > Ssti(8) >
/// Rfi(9) > Ssrf(10) > OpenRedirect(11) > RequestSmuggling(12) >
/// Jwt(13) > Other(14).
///
/// Tests should assert the enforcement outcome (block/challenge/allow) and
/// that the category is non-benign, without requiring an exact category match
/// for payloads that legitimately cross detector boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttackType {
    Sqli,
    Xss,
    PathTraversal,
    Rfi,
    Ssrf,
    Ssti,
    CmdInjection,
    Xxe,
    Jwt,
    RequestSmuggling,
    LdapInjection,
    XPathInjection,
    OpenRedirect,
    Other,
}

impl AttackType {
    /// Stable label used by exported blocked-by-type metrics.
    pub const fn metrics_label(self) -> &'static str {
        match self {
            Self::Sqli => "Sqli",
            Self::Xss => "Xss",
            Self::PathTraversal => "PathTraversal",
            Self::Rfi => "Rfi",
            Self::Ssrf => "Ssrf",
            Self::Ssti => "Ssti",
            Self::CmdInjection => "CmdInjection",
            Self::Xxe => "Xxe",
            Self::Jwt => "Jwt",
            Self::RequestSmuggling => "RequestSmuggling",
            Self::LdapInjection => "LdapInjection",
            Self::XPathInjection => "XPathInjection",
            Self::OpenRedirect => "OpenRedirect",
            Self::Other => "Other",
        }
    }
}

impl std::fmt::Display for AttackType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttackType::Sqli => write!(f, "SQLi"),
            AttackType::Xss => write!(f, "XSS"),
            AttackType::PathTraversal => write!(f, "PathTraversal"),
            AttackType::Rfi => write!(f, "RFI"),
            AttackType::Ssrf => write!(f, "SSRF"),
            AttackType::Ssti => write!(f, "SSTI"),
            AttackType::CmdInjection => write!(f, "CmdInjection"),
            AttackType::Xxe => write!(f, "XXE"),
            AttackType::Jwt => write!(f, "JWT"),
            AttackType::RequestSmuggling => write!(f, "RequestSmuggling"),
            AttackType::LdapInjection => write!(f, "LdapInjection"),
            AttackType::XPathInjection => write!(f, "XPathInjection"),
            AttackType::OpenRedirect => write!(f, "OpenRedirect"),
            AttackType::Other => write!(f, "Other"),
        }
    }
}

#[cfg(test)]
mod metric_label_tests {
    use super::AttackType;

    #[test]
    fn metric_labels_preserve_the_exported_debug_names() {
        let cases = [
            (AttackType::Sqli, "Sqli"),
            (AttackType::Xss, "Xss"),
            (AttackType::PathTraversal, "PathTraversal"),
            (AttackType::Rfi, "Rfi"),
            (AttackType::Ssrf, "Ssrf"),
            (AttackType::Ssti, "Ssti"),
            (AttackType::CmdInjection, "CmdInjection"),
            (AttackType::Xxe, "Xxe"),
            (AttackType::Jwt, "Jwt"),
            (AttackType::RequestSmuggling, "RequestSmuggling"),
            (AttackType::LdapInjection, "LdapInjection"),
            (AttackType::XPathInjection, "XPathInjection"),
            (AttackType::OpenRedirect, "OpenRedirect"),
            (AttackType::Other, "Other"),
        ];
        for (attack_type, expected) in cases {
            assert_eq!(attack_type.metrics_label(), expected);
            assert_eq!(format!("{attack_type:?}"), expected);
        }
    }
}

use std::borrow::Cow;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum InputLocation {
    QueryString,
    PostBody,
    Header(Arc<str>),
    Path,
    Cookie(Arc<str>),
}

impl InputLocation {
    pub fn as_str(&self) -> Cow<'_, str> {
        match self {
            InputLocation::QueryString => Cow::Borrowed("query_string"),
            InputLocation::PostBody => Cow::Borrowed("post_body"),
            InputLocation::Header(name) => Cow::Borrowed(name.as_ref()),
            InputLocation::Path => Cow::Borrowed("path"),
            InputLocation::Cookie(name) => Cow::Borrowed(name.as_ref()),
        }
    }

    /// Bounded location class for metrics. Never contains the header/cookie
    /// name, so attacker-controlled names cannot inflate label cardinality.
    pub const fn class(&self) -> &'static str {
        match self {
            InputLocation::QueryString => "query_string",
            InputLocation::PostBody => "post_body",
            InputLocation::Header(_) => "header",
            InputLocation::Path => "path",
            InputLocation::Cookie(_) => "cookie",
        }
    }

    pub fn header(name: &Arc<str>) -> Self {
        InputLocation::Header(name.clone())
    }

    pub fn cookie(name: &Arc<str>) -> Self {
        InputLocation::Cookie(name.clone())
    }

    pub fn header_name(&self) -> Option<&Arc<str>> {
        match self {
            InputLocation::Header(name) => Some(name),
            _ => None,
        }
    }
}

impl std::fmt::Display for InputLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InputLocation::QueryString => write!(f, "query_string"),
            InputLocation::PostBody => write!(f, "post_body"),
            InputLocation::Header(name) => write!(f, "header:{}", name),
            InputLocation::Path => write!(f, "path"),
            InputLocation::Cookie(name) => write!(f, "cookie:{}", name),
        }
    }
}

#[cfg(test)]
mod confidence_tests {
    use super::*;

    fn result(
        attack_type: AttackType,
        matched_pattern: Option<&str>,
        location: InputLocation,
    ) -> AttackDetectionResult {
        AttackDetectionResult {
            attack_type,
            fingerprint: None,
            matched_pattern: matched_pattern.map(str::to_string),
            input_location: location,
        }
    }

    #[test]
    fn default_action_is_block() {
        assert_eq!(AttackDetectionConfig::default().action, "block");
    }

    #[test]
    fn pattern_matches_are_high_confidence() {
        let r = result(
            AttackType::Sqli,
            Some("' OR '1'='1"),
            InputLocation::Header("cookie".into()),
        );
        assert_eq!(r.confidence(), AttackConfidence::High);
        assert!(r.should_record_violation());
    }

    #[test]
    fn libinjection_in_header_is_non_escalating() {
        let r = result(
            AttackType::Xss,
            None,
            InputLocation::Header("referer".into()),
        );
        assert_eq!(r.confidence(), AttackConfidence::Low);
        assert_eq!(r.escalation_weight(), 0);
        assert!(!r.should_record_violation());
    }

    #[test]
    fn libinjection_in_query_is_medium_confidence() {
        let r = result(AttackType::Sqli, None, InputLocation::QueryString);
        assert_eq!(r.confidence(), AttackConfidence::Medium);
        assert_eq!(r.escalation_weight(), 1);
        assert!(r.should_record_violation());
    }

    #[test]
    fn structural_classes_are_high_confidence() {
        let r = result(
            AttackType::RequestSmuggling,
            None,
            InputLocation::Header("content-length".into()),
        );
        assert_eq!(r.confidence(), AttackConfidence::High);
    }

    #[test]
    fn location_class_is_bounded() {
        assert_eq!(InputLocation::Header("x-custom".into()).class(), "header");
        assert_eq!(InputLocation::Cookie("session".into()).class(), "cookie");
        assert_eq!(InputLocation::QueryString.class(), "query_string");
    }
}

#[cfg(test)]
mod anomaly_mode_tests {
    use super::*;

    fn parse(json: &str) -> AnomalyScoringConfig {
        serde_json::from_str(json).expect("anomaly scoring config parses")
    }

    #[test]
    fn default_is_telemetry_with_the_historical_threshold() {
        let config = AnomalyScoringConfig::default();
        assert_eq!(config.resolved_mode(), AnomalyMode::Telemetry);
        assert_eq!(config.threshold, 100);
        assert_eq!(
            AttackDetectionConfig::default()
                .anomaly_scoring
                .resolved_mode(),
            AnomalyMode::Telemetry
        );
    }

    #[test]
    fn anomaly_enabled_true_maps_to_telemetry() {
        let config = parse(r#"{"enabled": true}"#);
        assert_eq!(config.enabled, Some(true));
        assert_eq!(config.mode, None);
        assert_eq!(config.resolved_mode(), AnomalyMode::Telemetry);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn anomaly_enabled_false_maps_to_off() {
        let config = parse(r#"{"enabled": false}"#);
        assert_eq!(config.enabled, Some(false));
        assert_eq!(config.resolved_mode(), AnomalyMode::Off);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn explicit_mode_parses_and_wins_over_the_default() {
        for (raw, expected) in [
            (r#"{"mode": "off"}"#, AnomalyMode::Off),
            (r#"{"mode": "telemetry"}"#, AnomalyMode::Telemetry),
            (r#"{"mode": "enforce"}"#, AnomalyMode::Enforce),
        ] {
            let config = parse(raw);
            assert_eq!(config.resolved_mode(), expected, "{raw}");
            assert!(config.validate().is_ok(), "{raw}");
        }
    }

    #[test]
    fn set_both_enabled_and_mode_is_a_config_error() {
        let scoring = parse(r#"{"enabled": true, "mode": "off"}"#);
        assert!(scoring.validate().is_err());

        let whole: AttackDetectionConfig =
            serde_json::from_str(r#"{"anomaly_scoring": {"enabled": false, "mode": "telemetry"}}"#)
                .expect("attack detection config parses");
        assert!(whole.validate().is_err());
    }

    #[test]
    fn mode_gauge_values_are_stable() {
        assert_eq!(AnomalyMode::Off.gauge_value(), 0);
        assert_eq!(AnomalyMode::Telemetry.gauge_value(), 1);
        assert_eq!(AnomalyMode::Enforce.gauge_value(), 2);
        assert_eq!(AnomalyMode::Enforce.as_str(), "enforce");
    }
}
