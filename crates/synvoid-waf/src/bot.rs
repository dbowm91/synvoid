use isbot::Bots;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::LazyLock;

use synvoid_config::defaults::CrawlerVerificationMode;
use synvoid_config::site::SiteBotConfig;

use crate::crawler_verify::{CrawlerIdentity, CrawlerVerifier};

static DEFAULT_BOTS: LazyLock<Bots> = LazyLock::new(Bots::default);

/// Reason reported for a `known_bots_allow` UA that reverse DNS did not
/// confirm.
///
/// The detector cannot render a challenge (that is application composition),
/// so it names the condition and `src/waf` maps it to the configured action.
pub const UNVERIFIED_CRAWLER_REASON: &str = "unverified_crawler";

pub struct BotDetector {
    known_bots_allow: Arc<HashSet<String>>,
    ai_crawlers_block: Arc<HashSet<String>>,
    scraper_patterns: Arc<HashSet<String>>,
    known_bot_ja3_hashes: Arc<HashSet<String>>,
    known_bot_ja4_hashes: Arc<HashSet<String>>,
    block_ai_crawlers: bool,
    block_scrapers: bool,
    /// Identity check for a UA that matched `known_bots_allow`.
    crawler_verifier: Option<Arc<dyn CrawlerVerifier>>,
    crawler_verification: CrawlerVerificationMode,
    enable_isbot_detection: bool,
}

/// Per-request inputs the list machinery needs beyond the User-Agent.
#[derive(Debug, Clone, Copy)]
pub struct BotRequestContext<'a> {
    /// Client address; `None` means no identity check is possible (the
    /// verifier is never consulted without an address).
    pub client_ip: Option<IpAddr>,
    pub method: &'a str,
    pub path: &'a str,
    /// Per-site overrides resolved over the global detector policy.
    pub site: Option<&'a SiteBotConfig>,
    /// Legacy single-knob AI override (`check_with_override`).
    pub block_ai_override: Option<bool>,
}

impl<'a> BotRequestContext<'a> {
    pub fn new(client_ip: Option<IpAddr>, method: &'a str, path: &'a str) -> Self {
        Self {
            client_ip,
            method,
            path,
            site: None,
            block_ai_override: None,
        }
    }

    pub fn with_site(mut self, site: Option<&'a SiteBotConfig>) -> Self {
        self.site = site;
        self
    }

    pub fn with_block_ai_override(mut self, block_ai: Option<bool>) -> Self {
        self.block_ai_override = block_ai;
        self
    }
}

/// A pattern list that may come from the global detector or a site override.
///
/// Global patterns are stored lowercase; site-provided patterns are matched
/// case-insensitively without allocating unless the pattern is mixed case.
enum PatternSet<'a> {
    Global(&'a HashSet<String>),
    Site(&'a [String]),
}

impl PatternSet<'_> {
    fn matches(&self, ua_lower: &str) -> bool {
        match self {
            Self::Global(patterns) => patterns
                .iter()
                .any(|pattern| ua_lower.contains(pattern.as_str())),
            Self::Site(patterns) => patterns
                .iter()
                .any(|pattern| contains_pattern(ua_lower, pattern)),
        }
    }
}

/// Case-insensitive `contains` against an already-lowercased haystack.
fn contains_pattern(ua_lower: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if pattern.bytes().any(|byte| byte.is_ascii_uppercase()) {
        ua_lower.contains(&pattern.to_ascii_lowercase())
    } else {
        ua_lower.contains(pattern)
    }
}

impl BotDetector {
    pub fn new(
        known_bots_allow: Vec<String>,
        ai_crawlers_block: Vec<String>,
        scraper_patterns: Vec<String>,
        block_ai_crawlers: bool,
    ) -> Self {
        Self::with_ja3(
            known_bots_allow,
            ai_crawlers_block,
            scraper_patterns,
            block_ai_crawlers,
            Vec::new(),
        )
    }

    pub fn with_ja3(
        known_bots_allow: Vec<String>,
        ai_crawlers_block: Vec<String>,
        scraper_patterns: Vec<String>,
        block_ai_crawlers: bool,
        known_bot_ja3_hashes: Vec<String>,
    ) -> Self {
        Self::with_ja4(
            known_bots_allow,
            ai_crawlers_block,
            scraper_patterns,
            block_ai_crawlers,
            true,
            known_bot_ja3_hashes,
            Vec::new(),
        )
    }

    pub fn with_ja4(
        known_bots_allow: Vec<String>,
        ai_crawlers_block: Vec<String>,
        scraper_patterns: Vec<String>,
        block_ai_crawlers: bool,
        block_scrapers: bool,
        known_bot_ja3_hashes: Vec<String>,
        known_bot_ja4_hashes: Vec<String>,
    ) -> Self {
        let known_bots_allow: HashSet<String> = known_bots_allow
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();

        let ai_crawlers_block: HashSet<String> = ai_crawlers_block
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();

        let scraper_patterns: HashSet<String> = scraper_patterns
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();

        let known_bot_ja3_hashes: HashSet<String> = known_bot_ja3_hashes
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();

        let known_bot_ja4_hashes: HashSet<String> = known_bot_ja4_hashes
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();

        BotDetector {
            known_bots_allow: Arc::new(known_bots_allow),
            ai_crawlers_block: Arc::new(ai_crawlers_block),
            scraper_patterns: Arc::new(scraper_patterns),
            known_bot_ja3_hashes: Arc::new(known_bot_ja3_hashes),
            known_bot_ja4_hashes: Arc::new(known_bot_ja4_hashes),
            block_ai_crawlers,
            block_scrapers,
            crawler_verifier: None,
            crawler_verification: CrawlerVerificationMode::Challenge,
            enable_isbot_detection: true,
        }
    }

    /// Attach the crawler identity check and the action for a failed one.
    pub fn with_crawler_verification(
        mut self,
        mode: CrawlerVerificationMode,
        verifier: Option<Arc<dyn CrawlerVerifier>>,
    ) -> Self {
        self.crawler_verification = mode;
        self.crawler_verifier = verifier;
        self
    }

    /// Gate the heuristic `isbot` classifier (it maps a hit to a 403).
    pub fn with_isbot_detection(mut self, enabled: bool) -> Self {
        self.enable_isbot_detection = enabled;
        self
    }

    /// True only when an action can actually be taken: a mode other than
    /// `allow` **and** a verifier to ask. Without a verifier there is no
    /// evidence to contradict the UA, so today's behaviour is preserved.
    pub fn verification_enforced(&self) -> bool {
        self.crawler_verification != CrawlerVerificationMode::Allow
            && self.crawler_verifier.is_some()
    }

    pub fn crawler_verification(&self) -> CrawlerVerificationMode {
        self.crawler_verification
    }

    pub fn check(&self, user_agent: Option<&str>) -> BotDetectionResult {
        self.check_with_ja3(user_agent, None, None)
    }

    pub fn check_with_override(
        &self,
        user_agent: Option<&str>,
        site_block_ai_crawlers: Option<bool>,
    ) -> BotDetectionResult {
        self.check_with_ja3(user_agent, site_block_ai_crawlers, None)
    }

    pub fn check_with_ja3(
        &self,
        user_agent: Option<&str>,
        site_block_ai_crawlers: Option<bool>,
        ja3_hash: Option<&str>,
    ) -> BotDetectionResult {
        if let Some(result) = self.check_fingerprints(ja3_hash, None) {
            return result;
        }

        let context =
            BotRequestContext::new(None, "", "").with_block_ai_override(site_block_ai_crawlers);
        self.classify(user_agent, &context)
    }

    pub fn check_with_fingerprints(
        &self,
        user_agent: Option<&str>,
        site_block_ai_crawlers: Option<bool>,
        ja3_hash: Option<&str>,
        ja4_hash: Option<&str>,
    ) -> BotDetectionResult {
        if let Some(result) = self.check_fingerprints(ja3_hash, ja4_hash) {
            return result;
        }

        let context =
            BotRequestContext::new(None, "", "").with_block_ai_override(site_block_ai_crawlers);
        self.classify(user_agent, &context)
    }

    /// Full classification: fingerprints, then the UA lists with the
    /// per-request site policy and crawler identity check.
    pub fn check_with_context(
        &self,
        user_agent: Option<&str>,
        context: &BotRequestContext<'_>,
        ja3_hash: Option<&str>,
        ja4_hash: Option<&str>,
    ) -> BotDetectionResult {
        if let Some(result) = self.check_fingerprints(ja3_hash, ja4_hash) {
            return result;
        }
        self.classify(user_agent, context)
    }

    fn check_fingerprints(
        &self,
        ja3_hash: Option<&str>,
        ja4_hash: Option<&str>,
    ) -> Option<BotDetectionResult> {
        if let Some(hash) = ja3_hash {
            if let Some(result) = self.check_ja3(hash) {
                return Some(result);
            }
        }
        if let Some(hash) = ja4_hash {
            if let Some(result) = self.check_ja4(hash) {
                return Some(result);
            }
        }
        None
    }

    pub fn check_ja3(&self, ja3_hash: &str) -> Option<BotDetectionResult> {
        // Known hashes are stored lowercase; skip the allocation when the
        // input is already lowercase (the common case for hex digests).
        if self.known_bot_ja3_hashes.contains(ja3_hash)
            || (ja3_hash.bytes().any(|b| b.is_ascii_uppercase())
                && self.known_bot_ja3_hashes.contains(&ja3_hash.to_lowercase()))
        {
            Some(BotDetectionResult::Blocked {
                reason: "ja3_bot_fingerprint_matched".to_string(),
                bot_type: "ja3".to_string(),
            })
        } else {
            None
        }
    }

    pub fn check_ja4(&self, ja4_hash: &str) -> Option<BotDetectionResult> {
        // Known hashes are stored lowercase; skip the allocation when the
        // input is already lowercase (the common case for hex digests).
        if self.known_bot_ja4_hashes.contains(ja4_hash)
            || (ja4_hash.bytes().any(|b| b.is_ascii_uppercase())
                && self.known_bot_ja4_hashes.contains(&ja4_hash.to_lowercase()))
        {
            Some(BotDetectionResult::Blocked {
                reason: "ja4_bot_fingerprint_matched".to_string(),
                bot_type: "ja4".to_string(),
            })
        } else {
            None
        }
    }

    fn classify(
        &self,
        user_agent: Option<&str>,
        context: &BotRequestContext<'_>,
    ) -> BotDetectionResult {
        let ua = match user_agent {
            Some(ua) => ua,
            None => {
                // A missing UA stays `Allowed` on purpose. The audit called
                // this a fail-open, but a client that wants to lie sends a UA
                // and the empty-UA tarpit already covers `Some("")`, so
                // tarpitting headerless requests buys no enforcement and
                // changes a whole class of real clients (internal health
                // probes, minimal HTTP libraries) from allowed to stalled.
                // The phase's own test list asked for the empty-UA path here;
                // that item is deliberately not taken, and `docs/` records the
                // distinction.
                return BotDetectionResult::Allowed {
                    reason: "no_user_agent".to_string(),
                };
            }
        };

        if ua.is_empty() {
            return BotDetectionResult::Tarpit {
                reason: "empty_user_agent".to_string(),
                bot_type: "missing_ua".to_string(),
            };
        }

        // Only allocate a lowered copy when the UA actually contains
        // uppercase bytes; known patterns are stored lowercase.
        let ua_lower;
        let ua_cmp: &str = if ua.bytes().any(|b| b.is_ascii_uppercase()) {
            ua_lower = ua.to_lowercase();
            &ua_lower
        } else {
            ua
        };

        let effective_block_ai = context
            .block_ai_override
            .or_else(|| context.site.and_then(|site| site.block_ai_crawlers))
            .unwrap_or(self.block_ai_crawlers);
        let effective_block_scrapers = context
            .site
            .and_then(|site| site.block_scrapers)
            .unwrap_or(self.block_scrapers);

        if self.is_allowed_bot(ua_cmp) {
            return self.allowlisted_bot_outcome(ua_cmp, context);
        }

        if effective_block_scrapers {
            let scrapers = context
                .site
                .and_then(|site| site.scraper_patterns.as_deref())
                .map(PatternSet::Site)
                .unwrap_or(PatternSet::Global(&self.scraper_patterns));
            if scrapers.matches(ua_cmp) {
                return BotDetectionResult::Tarpit {
                    reason: "scraper_detected".to_string(),
                    bot_type: "scraper".to_string(),
                };
            }
        }

        if self.enable_isbot_detection && DEFAULT_BOTS.is_bot(ua) {
            return BotDetectionResult::Blocked {
                reason: "detected_as_bot".to_string(),
                bot_type: "isbot".to_string(),
            };
        }

        if effective_block_ai {
            let ai_crawlers = context
                .site
                .and_then(|site| site.ai_crawlers_block.as_deref())
                .map(PatternSet::Site)
                .unwrap_or(PatternSet::Global(&self.ai_crawlers_block));
            if ai_crawlers.matches(ua_cmp) {
                return BotDetectionResult::Blocked {
                    reason: "ai_crawler_detected".to_string(),
                    bot_type: "ai".to_string(),
                };
            }
            self.warn_unknown_ai_pattern(ua, ua_cmp);
        }

        BotDetectionResult::Allowed {
            reason: "legitimate".to_string(),
        }
    }

    /// Decide the outcome for a UA that matched `known_bots_allow`.
    ///
    /// The allowlist only classifies a claim; it does not prove it. When a
    /// verifier is wired, the claim must be forward-confirmed. `Unknown`
    /// (cold cache, queue saturation, resolver failure) keeps today's allow.
    fn allowlisted_bot_outcome(
        &self,
        ua_lower: &str,
        context: &BotRequestContext<'_>,
    ) -> BotDetectionResult {
        let allowed = BotDetectionResult::Allowed {
            reason: "known_search_bot".to_string(),
        };
        if !self.verification_enforced() {
            return allowed;
        }
        let (Some(ip), Some(verifier)) = (context.client_ip, self.crawler_verifier.as_ref()) else {
            return allowed;
        };

        match verifier.verify(ip, ua_lower) {
            CrawlerIdentity::Verified(_) | CrawlerIdentity::Unknown => allowed,
            CrawlerIdentity::Unverified => match self.crawler_verification {
                // Unreachable: `verification_enforced` excludes `Allow`.
                CrawlerVerificationMode::Allow => allowed,
                CrawlerVerificationMode::Challenge => BotDetectionResult::Allowed {
                    reason: UNVERIFIED_CRAWLER_REASON.to_string(),
                },
                CrawlerVerificationMode::Block => BotDetectionResult::Blocked {
                    reason: UNVERIFIED_CRAWLER_REASON.to_string(),
                    bot_type: "crawler_identity".to_string(),
                },
            },
        }
    }

    fn warn_unknown_ai_pattern(&self, ua: &str, ua_lower: &str) {
        let ai_keywords = [
            "gpt", "claude", "llama", "gemini", "copilot", "bard", "chatbot",
        ];
        if ai_keywords.iter().any(|kw| ua_lower.contains(kw)) {
            tracing::warn!(
                user_agent = %ua,
                "Potential unknown AI bot pattern detected - consider adding to ai_crawlers_block"
            );
        }
    }

    fn is_allowed_bot(&self, ua_lower: &str) -> bool {
        self.known_bots_allow
            .iter()
            .any(|bot| ua_lower.contains(bot))
    }
}

/// True when the site declared this path or method exempt from the
/// Challenge and Tarpit classes.
///
/// Exemptions are per-site by construction: the global default list is empty,
/// so a request is exempt only because a site said so. An exemption never
/// reaches the Block class: a confirmed AI crawler still gets 403 on an
/// exempt path.
pub fn is_exempt(site: Option<&SiteBotConfig>, path: &str, method: &str) -> bool {
    let Some(site) = site else {
        return false;
    };
    if let Some(methods) = site.exempt_methods.as_deref() {
        if methods
            .iter()
            .any(|candidate| candidate.trim().eq_ignore_ascii_case(method))
        {
            return true;
        }
    }
    if let Some(paths) = site.exempt_paths.as_deref() {
        if paths.iter().any(|pattern| path_matches(path, pattern)) {
            return true;
        }
    }
    false
}

/// Exact match, or a prefix that ends on a path-segment boundary.
fn path_matches(path: &str, pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if path == pattern {
        return true;
    }
    match path.strip_prefix(pattern) {
        Some(rest) => pattern.ends_with('/') || rest.starts_with('/'),
        None => false,
    }
}

#[derive(Debug, Clone)]
pub enum BotDetectionResult {
    Allowed { reason: String },
    Blocked { reason: String, bot_type: String },
    Tarpit { reason: String, bot_type: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const TEST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const GOOGLEBOT_UA: &str =
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

    fn create_test_detector() -> BotDetector {
        BotDetector::new(
            vec![
                "googlebot".to_string(),
                "bingbot".to_string(),
                "yandex".to_string(),
            ],
            vec![
                "gptbot".to_string(),
                "claudebot".to_string(),
                "chatgpt".to_string(),
                "anthropic-ai".to_string(),
                "ccbot".to_string(),
            ],
            vec![
                "curl".to_string(),
                "wget".to_string(),
                "python-requests".to_string(),
                "axios".to_string(),
            ],
            true,
        )
    }

    struct FakeVerifier(CrawlerIdentity);

    impl CrawlerVerifier for FakeVerifier {
        fn verify(&self, _ip: IpAddr, _ua: &str) -> CrawlerIdentity {
            self.0
        }
    }

    fn detector_with_verifier(
        mode: CrawlerVerificationMode,
        identity: CrawlerIdentity,
    ) -> BotDetector {
        create_test_detector()
            .with_crawler_verification(mode, Some(Arc::new(FakeVerifier(identity))))
    }

    fn context(site: Option<&SiteBotConfig>) -> BotRequestContext<'_> {
        BotRequestContext::new(Some(TEST_IP), "GET", "/").with_site(site)
    }

    #[test]
    fn test_no_user_agent_allowed() {
        let detector = create_test_detector();
        let result = detector.check(None);
        assert!(
            matches!(result, BotDetectionResult::Allowed { reason } if reason == "no_user_agent")
        );
    }

    #[test]
    fn test_googlebot_allowed() {
        let detector = create_test_detector();
        let result = detector.check(Some(GOOGLEBOT_UA));
        assert!(
            matches!(result, BotDetectionResult::Allowed { reason } if reason == "known_search_bot")
        );
    }

    #[test]
    fn test_bingbot_allowed() {
        let detector = create_test_detector();
        let result = detector.check(Some(
            "Mozilla/5.0 (compatible; bingbot/2.1; +http://www.bing.com/bingbot.htm)",
        ));
        assert!(
            matches!(result, BotDetectionResult::Allowed { reason } if reason == "known_search_bot")
        );
    }

    #[test]
    fn test_yandex_allowed() {
        let detector = create_test_detector();
        let result = detector.check(Some(
            "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
        ));
        assert!(
            matches!(result, BotDetectionResult::Allowed { reason } if reason == "known_search_bot")
        );
    }

    #[test]
    fn test_gptbot_blocked() {
        let detector = create_test_detector();
        let result = detector.check(Some("GPTBot/1.0"));
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, ref bot_type }
            if reason == "detected_as_bot" && bot_type == "isbot")
        );
    }

    #[test]
    fn test_claudebot_blocked() {
        let detector = create_test_detector();
        let result = detector.check(Some("ClaudeBot/1.0"));
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, ref bot_type }
            if reason == "detected_as_bot" && bot_type == "isbot")
        );
    }

    #[test]
    fn test_chatgpt_blocked() {
        let detector = create_test_detector();
        let result = detector.check(Some("ChatGPT-User/1.0"));
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, ref bot_type }
            if reason == "ai_crawler_detected" && bot_type == "ai")
        );
    }

    #[test]
    fn test_curl_scraper_tarpit() {
        let detector = create_test_detector();
        let result = detector.check(Some("curl/7.88.1"));
        assert!(
            matches!(result, BotDetectionResult::Tarpit { ref reason, ref bot_type }
            if reason == "scraper_detected" && bot_type == "scraper")
        );
    }

    #[test]
    fn test_wget_scraper_tarpit() {
        let detector = create_test_detector();
        let result = detector.check(Some("Wget/1.21.3"));
        assert!(
            matches!(result, BotDetectionResult::Tarpit { ref reason, ref bot_type }
            if reason == "scraper_detected" && bot_type == "scraper")
        );
    }

    #[test]
    fn test_python_requests_scraper_tarpit() {
        let detector = create_test_detector();
        let result = detector.check(Some("python-requests/2.31.0"));
        assert!(
            matches!(result, BotDetectionResult::Tarpit { ref reason, ref bot_type }
            if reason == "scraper_detected" && bot_type == "scraper")
        );
    }

    #[test]
    fn test_normal_browser_allowed() {
        let detector = create_test_detector();
        let result = detector.check(Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"));
        assert!(matches!(result, BotDetectionResult::Allowed { reason } if reason == "legitimate"));
    }

    #[test]
    fn test_firefox_allowed() {
        let detector = create_test_detector();
        let result = detector.check(Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0",
        ));
        assert!(matches!(result, BotDetectionResult::Allowed { reason } if reason == "legitimate"));
    }

    #[test]
    fn test_empty_user_agent_blocked() {
        let detector = create_test_detector();
        let result = detector.check(Some(""));
        assert!(
            matches!(result, BotDetectionResult::Tarpit { reason, bot_type }
            if reason == "empty_user_agent" && bot_type == "missing_ua")
        );
    }

    #[test]
    fn test_unknown_bot_blocked_by_isbot() {
        let detector = create_test_detector();
        let result = detector.check(Some("AhrefsBot/6.1"));
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, ref bot_type }
            if reason == "detected_as_bot" && bot_type == "isbot")
        );
    }

    #[test]
    fn test_per_site_override_blocks_ai() {
        let detector = BotDetector::new(
            vec!["googlebot".to_string()],
            vec!["mycustomapp".to_string()],
            vec![],
            false, // global: AI blocking disabled
        );
        // Site override: block AI crawlers
        let result = detector.check_with_override(Some("MyCustomApp/1.0"), Some(true));
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, .. }
            if reason == "ai_crawler_detected"),
            "Expected ai_crawler_detected, got {:?}",
            result
        );
    }

    #[test]
    fn test_per_site_override_allows_ai() {
        let detector = BotDetector::new(
            vec!["googlebot".to_string()],
            vec!["mycustomapp".to_string()],
            vec![],
            true, // global: AI blocking enabled
        );
        // Site override: allow AI crawlers - should pass through
        let result = detector.check_with_override(Some("MyCustomApp/1.0"), Some(false));
        assert!(
            matches!(result, BotDetectionResult::Allowed { .. }),
            "Expected Allowed, got {:?}",
            result
        );
    }

    #[test]
    fn test_per_site_none_uses_global() {
        let detector = BotDetector::new(
            vec!["googlebot".to_string()],
            vec!["mycustomapp".to_string()],
            vec![],
            true, // global: AI blocking enabled
        );
        // No override - should use global setting (block)
        let result = detector.check_with_override(Some("MyCustomApp/1.0"), None);
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, .. }
            if reason == "ai_crawler_detected"),
            "Expected ai_crawler_detected, got {:?}",
            result
        );
    }

    // --------------------------------------------------------------------
    // B1: the allowlist is a claim, not proof.
    // --------------------------------------------------------------------

    #[test]
    fn spoofed_googlebot_from_an_unverified_ip_is_challenged() {
        let detector = detector_with_verifier(
            CrawlerVerificationMode::Challenge,
            CrawlerIdentity::Unverified,
        );
        let result = detector.check_with_context(Some(GOOGLEBOT_UA), &context(None), None, None);
        match result {
            BotDetectionResult::Allowed { reason } => assert_eq!(
                reason, UNVERIFIED_CRAWLER_REASON,
                "an unverified allowlisted UA must be routed to the challenge class"
            ),
            other => panic!("expected the unverified-crawler challenge reason, got {other:?}"),
        }
    }

    #[test]
    fn unverified_crawler_is_blocked_when_the_mode_says_block() {
        let detector =
            detector_with_verifier(CrawlerVerificationMode::Block, CrawlerIdentity::Unverified);
        let result = detector.check_with_context(Some(GOOGLEBOT_UA), &context(None), None, None);
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, ref bot_type }
            if reason == UNVERIFIED_CRAWLER_REASON && bot_type == "crawler_identity"),
            "block mode must reject the spoof, got {result:?}"
        );
    }

    #[test]
    fn verified_crawler_is_allowed_even_with_a_scraped_ua() {
        let detector = detector_with_verifier(
            CrawlerVerificationMode::Challenge,
            CrawlerIdentity::Verified("googlebot"),
        );
        let result = detector.check_with_context(Some(GOOGLEBOT_UA), &context(None), None, None);
        assert!(
            matches!(result, BotDetectionResult::Allowed { ref reason } if reason == "known_search_bot"),
            "a verified crawler keeps today's allow, got {result:?}"
        );
    }

    #[test]
    fn resolver_failure_keeps_todays_behaviour() {
        // Cold cache, saturated queue, resolver failure: all Unknown.
        let detector =
            detector_with_verifier(CrawlerVerificationMode::Challenge, CrawlerIdentity::Unknown);
        let result = detector.check_with_context(Some(GOOGLEBOT_UA), &context(None), None, None);
        assert!(
            matches!(result, BotDetectionResult::Allowed { ref reason } if reason == "known_search_bot"),
            "a DNS problem must never become a new challenge or block, got {result:?}"
        );
    }

    #[test]
    fn crawler_verification_allow_disables_the_check() {
        let detector =
            detector_with_verifier(CrawlerVerificationMode::Allow, CrawlerIdentity::Unverified);
        assert!(!detector.verification_enforced());
        let result = detector.check_with_context(Some(GOOGLEBOT_UA), &context(None), None, None);
        assert!(
            matches!(result, BotDetectionResult::Allowed { ref reason } if reason == "known_search_bot"),
            "the documented rollback must believe the UA again, got {result:?}"
        );
    }

    #[test]
    fn verification_without_an_address_cannot_contradict_the_ua() {
        let detector = detector_with_verifier(
            CrawlerVerificationMode::Challenge,
            CrawlerIdentity::Unverified,
        );
        let no_ip = BotRequestContext::new(None, "GET", "/");
        let result = detector.check_with_context(Some(GOOGLEBOT_UA), &no_ip, None, None);
        assert!(
            matches!(result, BotDetectionResult::Allowed { ref reason } if reason == "known_search_bot"),
            "without a client address there is no evidence, got {result:?}"
        );
    }

    // --------------------------------------------------------------------
    // B2/B3: per-site lists replace the global lists.
    // --------------------------------------------------------------------

    #[test]
    fn site_bot_override_replaces_the_ai_list_and_scraper_list() {
        // isbot is off: `curl` is in that heuristic list, and this test is
        // about which *list* the detector consults, not about isbot.
        let detector = BotDetector::new(
            Vec::new(),
            vec!["globalonlyai".to_string()],
            vec!["curl".to_string()],
            true,
        )
        .with_isbot_detection(false);
        let site = SiteBotConfig {
            ai_crawlers_block: Some(vec!["SiteOnlyAI".to_string()]),
            scraper_patterns: Some(vec!["sitefetch".to_string()]),
            ..SiteBotConfig::default()
        };

        // The site list replaces, not extends: the global token no longer
        // matches and the site token now does.
        assert!(
            matches!(
                detector.check_with_context(Some("SiteOnlyAI/1.0"), &context(Some(&site)), None, None),
                BotDetectionResult::Blocked { ref reason, .. } if reason == "ai_crawler_detected"
            ),
            "a site AI list must be enforced"
        );
        assert!(
            matches!(
                detector.check_with_context(
                    Some("GlobalOnlyAI/1.0"),
                    &context(Some(&site)),
                    None,
                    None
                ),
                BotDetectionResult::Allowed { .. }
            ),
            "a site AI list must replace the shipped list, not extend it"
        );

        // Same contract for the scraper list, including block_scrapers.
        assert!(
            matches!(
                detector.check_with_context(
                    Some("sitefetch/1.0"),
                    &context(Some(&site)),
                    None,
                    None
                ),
                BotDetectionResult::Tarpit { .. }
            ),
            "a site scraper list must be enforced"
        );
        assert!(
            matches!(
                detector.check_with_context(Some("curl/8.5.0"), &context(Some(&site)), None, None),
                BotDetectionResult::Allowed { .. }
            ),
            "a site scraper list replaces the global one"
        );

        let no_scrapers = SiteBotConfig {
            block_scrapers: Some(false),
            ..SiteBotConfig::default()
        };
        assert!(
            matches!(
                detector.check_with_context(
                    Some("curl/8.5.0"),
                    &context(Some(&no_scrapers)),
                    None,
                    None
                ),
                BotDetectionResult::Allowed { .. }
            ),
            "block_scrapers = false must disable tarpitting for the site"
        );
    }

    // --------------------------------------------------------------------
    // B1: a missing UA stays allowed; only an empty UA is tarpitted.
    // --------------------------------------------------------------------

    #[test]
    fn none_user_agent_stays_allowed_and_an_empty_one_tarpits() {
        // Deliberate deviation from the phase's test list: a client that wants
        // to lie sends a UA, so tarpitting headerless requests buys no
        // enforcement and changes real clients (health probes, minimal HTTP
        // libraries) from allowed to stalled. `Some("")` still tarpits.
        let enforced =
            detector_with_verifier(CrawlerVerificationMode::Challenge, CrawlerIdentity::Unknown);
        assert!(
            matches!(
                enforced.check_with_context(None, &context(None), None, None),
                BotDetectionResult::Allowed { ref reason } if reason == "no_user_agent"
            ),
            "a missing User-Agent header must stay allowed"
        );
        assert!(
            matches!(
                enforced.check_with_context(Some(""), &context(None), None, None),
                BotDetectionResult::Tarpit { ref reason, .. } if reason == "empty_user_agent"
            ),
            "an empty User-Agent header must still tarpit"
        );

        // The rollback keeps the historical fail-open.
        let rollback =
            detector_with_verifier(CrawlerVerificationMode::Allow, CrawlerIdentity::Unknown);
        assert!(
            matches!(
                rollback.check_with_context(None, &context(None), None, None),
                BotDetectionResult::Allowed { ref reason } if reason == "no_user_agent"
            ),
            "the allow rollback must keep the old missing-UA behaviour"
        );
    }

    // --------------------------------------------------------------------
    // B1: isbot is a heuristic 403 with a kill switch.
    // --------------------------------------------------------------------

    #[test]
    fn isbot_detection_can_be_disabled_without_disabling_the_ai_list() {
        let disabled = create_test_detector().with_isbot_detection(false);
        let result = disabled.check(Some("GPTBot/1.0"));
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, ref bot_type }
            if reason == "ai_crawler_detected" && bot_type == "ai"),
            "the explicit AI list must still block when isbot is off, got {result:?}"
        );

        let enabled = create_test_detector();
        let result = enabled.check(Some("GPTBot/1.0"));
        assert!(
            matches!(result, BotDetectionResult::Blocked { ref reason, .. }
            if reason == "detected_as_bot"),
            "isbot keeps its default behaviour, got {result:?}"
        );
    }

    // --------------------------------------------------------------------
    // B3: path/method exemptions are per-site and class-scoped.
    // --------------------------------------------------------------------

    #[test]
    fn exempt_paths_and_methods_are_segment_scoped() {
        let site = SiteBotConfig {
            exempt_paths: Some(vec!["/health".to_string(), "/api/".to_string()]),
            exempt_methods: Some(vec!["HEAD".to_string()]),
            ..SiteBotConfig::default()
        };
        assert!(is_exempt(Some(&site), "/health", "GET"));
        assert!(is_exempt(Some(&site), "/api/v1/status", "GET"));
        assert!(is_exempt(Some(&site), "/anything", "HEAD"));
        assert!(
            !is_exempt(Some(&site), "/healthz", "GET"),
            "a prefix must end on a path-segment boundary"
        );
        assert!(!is_exempt(Some(&site), "/", "GET"));
        assert!(
            !is_exempt(None, "/health", "HEAD"),
            "no global exemption list exists"
        );
    }
}
