//! Crawler identity verification by forward-confirmed reverse DNS.
//!
//! The bot stage is synchronous and runs on the request path, so it cannot
//! perform DNS itself. This module splits the concern in three:
//!
//! * [CrawlerVerifier] is the narrow trait the detector consults. One call is
//!   a cache read plus a non-blocking try_send into a bounded queue: it never
//!   blocks the caller and never resolves anything inline.
//! * [CachedCrawlerVerifier] owns that cache and queue. A single background
//!   consumer performs lookups on the blocking pool through a
//!   [CrawlerResolver] supplied by composition (src/waf/), which is the only
//!   place that knows about std::net name resolution.
//! * [CrawlerIdentity] is the three-valued answer. Unknown -- no answer yet,
//!   resolver failure, or a saturated queue -- always preserves the historical
//!   behaviour (allow). Only a definite Unverified triggers the configured
//!   action.
//!
//! A positive answer requires both halves of forward-confirmed reverse DNS: the
//! PTR name must end with a suffix published for the claimed crawler
//! (googlebot.com, search.msn.com, yandex.com, ...) **and** the forward
//! resolution of that name must contain the client address.
//!
//! rDNS is not authentication. An attacker who controls both the PTR and the
//! forward zone can still spoof; this raises the cost from one header to two
//! zones. That is why the default action for Unverified is a challenge and
//! never a block.
//!
//! Only crawlers with a published rDNS scheme are verified
//! ([CRAWLER_FAMILIES]). A UA that matched known_bots_allow but has no
//! verification recipe (link-preview fetchers, for example) answers Unknown
//! and keeps today's allow: this phase never invents a requirement the
//! crawler does not document.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use moka::sync::Cache;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::sync::Semaphore;

/// Default positive cache lifetime, in seconds, when nothing is configured.
pub const DEFAULT_POSITIVE_TTL_SECS: u64 = 3600;
/// Default negative/unknown cache lifetime, in seconds.
pub const DEFAULT_NEGATIVE_TTL_SECS: u64 = 600;
/// Default entry ceiling for the positive cache.
pub const DEFAULT_CACHE_CAPACITY: u64 = 10_000;
/// Default depth of the pending-lookup queue.
pub const DEFAULT_QUEUE_CAPACITY: usize = 1024;
/// Default number of concurrent resolver tasks.
pub const DEFAULT_CONCURRENCY: usize = 8;
/// Default per-lookup ceiling.
pub const DEFAULT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// The verifier's answer for one (address, user agent) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrawlerIdentity {
    /// Forward-confirmed reverse DNS matched the claimed crawler family.
    Verified(&'static str),
    /// The address definitively does not belong to the claimed crawler.
    Unverified,
    /// No answer: cold cache, queue saturation, or resolver failure.
    ///
    /// Always treated as "allow" so a DNS problem can never become a new block.
    Unknown,
}

impl CrawlerIdentity {
    /// Canonical family name for a verified identity ("googlebot", ...).
    pub fn verified_name(&self) -> Option<&'static str> {
        match self {
            Self::Verified(name) => Some(name),
            _ => None,
        }
    }

    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified(_))
    }
}

/// Narrow, non-blocking identity check consulted by the bot stage.
pub trait CrawlerVerifier: Send + Sync {
    /// Cache-only: never blocks and never performs name resolution.
    fn verify(&self, ip: IpAddr, ua: &str) -> CrawlerIdentity;
}

/// Fail-open verifier: every lookup is Unknown.
///
/// Used where no resolver is wired (no runtime, verification disabled by
/// configuration, or tests that only exercise the list machinery).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCrawlerVerifier;

impl NoCrawlerVerifier {
    pub fn new() -> Self {
        Self
    }
}

impl CrawlerVerifier for NoCrawlerVerifier {
    fn verify(&self, _ip: IpAddr, _ua: &str) -> CrawlerIdentity {
        CrawlerIdentity::Unknown
    }
}

/// One crawler family whose operator publishes a reverse-DNS scheme.
#[derive(Debug)]
pub struct CrawlerFamily {
    /// Canonical name reported by [CrawlerIdentity::Verified].
    pub name: &'static str,
    /// Case-insensitive substring that selects this family in a User-Agent.
    pub token: &'static str,
    /// PTR suffixes the family publishes. A name must end with one of these.
    pub suffixes: &'static [&'static str],
}

/// Crawler families with a documented forward-confirmed rDNS scheme.
///
/// A family absent from this table is never verified: known_bots_allow UAs
/// without a recipe resolve to Unknown (today's allow).
pub const CRAWLER_FAMILIES: &[CrawlerFamily] = &[
    CrawlerFamily {
        name: "googlebot",
        token: "googlebot",
        suffixes: &["googlebot.com", "google.com"],
    },
    CrawlerFamily {
        name: "bingbot",
        token: "bingbot",
        suffixes: &["search.msn.com"],
    },
    CrawlerFamily {
        name: "yandexbot",
        token: "yandex",
        suffixes: &["yandex.com", "yandex.ru", "yandex.net"],
    },
    CrawlerFamily {
        name: "duckduckbot",
        token: "duckduckbot",
        suffixes: &["duckduckgo.com"],
    },
    CrawlerFamily {
        name: "applebot",
        token: "applebot",
        suffixes: &["applebot.apple.com"],
    },
];

/// Select the crawler family a User-Agent claims, if any.
///
/// Allocation-free: the UA is scanned case-insensitively in place. The first
/// matching family in [CRAWLER_FAMILIES] wins; tokens are chosen to be mutually
/// exclusive.
pub fn family_for_ua(ua: &str) -> Option<&'static CrawlerFamily> {
    CRAWLER_FAMILIES
        .iter()
        .find(|family| contains_ignore_ascii_case(ua, family.token))
}

/// ASCII case-insensitive substring search.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// True when name ends with suffix on a label boundary.
///
/// notgoogle.com must not satisfy the google.com suffix.
fn ends_with_label_suffix(name: &str, suffix: &str) -> bool {
    if name == suffix {
        return true;
    }
    match name.strip_suffix(suffix) {
        Some(prefix) => prefix.ends_with('.'),
        None => false,
    }
}

/// The two halves of a reverse lookup, as returned by a resolver.
#[derive(Debug, Clone)]
pub struct ReverseRecord {
    /// PTR name reported for the address.
    pub ptr: String,
    /// Forward addresses the PTR name resolves to.
    pub forward: Vec<IpAddr>,
}

impl ReverseRecord {
    pub fn new(ptr: impl Into<String>, forward: Vec<IpAddr>) -> Self {
        Self {
            ptr: ptr.into(),
            forward,
        }
    }

    /// True when the PTR name is in this family's namespace **and** the
    /// forward resolution contains ip.
    pub fn confirms(&self, ip: IpAddr, family: &CrawlerFamily) -> bool {
        let name = self.ptr.trim_end_matches('.').to_ascii_lowercase();
        if !family
            .suffixes
            .iter()
            .any(|suffix| ends_with_label_suffix(&name, suffix))
        {
            return false;
        }
        self.forward.contains(&ip)
    }
}

/// Outcome of one blocking reverse lookup.
#[derive(Debug, Clone)]
pub enum ReverseLookup {
    /// PTR record exists (forward confirmation is checked per family later).
    Found(ReverseRecord),
    /// No PTR record: the address definitively has no published name.
    NotFound,
    /// Temporary resolver/transport failure: no answer, not a negative.
    Failed,
}

/// Blocking resolver seam implemented by composition (src/waf/).
///
/// Called only from the background consumer on tokio::task::spawn_blocking;
/// implementations may block on DNS.
pub trait CrawlerResolver: Send + Sync {
    fn resolve(&self, ip: IpAddr) -> ReverseLookup;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NegativeAnswer {
    Unverified,
    Unknown,
}

/// Tuning for [CachedCrawlerVerifier].
#[derive(Debug, Clone)]
pub struct CrawlerVerificationSettings {
    /// Lifetime of a confirmed PTR answer ([defaults.bot] crawler_cache_secs).
    pub positive_ttl: Duration,
    /// Lifetime of a negative or unknown answer
    /// ([defaults.bot] crawler_negative_cache_secs).
    pub negative_ttl: Duration,
    /// Entry ceiling for the PTR cache.
    pub cache_capacity: u64,
    /// Depth of the pending-lookup queue.
    pub queue_capacity: usize,
    /// Number of resolver tasks allowed to run at once.
    pub concurrency: usize,
    /// Per-lookup ceiling.
    pub lookup_timeout: Duration,
}

impl Default for CrawlerVerificationSettings {
    fn default() -> Self {
        Self {
            positive_ttl: Duration::from_secs(DEFAULT_POSITIVE_TTL_SECS),
            negative_ttl: Duration::from_secs(DEFAULT_NEGATIVE_TTL_SECS),
            cache_capacity: DEFAULT_CACHE_CAPACITY,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            concurrency: DEFAULT_CONCURRENCY,
            lookup_timeout: DEFAULT_LOOKUP_TIMEOUT,
        }
    }
}

impl CrawlerVerificationSettings {
    /// Settings with operator-configured lifetimes and otherwise defaults.
    pub fn from_secs(positive_secs: u64, negative_secs: u64) -> Self {
        Self {
            positive_ttl: Duration::from_secs(positive_secs),
            negative_ttl: Duration::from_secs(negative_secs),
            ..Self::default()
        }
    }

    fn positive_ttl(&self) -> Duration {
        self.positive_ttl.max(Duration::from_millis(1))
    }

    fn negative_ttl(&self) -> Duration {
        self.negative_ttl.max(Duration::from_millis(1))
    }
}

struct Inner {
    settings: CrawlerVerificationSettings,
    resolver: Arc<dyn CrawlerResolver>,
    /// Confirmed PTR answers; forward confirmation is evaluated per family.
    resolved: Cache<IpAddr, Arc<ReverseRecord>>,
    /// Definite negatives and "no answer" markers.
    unresolved: Cache<IpAddr, NegativeAnswer>,
    queue: mpsc::Sender<IpAddr>,
    receiver: Mutex<Option<mpsc::Receiver<IpAddr>>>,
    /// Deduplicates concurrent lookups for one address (single flight).
    in_flight: Mutex<HashSet<IpAddr>>,
    concurrency: Arc<Semaphore>,
    consumer_started: AtomicBool,
}

impl Inner {
    fn cache_hit(&self, ip: IpAddr, family: &'static CrawlerFamily) -> Option<CrawlerIdentity> {
        if let Some(record) = self.resolved.get(&ip) {
            if record.confirms(ip, family) {
                metrics::counter!("synvoid_waf_crawler_verification_total", "result" => "verified")
                    .increment(1);
                return Some(CrawlerIdentity::Verified(family.name));
            }
            // A confirm-failure is a negative answer, not a cached success.
            // Re-file it under the negative TTL and drop the positive entry,
            // so a crawler whose forward set temporarily omits this address is
            // challenged for minutes rather than for the whole positive
            // window. The cost is a bounded re-lookup for a multi-family IP.
            self.resolved.invalidate(&ip);
            self.unresolved.insert(ip, NegativeAnswer::Unverified);
            metrics::counter!(
                "synvoid_waf_crawler_verification_total",
                "result" => "unverified"
            )
            .increment(1);
            return Some(CrawlerIdentity::Unverified);
        }
        let answer = self.unresolved.get(&ip)?;
        Some(match answer {
            NegativeAnswer::Unverified => {
                metrics::counter!(
                    "synvoid_waf_crawler_verification_total",
                    "result" => "unverified"
                )
                .increment(1);
                CrawlerIdentity::Unverified
            }
            NegativeAnswer::Unknown => {
                metrics::counter!("synvoid_waf_crawler_verification_total", "result" => "unknown")
                    .increment(1);
                CrawlerIdentity::Unknown
            }
        })
    }

    fn verify(&self, ip: IpAddr, ua: &str) -> CrawlerIdentity {
        let Some(family) = family_for_ua(ua) else {
            // No published rDNS recipe for this claimed bot: never invent one.
            metrics::counter!(
                "synvoid_waf_crawler_verification_total",
                "result" => "not_applicable"
            )
            .increment(1);
            return CrawlerIdentity::Unknown;
        };
        if let Some(identity) = self.cache_hit(ip, family) {
            return identity;
        }

        metrics::counter!("synvoid_waf_crawler_cache_total", "result" => "miss").increment(1);
        self.request_lookup(ip);
        metrics::counter!("synvoid_waf_crawler_verification_total", "result" => "unknown")
            .increment(1);
        CrawlerIdentity::Unknown
    }

    /// Enqueue one lookup, never blocking and never duplicating an in-flight one.
    fn request_lookup(&self, ip: IpAddr) {
        if !self.in_flight.lock().insert(ip) {
            metrics::counter!("synvoid_waf_crawler_lookup_total", "result" => "in_flight")
                .increment(1);
            return;
        }

        if self.queue.try_send(ip).is_err() {
            // A saturated queue is load, not evidence: forget the in-flight
            // marker and remember the miss so a backed-up resolver is not
            // re-enqueued on every request. The answer stays Unknown.
            self.in_flight.lock().remove(&ip);
            self.unresolved.insert(ip, NegativeAnswer::Unknown);
            metrics::counter!("synvoid_waf_crawler_lookup_total", "result" => "queue_full")
                .increment(1);
        } else {
            metrics::counter!("synvoid_waf_crawler_lookup_total", "result" => "enqueued")
                .increment(1);
        }
        metrics::gauge!("synvoid_waf_crawler_lookup_queue_depth").set(self.queue_depth() as f64);
    }

    fn queue_depth(&self) -> usize {
        self.queue
            .max_capacity()
            .saturating_sub(self.queue.capacity())
    }

    fn record(&self, ip: IpAddr, outcome: ReverseLookup) {
        match outcome {
            ReverseLookup::Found(record) => {
                metrics::counter!("synvoid_waf_crawler_lookup_total", "result" => "resolved")
                    .increment(1);
                self.resolved.insert(ip, Arc::new(record));
            }
            ReverseLookup::NotFound => {
                metrics::counter!("synvoid_waf_crawler_lookup_total", "result" => "not_found")
                    .increment(1);
                self.unresolved.insert(ip, NegativeAnswer::Unverified);
            }
            ReverseLookup::Failed => {
                metrics::counter!("synvoid_waf_crawler_lookup_total", "result" => "failed")
                    .increment(1);
                self.unresolved.insert(ip, NegativeAnswer::Unknown);
            }
        }
    }

    /// Start the single background consumer, if a runtime is available.
    ///
    /// Idempotent. The consumer holds only a Weak handle, so dropping the
    /// verifier ends the loop instead of pinning a discarded generation alive
    /// across WAF reloads.
    fn start(inner: Arc<Inner>) -> bool {
        if inner.consumer_started.load(Ordering::Acquire) {
            return true;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let Some(mut receiver) = inner.receiver.lock().take() else {
            return false;
        };
        inner.consumer_started.store(true, Ordering::Release);

        let weak = Arc::downgrade(&inner);
        drop(inner);
        let task_handle = handle.clone();
        handle.spawn(async move {
            while let Some(ip) = receiver.recv().await {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let Ok(permit) = Arc::clone(&inner.concurrency).acquire_owned().await else {
                    break;
                };
                let task_inner = Arc::clone(&inner);
                drop(inner);
                let task_handle = task_handle.clone();
                task_handle.spawn(async move {
                    let _permit = permit;
                    let resolver = Arc::clone(&task_inner.resolver);
                    let timeout = task_inner.settings.lookup_timeout;
                    let outcome = match tokio::time::timeout(
                        timeout,
                        tokio::task::spawn_blocking(move || resolver.resolve(ip)),
                    )
                    .await
                    {
                        Ok(Ok(outcome)) => outcome,
                        // Join error or timeout: no answer, never a negative.
                        Ok(Err(_)) | Err(_) => ReverseLookup::Failed,
                    };
                    task_inner.record(ip, outcome);
                    task_inner.in_flight.lock().remove(&ip);
                });
            }
        });
        true
    }
}

/// Cache-backed [CrawlerVerifier] with a bounded background lookup queue.
pub struct CachedCrawlerVerifier {
    inner: Arc<Inner>,
}

impl CachedCrawlerVerifier {
    pub fn new(resolver: Arc<dyn CrawlerResolver>, settings: CrawlerVerificationSettings) -> Self {
        let (queue, receiver) = mpsc::channel(settings.queue_capacity.max(1));
        let concurrency = settings.concurrency.max(1);
        let inner = Inner {
            settings: settings.clone(),
            resolver,
            resolved: Cache::builder()
                .max_capacity(settings.cache_capacity.max(1))
                .time_to_live(settings.positive_ttl())
                .build(),
            unresolved: Cache::builder()
                .max_capacity(settings.cache_capacity.max(1))
                .time_to_live(settings.negative_ttl())
                .build(),
            queue,
            receiver: Mutex::new(Some(receiver)),
            in_flight: Mutex::new(HashSet::new()),
            concurrency: Arc::new(Semaphore::new(concurrency)),
            consumer_started: AtomicBool::new(false),
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Start the background consumer. Returns false when no Tokio runtime is
    /// available; [CrawlerVerifier::verify] retries lazily on the request path
    /// so a core built before the runtime still starts it.
    pub fn start_consumer(&self) -> bool {
        Inner::start(Arc::clone(&self.inner))
    }

    /// Pending lookups, for observability and tests.
    pub fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }

    pub fn settings(&self) -> &CrawlerVerificationSettings {
        &self.inner.settings
    }
}

impl CrawlerVerifier for CachedCrawlerVerifier {
    fn verify(&self, ip: IpAddr, ua: &str) -> CrawlerIdentity {
        if !self.inner.consumer_started.load(Ordering::Acquire) {
            Inner::start(Arc::clone(&self.inner));
        }
        self.inner.verify(ip, ua)
    }
}

impl std::fmt::Debug for CachedCrawlerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedCrawlerVerifier")
            .field("queue_depth", &self.queue_depth())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Instant;

    const GOOGLEBOT_UA: &str =
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";

    /// Resolver that never answers: the tests populate the cache directly.
    struct UnusedResolver;

    impl CrawlerResolver for UnusedResolver {
        fn resolve(&self, _ip: IpAddr) -> ReverseLookup {
            ReverseLookup::Failed
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(66, 249, 66, last))
    }

    fn verifier(settings: CrawlerVerificationSettings) -> CachedCrawlerVerifier {
        CachedCrawlerVerifier::new(Arc::new(UnusedResolver), settings)
    }

    #[test]
    fn family_selection_is_case_insensitive_and_specific() {
        assert_eq!(
            family_for_ua(GOOGLEBOT_UA).map(|family| family.name),
            Some("googlebot")
        );
        assert_eq!(
            family_for_ua(
                "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
            )
            .map(|family| family.name),
            Some("bingbot")
        );
        assert!(
            family_for_ua("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.0.0").is_none(),
            "a browser UA must not be attributed to a crawler family"
        );
        assert!(
            family_for_ua("facebookexternalhit/1.1").is_none(),
            "link-preview fetchers publish no rDNS scheme and stay unverified-by-omission"
        );
    }

    #[test]
    fn verification_requires_both_ptr_suffix_and_forward_confirmation() {
        let family = family_for_ua(GOOGLEBOT_UA).expect("googlebot family");

        let confirmed = ReverseRecord::new("crawl-66-249-66-1.googlebot.com.", vec![ip(1), ip(9)]);
        assert!(confirmed.confirms(ip(1), family));

        let wrong_address = ReverseRecord::new("crawl-66-249-66-1.googlebot.com", vec![ip(9)]);
        assert!(
            !wrong_address.confirms(ip(1), family),
            "the forward set must contain the client address"
        );

        let wrong_zone = ReverseRecord::new("crawl-66-249-66-1.notgooglebot.com", vec![ip(1)]);
        assert!(
            !wrong_zone.confirms(ip(1), family),
            "a suffix must match on a label boundary"
        );

        let other_family_zone = ReverseRecord::new("crawl-66-249-66-1.search.msn.com", vec![ip(1)]);
        assert!(
            !other_family_zone.confirms(ip(1), family),
            "bingbot's zone does not confirm a googlebot claim"
        );
    }

    #[test]
    fn crawler_cache_positive_and_negative_ttl() {
        let settings = CrawlerVerificationSettings {
            positive_ttl: Duration::from_millis(400),
            negative_ttl: Duration::from_millis(100),
            ..CrawlerVerificationSettings::default()
        };
        let verifier = verifier(settings);

        let confirmed = ip(1);
        let negative = ip(2);
        verifier.inner.record(
            confirmed,
            ReverseLookup::Found(ReverseRecord::new(
                "crawl-66-249-66-1.googlebot.com",
                vec![confirmed],
            )),
        );
        verifier.inner.record(negative, ReverseLookup::NotFound);

        assert_eq!(
            verifier.verify(confirmed, GOOGLEBOT_UA),
            CrawlerIdentity::Verified("googlebot")
        );
        assert_eq!(
            verifier.verify(negative, GOOGLEBOT_UA),
            CrawlerIdentity::Unverified,
            "a cached negative must not be re-resolved"
        );

        // Past the negative TTL but inside the positive one: only the negative
        // answer expires, and an expired entry becomes Unknown (enqueued).
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            verifier.verify(confirmed, GOOGLEBOT_UA),
            CrawlerIdentity::Verified("googlebot"),
            "the positive TTL is independent of the negative TTL"
        );
        assert_eq!(
            verifier.verify(negative, GOOGLEBOT_UA),
            CrawlerIdentity::Unknown,
            "the negative entry must expire after crawler_negative_cache_secs"
        );

        // Past the positive TTL as well.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            verifier.verify(confirmed, GOOGLEBOT_UA),
            CrawlerIdentity::Unknown,
            "the positive entry must expire after crawler_cache_secs"
        );
    }

    #[test]
    fn queue_full_returns_unknown_without_blocking() {
        let settings = CrawlerVerificationSettings {
            queue_capacity: 1,
            ..CrawlerVerificationSettings::default()
        };
        // No consumer is started (no Tokio runtime in a plain test), so the
        // queue fills and stays full.
        let verifier = verifier(settings);

        assert_eq!(
            verifier.verify(ip(1), GOOGLEBOT_UA),
            CrawlerIdentity::Unknown
        );
        assert_eq!(verifier.queue_depth(), 1, "the first lookup is queued");

        let started = Instant::now();
        for last in 2..40 {
            assert_eq!(
                verifier.verify(ip(last), GOOGLEBOT_UA),
                CrawlerIdentity::Unknown,
                "a full queue must answer Unknown, never block"
            );
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "queue saturation must not block the request path"
        );
        assert_eq!(verifier.queue_depth(), 1, "the queue stays bounded");
    }

    #[test]
    fn queued_lookups_are_single_flight_per_address() {
        let verifier = verifier(CrawlerVerificationSettings::default());
        // Same address twice: the second call must not enqueue a duplicate.
        assert_eq!(
            verifier.verify(ip(1), GOOGLEBOT_UA),
            CrawlerIdentity::Unknown
        );
        assert_eq!(
            verifier.verify(ip(1), GOOGLEBOT_UA),
            CrawlerIdentity::Unknown
        );
        assert_eq!(verifier.queue_depth(), 1, "one address, one pending lookup");
    }

    #[test]
    fn unknown_ua_is_not_attributed_to_a_family() {
        let verifier = verifier(CrawlerVerificationSettings::default());
        assert_eq!(
            verifier.verify(ip(1), "facebookexternalhit/1.1"),
            CrawlerIdentity::Unknown,
            "no rDNS recipe means Unknown (today's allow), never Unverified"
        );
        assert_eq!(verifier.queue_depth(), 0, "nothing is looked up");
    }
}
