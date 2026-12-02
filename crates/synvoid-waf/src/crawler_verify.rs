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

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ipv6) => ipv6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ipv6)),
        ipv4 => ipv4,
    }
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
        let ip = normalize_ip(ip);
        self.forward
            .iter()
            .any(|forward| normalize_ip(*forward) == ip)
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
    /// Slow-lookup threshold. Exceeding it records a metric but does not cancel
    /// the resolver or release its concurrency permit.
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
        // Normalize once before any cache, in-flight, or queue access.
        let ip = normalize_ip(ip);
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
        let ip = normalize_ip(ip);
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
                    let mut resolve = tokio::task::spawn_blocking(move || resolver.resolve(ip));
                    // This timeout is measurement only: dropping a JoinHandle
                    // does not stop spawn_blocking, so the permit must remain
                    // held until the resolver closure actually returns.
                    let joined = match tokio::time::timeout(timeout, &mut resolve).await {
                        Ok(joined) => joined,
                        Err(_) => {
                            metrics::counter!("synvoid_waf_crawler_lookup_slow_total").increment(1);
                            resolve.await
                        }
                    };
                    let outcome = match joined {
                        Ok(outcome) => outcome,
                        Err(_) => ReverseLookup::Failed,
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
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    type CounterStore = Arc<std::sync::Mutex<Vec<(String, Arc<std::sync::atomic::AtomicU64>)>>>;

    #[derive(Clone)]
    struct TestRecorder {
        counters: CounterStore,
    }

    impl TestRecorder {
        fn new() -> (Self, CounterStore) {
            let counters = Arc::new(std::sync::Mutex::new(Vec::new()));
            (
                Self {
                    counters: Arc::clone(&counters),
                },
                counters,
            )
        }
    }

    impl metrics::Recorder for TestRecorder {
        fn describe_counter(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }
        fn describe_gauge(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }
        fn describe_histogram(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }

        fn register_counter(
            &self,
            key: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            let labels = key
                .labels()
                .map(|label| format!("{}={}", label.key(), label.value()))
                .collect::<Vec<_>>()
                .join(",");
            let name = if labels.is_empty() {
                key.name().to_string()
            } else {
                format!("{}|{labels}", key.name())
            };
            let mut counters = self.counters.lock().expect("counter store lock");
            if let Some((_, counter)) = counters.iter().find(|(stored, _)| stored == &name) {
                return metrics::Counter::from_arc(Arc::clone(counter));
            }
            let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
            counters.push((name, Arc::clone(&counter)));
            metrics::Counter::from_arc(counter)
        }

        fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
            metrics::Gauge::noop()
        }

        fn register_histogram(
            &self,
            _: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    fn read_counter(counters: &CounterStore, name: &str) -> u64 {
        counters
            .lock()
            .expect("counter store lock")
            .iter()
            .find(|(stored, _)| stored == name)
            .map(|(_, counter)| counter.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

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

    struct GatedResolver {
        started: std::sync::mpsc::Sender<IpAddr>,
        gates: std::collections::HashMap<IpAddr, Arc<std::sync::Barrier>>,
        active: Arc<std::sync::atomic::AtomicUsize>,
        max_active: Arc<std::sync::atomic::AtomicUsize>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CrawlerResolver for GatedResolver {
        fn resolve(&self, ip: IpAddr) -> ReverseLookup {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(active, Ordering::SeqCst);
            self.calls.fetch_add(1, Ordering::SeqCst);
            let _ = self.started.send(ip);
            self.gates.get(&ip).expect("gate for every test IP").wait();
            self.active.fetch_sub(1, Ordering::SeqCst);
            ReverseLookup::NotFound
        }
    }

    type ResolverStartReceiver = Arc<std::sync::Mutex<std::sync::mpsc::Receiver<IpAddr>>>;
    type ResolverGates = std::collections::HashMap<IpAddr, Arc<std::sync::Barrier>>;

    fn gated_resolver(
        addresses: &[IpAddr],
    ) -> (Arc<GatedResolver>, ResolverStartReceiver, ResolverGates) {
        let (started, receiver) = std::sync::mpsc::channel();
        let gates: std::collections::HashMap<_, _> = addresses
            .iter()
            .copied()
            .map(|ip| (ip, Arc::new(std::sync::Barrier::new(2))))
            .collect();
        let resolver = Arc::new(GatedResolver {
            started,
            gates: gates.clone(),
            active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_active: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        (resolver, Arc::new(std::sync::Mutex::new(receiver)), gates)
    }

    async fn wait_for_resolver_start(
        receiver: Arc<std::sync::Mutex<std::sync::mpsc::Receiver<IpAddr>>>,
        timeout: Duration,
    ) -> Option<IpAddr> {
        tokio::task::spawn_blocking(move || {
            receiver
                .lock()
                .expect("receiver lock")
                .recv_timeout(timeout)
                .ok()
        })
        .await
        .expect("started-channel wait task")
    }

    async fn release_resolver(gate: Arc<std::sync::Barrier>) {
        tokio::task::spawn_blocking(move || gate.wait())
            .await
            .expect("resolver release task");
    }

    #[tokio::test]
    async fn timed_out_lookup_still_holds_a_permit_until_the_resolver_returns() {
        let first = ip(101);
        let second = ip(102);
        let (resolver, receiver, gates) = gated_resolver(&[first, second]);
        let settings = CrawlerVerificationSettings {
            concurrency: 1,
            queue_capacity: 2,
            lookup_timeout: Duration::from_millis(30),
            ..CrawlerVerificationSettings::default()
        };
        let verifier = CachedCrawlerVerifier::new(resolver, settings);
        assert!(verifier.start_consumer());
        assert_eq!(
            verifier.verify(first, GOOGLEBOT_UA),
            CrawlerIdentity::Unknown
        );
        assert_eq!(
            wait_for_resolver_start(Arc::clone(&receiver), Duration::from_secs(1)).await,
            Some(first)
        );
        assert_eq!(
            verifier.verify(second, GOOGLEBOT_UA),
            CrawlerIdentity::Unknown
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        let started_while_first_blocked =
            wait_for_resolver_start(Arc::clone(&receiver), Duration::from_millis(40)).await;

        // Always release blocking closures before asserting so this regression
        // test also exits cleanly when run against the reverted implementation.
        release_resolver(Arc::clone(&gates[&first])).await;
        let second_started = if started_while_first_blocked.is_some() {
            started_while_first_blocked
        } else {
            wait_for_resolver_start(Arc::clone(&receiver), Duration::from_secs(1)).await
        };
        if second_started == Some(second) {
            release_resolver(Arc::clone(&gates[&second])).await;
        }
        assert_eq!(
            started_while_first_blocked, None,
            "a slow resolver keeps the only permit; second lookup must not start before return"
        );
        assert_eq!(second_started, Some(second));
    }

    #[tokio::test]
    async fn slow_resolver_never_exceeds_concurrency_outstanding() {
        let addresses = [ip(111), ip(112), ip(113), ip(114)];
        let (resolver, receiver, gates) = gated_resolver(&addresses);
        let settings = CrawlerVerificationSettings {
            concurrency: 2,
            queue_capacity: addresses.len(),
            lookup_timeout: Duration::from_millis(20),
            ..CrawlerVerificationSettings::default()
        };
        let verifier =
            CachedCrawlerVerifier::new(Arc::clone(&resolver) as Arc<dyn CrawlerResolver>, settings);
        assert!(verifier.start_consumer());
        for address in addresses {
            assert_eq!(
                verifier.verify(address, GOOGLEBOT_UA),
                CrawlerIdentity::Unknown
            );
        }

        let mut started = Vec::new();
        for _ in 0..2 {
            started.push(
                wait_for_resolver_start(Arc::clone(&receiver), Duration::from_secs(1))
                    .await
                    .expect("first concurrency slots start"),
            );
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        loop {
            let Some(address) =
                wait_for_resolver_start(Arc::clone(&receiver), Duration::from_millis(40)).await
            else {
                break;
            };
            started.push(address);
        }
        let started_before_release = started.len();
        for address in started {
            release_resolver(Arc::clone(&gates[&address])).await;
        }
        for _ in started_before_release..addresses.len() {
            let address = wait_for_resolver_start(Arc::clone(&receiver), Duration::from_secs(1))
                .await
                .expect("queued lookup starts after a permit is returned");
            release_resolver(Arc::clone(&gates[&address])).await;
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while resolver.active.load(Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all resolver closures returned");
        assert_eq!(
            started_before_release, 2,
            "only concurrency slots may start while blocked"
        );
        assert_eq!(resolver.max_active.load(Ordering::SeqCst), 2);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), addresses.len());
    }

    #[test]
    fn ipv4_mapped_crawler_confirms_against_a_v4_forward_set() {
        let family = family_for_ua(GOOGLEBOT_UA).expect("googlebot family");
        let mapped: IpAddr = "::ffff:66.249.66.1".parse().expect("mapped v4 address");
        let record = ReverseRecord::new("crawl-66-249-66-1.googlebot.com", vec![ip(1)]);
        assert!(record.confirms(mapped, family));
    }

    struct CountingResolver {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CrawlerResolver for CountingResolver {
        fn resolve(&self, _ip: IpAddr) -> ReverseLookup {
            self.calls.fetch_add(1, Ordering::SeqCst);
            ReverseLookup::Found(ReverseRecord::new(
                "crawl-66-249-66-1.googlebot.com",
                vec![ip(1)],
            ))
        }
    }

    #[tokio::test]
    async fn mapped_and_unmapped_forms_share_one_cache_entry() {
        let mapped: IpAddr = "::ffff:66.249.66.1".parse().expect("mapped v4 address");
        let address = ip(1);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let resolver = Arc::new(CountingResolver {
            calls: Arc::clone(&calls),
        });
        let verifier = CachedCrawlerVerifier::new(resolver, CrawlerVerificationSettings::default());
        assert!(verifier.start_consumer());
        assert_eq!(
            verifier.verify(mapped, GOOGLEBOT_UA),
            CrawlerIdentity::Unknown
        );

        tokio::time::timeout(Duration::from_secs(1), async {
            while verifier.inner.resolved.get(&address).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("one mapped lookup populates the canonical v4 cache entry");

        assert_eq!(
            verifier.verify(address, GOOGLEBOT_UA),
            CrawlerIdentity::Verified("googlebot")
        );
        assert_eq!(
            verifier.verify(mapped, GOOGLEBOT_UA),
            CrawlerIdentity::Verified("googlebot")
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "both spellings share one lookup"
        );
        assert_eq!(
            verifier.queue_depth(),
            0,
            "two cache hits enqueue no more lookups"
        );
    }

    #[test]
    fn queue_full_records_unknown_and_increments_the_metric() {
        let verifier = CachedCrawlerVerifier::new(
            Arc::new(UnusedResolver),
            CrawlerVerificationSettings {
                queue_capacity: 1,
                ..CrawlerVerificationSettings::default()
            },
        );
        let (recorder, counters) = TestRecorder::new();
        let _recorder_guard = metrics::set_default_local_recorder(&recorder);
        verifier.inner.request_lookup(ip(1));

        assert_eq!(
            verifier.verify(ip(2), GOOGLEBOT_UA),
            CrawlerIdentity::Unknown
        );
        assert_eq!(
            verifier.inner.unresolved.get(&ip(2)),
            Some(NegativeAnswer::Unknown)
        );
        let queue_full_count = read_counter(
            &counters,
            "synvoid_waf_crawler_lookup_total|result=queue_full",
        );
        assert_eq!(
            queue_full_count, 1,
            "queue saturation increments the queue_full series"
        );
        assert_eq!(
            verifier.queue_depth(),
            1,
            "the original queued lookup is retained"
        );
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
