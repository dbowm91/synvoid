//! Per-IP request timing statistics and standalone behavioral features.
//!
//! The per-IP state is sharded instead of living in one cache behind one lock:
//! a request takes exactly one shard lock, so a hot IP (NAT egress, a load
//! generator, a scraper farm) serializes only against the IPs that hash into
//! the same shard rather than against every request the detector handles.

use moka::sync::Cache;
use parking_lot::Mutex;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Number of independent per-IP statistics shards.
///
/// A power of two so the shard index is a bit mask (`hash(ip) & 63`) and the
/// assignment is stable for the life of the process.
const STATS_SHARD_COUNT: usize = 64;

/// Aggregate capacity of the per-IP statistics maps.
const STATS_TOTAL_CAPACITY: u64 = 100_000;

/// Per-shard capacity. 64 shards x 1562 entries = 99,968 <= 100,000.
const STATS_SHARD_CAPACITY: u64 = STATS_TOTAL_CAPACITY / STATS_SHARD_COUNT as u64;

/// Idle timeout for a per-IP entry. Kept at the pre-sharding value: a shorter
/// (aggregate-divided) timeout would drop an IP's EWMA baseline sooner than
/// today and thereby change the anomaly signal.
const STATS_TIME_TO_IDLE: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct IpBehavioralStats {
    pub last_request_at: Instant,
    pub avg_interval_ms: f32,
    pub timing_variance_ms: f32,
    pub request_count: u64,
}

impl Default for IpBehavioralStats {
    fn default() -> Self {
        Self::new()
    }
}

impl IpBehavioralStats {
    pub fn new() -> Self {
        Self {
            last_request_at: Instant::now(),
            avg_interval_ms: 0.0,
            timing_variance_ms: 0.0,
            request_count: 1,
        }
    }

    pub fn record_request(&mut self) -> u32 {
        let now = Instant::now();
        let interval = now.duration_since(self.last_request_at).as_millis() as f32;
        self.last_request_at = now;
        self.request_count += 1;

        // EWMA alpha - weight for the new observation (e.g., 0.2 for ~5 samples window effect)
        let alpha = 0.2f32;

        if self.request_count == 2 {
            self.avg_interval_ms = interval;
            self.timing_variance_ms = 0.0;
        } else {
            let delta = interval - self.avg_interval_ms;
            self.avg_interval_ms += alpha * delta;
            // Online variance estimation (Welford-like with EWMA)
            self.timing_variance_ms =
                (1.0 - alpha) * (self.timing_variance_ms + alpha * delta * delta);
        }

        interval as u32
    }

    pub fn get_avg_interval(&self) -> u32 {
        self.avg_interval_ms as u32
    }

    pub fn get_timing_variance(&self) -> u32 {
        self.timing_variance_ms.sqrt() as u32
    }
}

/// One shard of the per-IP statistics.
struct StatsShard {
    /// Capacity- and idle-bounded per-IP map. Moka provides the LRU bound and
    /// the idle timeout; the enclosing shard `Mutex` provides exclusion, so the
    /// read-modify-write of the EWMA fields cannot interleave inside a shard.
    stats: Cache<IpAddr, IpBehavioralStats>,
}

impl StatsShard {
    fn new() -> Self {
        Self {
            stats: Cache::builder()
                .max_capacity(STATS_SHARD_CAPACITY)
                .time_to_idle(STATS_TIME_TO_IDLE)
                .build(),
        }
    }
}

pub struct BehavioralEngine {
    /// `STATS_SHARD_COUNT` independent maps. A request locks exactly one of
    /// them, so contention is limited to IPs that hash into the same shard.
    shards: [Mutex<StatsShard>; STATS_SHARD_COUNT],
}

impl Default for BehavioralEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl BehavioralEngine {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(StatsShard::new())),
        }
    }

    /// Shard index for `ip`.
    ///
    /// `DefaultHasher` uses fixed keys, so an IP maps to the same shard on
    /// every call (and in every process with the same build).
    #[inline]
    fn shard_index(ip: IpAddr) -> usize {
        let mut hasher = DefaultHasher::new();
        ip.hash(&mut hasher);
        (hasher.finish() as usize) & (STATS_SHARD_COUNT - 1)
    }

    /// Records one request for `ip` and returns
    /// `(inter_request_timing_ms, avg_interval_ms, timing_variance_ms)`.
    ///
    /// Exactly one shard lock is taken; the returned values are the same ones
    /// the previous single-cache implementation computed.
    fn record_ip_request(&self, ip: IpAddr) -> (u32, u32, u32) {
        let shard = self.shards[Self::shard_index(ip)].lock();
        let mut stats = shard.stats.get(&ip).unwrap_or_default();
        let interval = stats.record_request();
        let avg_interval = stats.get_avg_interval();
        let timing_variance = stats.get_timing_variance();
        // Re-insert while still holding the shard lock, so no concurrent
        // request for this shard can interleave with the update above.
        shard.stats.insert(ip, stats);
        (interval, avg_interval, timing_variance)
    }

    pub fn extract_features(
        &self,
        ip: IpAddr,
        path: &str,
        query_string: Option<&str>,
        headers: &http::HeaderMap,
        body: Option<&[u8]>,
    ) -> StandaloneRequestFeatures {
        let (inter_request_timing_ms, avg_interval_ms, timing_variance_ms) =
            self.record_ip_request(ip);

        // Entropy over `path?query` without materializing the concatenation.
        let url_entropy = match query_string {
            Some(qs) => calculate_entropy_over(&[path.as_bytes(), b"?", qs.as_bytes()]),
            None => calculate_entropy_over(&[path.as_bytes()]),
        };

        let mut suspicious_header_count: u8 = 0;
        for (name, _) in headers {
            // `HeaderName::as_str()` is already lowercase-canonical (custom
            // names are lowercased by `http`), so no per-header allocation.
            if is_suspicious_proxy_header(name.as_str()) {
                suspicious_header_count += 1;
            }
        }

        let body_len = body.map(|b| b.len()).unwrap_or(0);
        let header_len: usize = headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum();
        let body_to_header_ratio = if header_len > 0 {
            body_len as f32 / header_len as f32
        } else {
            0.0
        };

        StandaloneRequestFeatures {
            timing_variance_ms,
            inter_request_timing_ms,
            avg_interval_ms,
            suspicious_header_count,
            url_entropy,
            body_to_header_ratio,
            body_len: body_len as u64,
        }
    }
}

/// Header names that indicate a forwarded/proxied request.
///
/// The `http` crate stores header names lowercase, so this is the same set the
/// previous `name.to_lowercase().contains(..)` scan counted, minus the
/// per-header lowercase allocation: `x-forwarded*`, `x-real-ip`,
/// `x-proxyuser-ip`, and any name containing `via` (`via`, `x-via`, ...).
#[inline]
fn is_suspicious_proxy_header(name: &str) -> bool {
    // Every needle is at least 3 bytes ("via" is the shortest).
    if name.len() < 3 {
        return false;
    }
    name.starts_with("x-forwarded")
        || name.contains("x-real-ip")
        || name.contains("x-proxyuser-ip")
        || name.contains("via")
}

pub struct StandaloneRequestFeatures {
    pub timing_variance_ms: u32,
    pub inter_request_timing_ms: u32,
    pub avg_interval_ms: u32,
    pub suspicious_header_count: u8,
    pub url_entropy: f32,
    pub body_to_header_ratio: f32,
    pub body_len: u64,
}

pub fn calculate_string_entropy(s: &str) -> f32 {
    calculate_entropy_over(&[s.as_bytes()])
}

/// Shannon entropy, in bits per byte, of the concatenation of `parts`.
///
/// One 256-bin histogram is filled across all slices, so the result is
/// bit-identical to `calculate_string_entropy(&parts.concat())` while no
/// intermediate string is allocated.
fn calculate_entropy_over(parts: &[&[u8]]) -> f32 {
    let total: usize = parts.iter().map(|part| part.len()).sum();
    if total == 0 {
        return 0.0;
    }

    let mut freq = [0usize; 256];
    for &byte in parts.iter().flat_map(|part| part.iter()) {
        freq[byte as usize] += 1;
    }

    let len = total as f32;
    let entropy: f32 = freq
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f32 / len;
            -p * p.log2()
        })
        .sum();

    entropy
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::sync::Arc;

    /// The allocation-free entropy must reproduce the concatenated form
    /// exactly, including the `?` separator and the empty-query case.
    #[test]
    fn behavioral_entropy_matches_the_concatenated_form() {
        let cases: &[(&str, Option<&str>)] = &[
            ("/", None),
            ("/", Some("")),
            ("", None),
            ("", Some("")),
            ("/index.html", Some("a=1")),
            ("/api/v1/users", Some("id=42&name=bob")),
            ("/search", Some("q=%E4%B8%AD%E6%96%87&page=2")),
            ("/static/app.js", Some("v=3.1.4&cache=bust")),
            (
                "/very/long/path/with/repeated/characters",
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
            ("/p", Some("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")),
        ];

        for (path, query) in cases {
            let got = match query {
                Some(qs) => calculate_entropy_over(&[path.as_bytes(), b"?", qs.as_bytes()]),
                None => calculate_entropy_over(&[path.as_bytes()]),
            };
            let expected = match query {
                Some(qs) => calculate_string_entropy(&format!("{path}?{qs}")),
                None => calculate_string_entropy(path),
            };
            assert_eq!(
                got.to_bits(),
                expected.to_bits(),
                "entropy mismatch for path={path:?} query={query:?}"
            );
        }
    }

    /// `http` lowercases custom header names, so the detector can match
    /// `as_str()` directly instead of allocating a lowercased copy.
    #[test]
    fn header_name_matching_is_case_insensitive_for_extension_headers() {
        let custom = http::HeaderName::from_bytes(b"X-ProxyUser-IP").expect("valid token");
        assert_eq!(
            custom.as_str(),
            "x-proxyuser-ip",
            "http must canonicalize custom header names to lowercase"
        );

        for counted in [
            "x-forwarded",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-real-ip",
            "x-proxyuser-ip",
            "via",
            "x-via",
        ] {
            assert!(
                is_suspicious_proxy_header(counted),
                "{counted} must still be counted"
            );
        }
        for ignored in ["user-agent", "accept", "host", "content-type", "x"] {
            assert!(
                !is_suspicious_proxy_header(ignored),
                "{ignored} must not be counted"
            );
        }

        let mut headers = http::HeaderMap::new();
        let mut insert = |name: &'static str, value: &'static str| {
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).expect("valid token"),
                value.parse().expect("valid header value"),
            );
        };
        insert("X-Forwarded-For", "203.0.113.9");
        insert("X-Via-Corp", "1.1 edge");
        insert("X-ProxyUser-IP", "203.0.113.10");
        insert("X-Real-IP", "203.0.113.11");
        insert("User-Agent", "curl/8.5.0");

        let engine = BehavioralEngine::new();
        let features =
            engine.extract_features("198.51.100.7".parse().unwrap(), "/", None, &headers, None);
        assert_eq!(features.suspicious_header_count, 4);
    }

    /// State for an IP must land in one deterministic shard and keep
    /// accumulating there, so the anomaly thresholds behave as they did when a
    /// single cache held every IP.
    #[test]
    fn per_ip_stats_survive_shard_migration() {
        let engine = BehavioralEngine::new();
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let headers = http::HeaderMap::new();

        // The shard is `hash(ip) & (N - 1)`, stable for this IP.
        let shard = BehavioralEngine::shard_index(ip);
        assert_eq!(
            shard,
            BehavioralEngine::shard_index(ip),
            "shard assignment must be stable across calls"
        );
        let explicit = {
            let mut hasher = DefaultHasher::new();
            ip.hash(&mut hasher);
            (hasher.finish() as usize) & (STATS_SHARD_COUNT - 1)
        };
        assert_eq!(shard, explicit);
        assert!(shard < STATS_SHARD_COUNT);

        let mut last = None;
        for _ in 0..3 {
            last = Some(engine.extract_features(
                ip,
                "/login",
                Some("user=admin&next=%2Fdashboard"),
                &headers,
                Some(b"{\"a\":1}"),
            ));
        }
        let features = last.expect("features recorded");

        // The state accumulated in the shard instead of being recreated.
        let mut holders = Vec::new();
        for (index, shard_lock) in engine.shards.iter().enumerate() {
            let shard_lock = shard_lock.lock();
            if let Some(stats) = shard_lock.stats.get(&ip) {
                holders.push((index, stats));
            }
        }
        assert_eq!(holders.len(), 1, "the IP must live in exactly one shard");
        let (holder, stats) = &holders[0];
        assert_eq!(*holder, shard);
        assert_eq!(
            stats.request_count, 4,
            "1 constructor + 3 recorded requests"
        );

        // Thresholds the detector reads (mod.rs: entropy > 5.0, variance < 5).
        assert!(
            features.timing_variance_ms < 5,
            "back-to-back requests must keep the variance signal firing, got {}",
            features.timing_variance_ms
        );
        assert!(
            features.avg_interval_ms < 5_000,
            "average interval must stay in the observed range, got {}",
            features.avg_interval_ms
        );

        let high_entropy = engine.extract_features(
            ip,
            "/",
            Some("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~0123456789abcdefghijklmnopqrstuvwxyz"),
            &headers,
            None,
        );
        assert!(
            high_entropy.url_entropy > 5.0,
            "high-entropy URL must keep firing the entropy signal, got {}",
            high_entropy.url_entropy
        );
        assert_eq!(
            BehavioralEngine::shard_index(ip),
            shard,
            "the IP must not migrate between shards after recording"
        );
    }

    /// Holding one shard's lock must not block a request for an IP in another
    /// shard, while the same shard's IP still waits for it.
    #[test]
    fn distinct_shards_do_not_contend_on_one_lock() {
        let engine = Arc::new(BehavioralEngine::new());

        let mut pair = None;
        for last in 1..=STATS_SHARD_COUNT as u8 {
            let a: IpAddr = Ipv4Addr::new(203, 0, 113, last).into();
            let b: IpAddr = Ipv4Addr::new(198, 51, 100, last).into();
            if BehavioralEngine::shard_index(a) != BehavioralEngine::shard_index(b) {
                pair = Some((a, b));
                break;
            }
        }
        let (ip_a, ip_b) = pair.expect("two IPs in different shards must exist");
        let shard_a = BehavioralEngine::shard_index(ip_a);
        assert_ne!(shard_a, BehavioralEngine::shard_index(ip_b));

        let guard = engine.shards[shard_a].lock();

        let spawn_request = |ip: IpAddr, engine: Arc<BehavioralEngine>| {
            let (tx, rx) = mpsc::channel();
            let handle = std::thread::spawn(move || {
                let headers = http::HeaderMap::new();
                let features = engine.extract_features(ip, "/", None, &headers, None);
                let _ = tx.send(features.avg_interval_ms);
            });
            (handle, rx)
        };

        let (handle_b, rx_b) = spawn_request(ip_b, Arc::clone(&engine));
        assert!(
            rx_b.recv_timeout(Duration::from_secs(5)).is_ok(),
            "a request in another shard must not wait for the held shard lock"
        );
        handle_b.join().expect("shard b thread must not panic");

        let (handle_a, rx_a) = spawn_request(ip_a, Arc::clone(&engine));
        assert!(
            rx_a.recv_timeout(Duration::from_millis(50)).is_err(),
            "a request in the held shard must wait for its own lock"
        );
        drop(guard);
        assert!(
            rx_a.recv_timeout(Duration::from_secs(5)).is_ok(),
            "releasing the shard lock must let the request complete"
        );
        handle_a.join().expect("shard a thread must not panic");
    }
}
