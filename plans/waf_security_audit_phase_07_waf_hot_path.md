# Security Audit Phase 07: WAF Hot Path Allocations and Contention

Status: **IMPLEMENTED (2026-12-01) — partial.** O2, O3, O4, O7 and the O10
user-agent allocation are landed; O1 (borrowed body) and O9 (detector-cache
reuse) are deferred with the reasons recorded below.
Audit: findings **O1**, **O2**, **O3**, **O4**, **O7**, **O9**, **O10** of
`plans/waf_security_multiservice_audit_followup_roadmap.md`. **O8** is Phase 09
and is not touched here.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_03_request_body_coverage.md`
(must land first: both rewrite `normalize_all`).
Depends on: 03.

**Evidence (implemented 2026-12-01, partial).**

- **O2 — headers are filtered before they are normalized.**
  `NormalizedInputs::normalize_all` now takes `&HeaderScanPolicy` and
  `strict_normalization` and drops a header whose class is
  `HeaderScanClass::Skip` before interning its name or normalizing its value
  (`crates/synvoid-waf/src/attack_detection/normalizer.rs`); the production
  call site passes the detector's own policy
  (`crates/synvoid-waf/src/attack_detection/mod.rs`, `check_request_sync`).
  Strict mode keeps every header because its flags are part of the strict
  contract. Pinned by `skipped_headers_are_not_normalized_in_default_mode`.
- **O3 — the fast path allocates no vectors.** `all_values` and
  `all_raw_values` are chained iterators over path, query, headers and body
  (`crates/synvoid-waf/src/attack_detection/normalizer.rs`); the order is the
  order the previous collectors produced. Pinned by
  `fast_path_iterators_yield_the_same_values_as_before`.
- **O4 — behavioral extraction no longer allocates per header.** Entropy is
  computed over the path and query slices with one 256-bin histogram instead of
  a `format!`-built URL, and header names are matched on
  `HeaderName::as_str()` (already lowercase-canonical) instead of
  `to_lowercase()`. Pinned by `behavioral_entropy_matches_the_concatenated_form`
  and `header_name_matching_is_case_insensitive_for_extension_headers`.
- **O7 — per-IP statistics are sharded.** `BehavioralEngine` keeps 64 shards
  (`hash(ip) & 63`), each a `Mutex` over a capacity-bounded cache, replacing
  the single `moka` + `RwLock` write per request; the read path
  (`get_avg_interval` / `get_timing_variance`) is unchanged, so the anomaly
  signal is identical. Pinned by `per_ip_stats_survive_shard_migration` and
  `distinct_shards_do_not_contend_on_one_lock`. Time-to-idle stays 1 h per
  entry (capacity, not TTI, is divided): dividing TTI would evict an IP's
  baseline after ~56 s idle and change the signal.
- **O10 (part) — the user-agent allocation is gone.** The automation check
  uses `ua_contains_ignore_ascii_case` (`src/waf/mod.rs`) instead of
  `ua.to_lowercase()` per allowed bot.

Deferred, with reasons:

- **O1 (borrowed body) is not done.** `NormalizedInputs` still carries
  `body: Option<NormalizedInput<'static>>`; removing the second copy needs the
  `'a` lifetime threaded through every `check_*_internal` and the tests that
  annotate `'static`, which is a mechanical but wide change and was deliberately
  kept out of a tree that four agents were editing. The plan's own fallback
  (own the lossy `String`) does not remove a copy without that lifetime, so it
  was not taken as a cheaper substitute.
- **O9 (detector cache reuse across reload) is not done.** The cache key still
  mixes in the config generation and `WafCore::rebuild` still clears the cache.
  A correct key must cover the *effective* global detector config including the
  rule-feed patterns, and the cache must be carried into the rebuilt core; that
  is a separate, self-contained change rather than a line edit, and shipping a
  key that misses a config field would serve stale detectors.
- **O10 (the `HeaderMap` clone for allowlisted crawlers) is not done.** Dropping
  it needs a skip list plumbed through `check_attack` into `normalize_all`; it
  costs one clone per allowlisted-crawler request, not per request.

Verification actually run: `cargo test --profile ci -p synvoid-waf --lib` at
275 passed after O4/O7, and `cargo test --profile ci -p synvoid-waf --lib
normalizer` at 19 passed after O2/O3. The benches and the
`benchmarks/multi_service` protocol in this plan were **not** run, because the
shared workspace was under concurrent compilation for the whole window; the
numbers are therefore unclaimed rather than approximated.

## The findings

**O1 — the body is copied twice per request.** `normalize_all`
(`normalizer.rs:899-955`) does `String::from_utf8_lossy(b).into_owned()`
(`:922`) and then, when normalization is a no-op, copies the whole body again
into `BufferPool::acquire(s.len())` (`:929-934`). A 1 MiB POST allocates and
touches 2 MiB before a detector sees a byte. The `'static` bound that forces
the copy is a leftover from the pre-Phase-50 JoinSet fanout: the detector path
is now synchronous and borrowed (`check_request_sync`).

**O2 — headers are normalized before they are skipped.** `normalize_all`
iterates every header (`:912-920`), interns each name into an `Arc<str>` and
normalizes its value. Detectors then call
`header_scan_policy.allows_payload_scan(name)` and skip most of them
(`attack_detection/mod.rs:685+`). The default policy classifies Host,
Accept*, Content-*, Connection and User-Agent as `Skip`.

**O3 — the fast path builds two vectors per request.**
`all_values` and `all_raw_values` (`normalizer.rs:851-883`) collect every
scanned value into a `Vec` just to iterate it once in `is_fast_path_safe`
(`attack_detection/mod.rs:235-247`).

**O4 — behavioral extraction allocates per header.**
`extract_features` (`behavioral.rs:105-121`) builds the URL with
`format!("{}?{}", path, qs)` only to compute its entropy, and lowercases every
header name with `name.to_lowercase()`. `HeaderName::as_str()` is already
lowercase-canonical.

**O7 — a write lock per request per IP.** `IpBehavioralStats` lives behind a
`moka` cache as `Arc<RwLock<...>>` (`behavioral.rs:64-97`) and takes a write
lock on every request. A single hot IP (NAT, load generator, scraper farm)
serializes the detector on that lock.

**O9 — the site detector cache is thrown away on reload.**
`WafCore::rebuild` clears `site_detector_cache` (`src/waf/mod.rs:727`), and
`policy_fingerprint` mixes in the config generation
(`site_attack_config.rs:178`), so every reload forces a rebuild of every site
variant on the first request that touches it — hundreds of patterns compiled
on the request path.

**O10 — bot-path copies.** `headers.clone()` for allowlisted crawlers
(`src/waf/mod.rs:954`) duplicates the whole map per crawler request, and
`ua.to_lowercase()` (`:1419`) allocates per allowed bot.

## Design

### A. Borrow the body when it is text (O1)

Change the representation so the sync path can borrow:

    pub struct NormalizedInputs<'a> {
        pub body: Option<NormalizedInput<'a>>,      // was 'static
        pub body_raw: Option<Cow<'a, str>>,         // was 'static
        ...
    }

Construction:

    let body_str: Option<&'a str> = body.and_then(|b| std::str::from_utf8(b).ok());
    let body_raw: Option<Cow<'a, str>> = match (body, body_str) {
        (Some(_), Some(s)) => Some(Cow::Borrowed(s)),
        (Some(b), None) => Some(Cow::Owned(String::from_utf8_lossy(b).into_owned())),
        (None, _) => None,
    };
    let body_norm = body_str.map(|s| normalizer.normalize(s));

When `normalize` returns `NormalizedData::Borrowed`, keep it — delete the
`BufferPool` copy for that arm. The pooled arm stays for the invalid-UTF-8 and
expanded-output cases, where ownership is required anyway.

The lifetime change is mechanical but touches every `check_*_internal`
signature and the tests that annotate `'static`. Land it as one commit with no
behaviour change; Phase 03 already made the raw pass correct, so the only
observable difference here is allocations.

### B. Filter headers before normalizing (O2)

`normalize_all` takes the policy (or a precomputed predicate) and keeps only
headers that can be payload-scanned:

- default: `HeaderScanClass::Url | UserValue | Credential | UserAgent` are
  kept; `Skip` is dropped. (Keep `Credential` and `UserAgent` even though
  `allows_payload_scan` is false for them: strict mode and the UA-attack
  decision read them.)
- with `strict_normalization`: keep every header, because the flags on
  non-scanned headers are part of the strict contract.

`is_fast_path_safe` then iterates the same filtered set. Justification: a
skipped header is never inspected by any detector, so including it in the
fast-path input can only produce a false "unsafe" that forces the slow path.
This is the one place where the optimization changes which values the
RegexSet sees, and it is behaviour-preserving by construction.

### C. No vectors in the fast path (O3)

    pub fn all_values(&self) -> impl Iterator<Item = &str> + '_ {
        self.path.as_ref().map(|p| p.as_str())
            .into_iter()
            .chain(self.query_string.as_ref().map(|q| q.as_str()))
            .chain(self.headers.iter().map(|(_, v)| v.as_str()))
            .chain(self.body.as_ref().map(|b| b.as_str()))
    }

Same shape for `all_raw_values`. Two allocations per request disappear.

### D. Behavioral extraction without allocation (O4)

- Replace the URL concat with `entropy_over(&[path, "/", qs])` or a two-slice
  variant of `calculate_string_entropy` that feeds one 256-bin histogram.
  The value is identical to the concatenated form (entropy is over bytes).
- Replace `name.to_lowercase().contains(...)` with
  `name.as_str().starts_with("x-forwarded")` and three equality/prefix checks
  on the canonical lowercase name. Add a test with a mixed-case extension
  header to pin that `http` lowercases custom names.

### E. Shard the per-IP statistics (O7)

Do not atomicize the Welford state. Shard the cache:

    stats: [Mutex<LruCache<IpAddr, IpBehavioralStats>>; 64]  // shard = hash(ip) & 63

One lock per request, contended only by IPs that collide in the same shard.
Keep total capacity 100k and TTI 1 h (divided by shard count). The read path
(`get_avg_interval` / `get_timing_variance`) computes from the per-IP struct
as today, so the anomaly signal is unchanged.

Sharding is chosen over atomics because the variance update is a
read-modify-write of two floats; a CAS loop would trade a lock for a retry
storm on the hot IP, which is the exact case this fixes.

### F. Keep the detector cache across reloads (O9)

Split the cache key from the generation:

    fn policy_content_hash(site: Option<&SiteAttackDetectionConfig>, feed_digest: u64) -> u64

- the digest covers the *effective* detector config, including the rule-feed
  patterns injected by `config_with_rule_feed_patterns` (so a feed change
  yields a new key and a rebuild);
- `config_generation` is removed from the key and stays a metric label only;
- `WafCore::rebuild` moves the previous `LruCache` into the new core instead
  of clearing it. Entries whose config changed simply miss and rebuild once;
  entries whose config is unchanged are reused.

Keep the capacity bound (`SITE_DETECTOR_CACHE_CAPACITY`) and the existing hit/
miss/rebuild counters; add a `carried_entries` gauge so the reuse is visible.

### G. Bot path (O10)

- Replace the `HeaderMap` clone with a `skip: &[HeaderName]` parameter on
  `normalize_all`; when the bot decision is `Allowed` for an allowlisted
  crawler, pass `[USER_AGENT]` so the header never enters the scan. No clone,
  no view type.
- Replace `ua.to_lowercase().contains("curl")` with an ASCII
  case-insensitive search (a four-byte `windows` scan with
  `eq_ignore_ascii_case`, or `memchr` if it is already a dependency).

## Measurement protocol

Run before and after on the same host, three runs each, and record the median
in `benchmarks/multi_service/results/2026-12-DD/` with the harness's own
metadata:

    cargo bench --bench bench_normalization
    cargo bench --bench bench_attack_detection
    python3 benchmarks/multi_service/driver.py \
      --process-profiles default \
      --workloads waf-small,waf-body,h1-keepalive --duration 15

Report: `normalize_all` with a 10 KiB JSON body (allocations and ns),
`waf-small` p50/p99, `waf-body` rps and CPU. Do not compare across hosts or
kernel versions.

## Tests

- `benign_text_body_is_borrowed_not_copied` — assert
  `matches!(body.normalized, NormalizedData::Borrowed(_))` for a valid UTF-8
  body with no escapes; the counting-allocator variant is optional.
- `encoded_body_still_uses_the_pooled_path` — behaviour unchanged.
- `skipped_headers_are_not_normalized_in_default_mode`.
- `strict_mode_still_normalizes_every_header`.
- `fast_path_iterators_yield_the_same_values_as_before` — property test.
- `behavioral_entropy_matches_the_concatenated_form`.
- `header_name_matching_is_case_insensitive_for_extension_headers`.
- `per_ip_stats_survive_shard_migration` — existing anomaly tests unchanged.
- `detector_cache_is_reused_across_a_reload_without_config_changes` and
  `rebuilds_when_the_rule_feed_changes`.
- `allowlisted_crawler_scan_skips_the_user_agent_header_without_cloning`.

## Exit criteria

- A 10 KiB benign JSON body produces no full-body allocation beyond the
  request buffer itself.
- `waf-small` p50 improves and `waf-body` does not regress; numbers recorded
  with host, SHA and profile.
- Detector verdicts are identical on the existing corpus (no new matches, no
  lost matches).
- Reload reuses site detectors when nothing changed (the gauge proves it).
- `cargo xtask verify` green.

## Risks and non-goals

- **Lifetime churn.** The `'a` change touches many signatures; keep it
  mechanical and land it alone. If it drags on, the fallback is to keep
  `'static` and only remove the second copy by taking ownership of the lossy
  `String` — a smaller win, still real.
- **Fast-path semantics.** B is the only optimization here that changes what
  the RegexSet sees; the test above pins the justification.
- **Non-goal: merged detector automaton.** Phase 09.
- **Non-goal: offloading detection to a CPU worker.** The pipeline shape stays.
