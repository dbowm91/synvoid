# Lifecycle Phase 06: ASN Scraping Enforcement

Status: **IMPLEMENTED (2026-11-26)**.
Audit: finding **F4** (Medium) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: none.
Depends on: nothing. Decision **D5** (wire it) was signed off 2026-11-24; the
retirement branch is closed.

**Evidence (implemented 2026-11-26).** ASN thresholds now decide requests.
`WafCore::check_asn` is folded after `check_endpoint_block` and before
`check_honeypot` (`src/waf/mod.rs:827`), so a denied ASN reaches the existing
`interim_is_denied` check and skips attack inspection; the denial is a
`Drop` candidate with its own provenance. The plan's Design A assumed this was
a pure wiring change, but folding requires an `EnforcementCandidate`, and
`EnforcementSource` had no ASN variant: reusing `RateLimit` or `MeshDerived`
would have misattributed every ASN denial in
`synvoid_request_enforcement_source_total`. Two frozen contract codes were
therefore added — `EnforcementSource::AsnPolicy` (`asn_policy`) and
`EnforcementReason::AsnScrapingBlocked` (`asn_scraping_blocked`) — with the
frozen-code test extended and the adapter registry in
`architecture/enforcement_decision_contract.md` corrected to describe the
actual mapping (the previous row claimed a `BotPolicy`/`bot_blocked` mapping
that never existed).

`AsnTracker::check_request` now returns the domain result type instead of
`Option<WafDecision>`, separating a disabled tracker, a missing GeoIP provider,
an unresolvable IP, a whitelisted ASN, and a real denial — the tracker could
previously not distinguish "silently allowed" from "cannot resolve". "Cannot
enforce" is now observable three ways: the counter
`synvoid_waf_asn_lookup_failed_total{reason="no_provider"|"unknown_ip"}`, the
health field `waf.asn` (`disabled` / `no_geoip` / `active`, from
`WafCore::asn_enforcement_state`), and a startup warning from
`assemble_traffic_controls` when scraping is enabled with no provider. The
plan names the counter `waf_asn_lookup_failed_total`; the implemented name
carries the `synvoid_` prefix because every in-tree WAF metric does
(`synvoid_waf_site_detector_cache_size`), and the deviation is recorded here
rather than left implicit.

Tracker state is bounded by a scheduled sweep: `assemble_traffic_controls`
spawns a 60 s task holding only a `Weak<AsnTracker>`, so the loop exits at the
next tick after its generation is dropped by a reload or worker shutdown, and
each sweep runs in a panic-isolated child task following the rate limiter's
pattern. `run_cleanup` holds the eviction body and `cleanup_unique_ips` keeps
the production 60 s throttle, so the eviction test calls the unthrottled body
instead of sleeping. `synvoid_waf_asn_tracked_asns` reports the retained
window count. Reload reuse was added because `WafCore::rebuild` otherwise
rebuilt the tracker and silently wiped per-ASN windows and mesh whitelist
updates on every reload, which is the state loss D1 forbids:
`AsnScrapingConfig` gained `PartialEq`/`Eq`, and `rebuild` carries the previous
`Arc` when the policy is unchanged, otherwise builds fresh and logs that
window state was reset.

Lead-identified defect fixed in this phase: `violations_before_block` was dead
configuration — `check_request` returned `Drop` on the first breach despite a
default of 2, so the knob had no effect. Breaches below the configured count
now count and log without blocking, `0` means block on the first breach, and
the counter increments saturating.

Tests use a `#[cfg(test)]` `prime_asn_for_test` seam that seeds the tracker's
own LRU cache: the repository ships no GeoIP database fixture, so only the
database read is substituted and the decision path is the production one. The
GeoIP lookup stays synchronous deliberately — `GeoIpManager::get_asn_info` is
an in-memory maxminddb read behind an `RwLock` with the tracker's LRU cache in
front of it, so it performs no per-request file or network I/O and the Risks
section's `spawn_blocking` branch does not apply. The pipeline tests prove the
skip rather than assuming it: an allowed request must first increment the
attack-inspection probe, and only then is the denied request asserted not to
have entered attack inspection, so the assertion cannot pass vacuously.
`tools/synvoid-repo-guards/tests/asn_enforcement_guard.rs` guards the wiring
and its ordering — endpoint, then ASN, then honeypot — and is mutation-tested:
deleting the real call fails it with
`check_request_full is missing 'self.check_asn(ip)'`, and a comment or a
`cfg(test)` fixture cannot satisfy it. Because D5 was decided as "wire it",
this guard is deliberately not written to accept a retirement branch; a future
retirement must delete the guard and the configuration surface together.
Validation: `cargo test -p synvoid-core --profile ci --lib enforcement` 10
passed; `cargo test -p synvoid --profile ci --lib waf::` 143 passed;
`cargo test -p synvoid-repo-guards --profile ci --test asn_enforcement_guard`
4 passed; `cargo check -p synvoid --profile ci --lib --tests` clean;
`cargo fmt --all -- --check` clean.

## The finding

The ASN tracker is built from configuration and stored on the WAF, but no
request path consults it:

- `src/waf/assembly.rs:180-188` — `AsnTracker::new(config, geoip)` when
  `asn_scraping_config` is present;
- `src/waf/mod.rs:248` — stored as `pub asn_tracker: Option<Arc<AsnTracker>>`,
  assigned at `:422` from the traffic bundle;
- `src/waf/asn_tracker.rs:84-90` — `check_request` returns
  `Option<WafDecision>` and is the intended decision point;
- `src/waf/mod.rs:451-520` — `check_request_full` runs rate limits, endpoint
  policy, honeypot, bot, flood, and attack inspection; it never calls the
  tracker.

A configured ASN scraping threshold therefore enforces nothing. This is the
same class of defect the 2026-11-20 campaign corrected for honeypot responders
and YARA delivery: assembled, reported, unreachable.

## Design

### A. Wire the decision into the pipeline

Call it in the cheap-policy stage, before expensive attack inspection:

```rust
best = fold_outcome(best, self.check_asn(ip));
```

placed after `check_rate_limits` and `check_endpoint_block`, before
`check_honeypot`, so a denied ASN short-circuits the rest of the pipeline
through the existing `interim_is_denied` logic (`mod.rs:483-497`).
`check_asn` returns `None` when `asn_tracker` is absent or disabled, and
otherwise folds `check_request`'s decision through `fold_outcome` so it competes
with the other stages rather than overriding them.

### B. Make "cannot enforce" visible

`AsnTracker::check_request` returns `None` when `enabled == false` and when
`resolve_asn` finds no mapping (`asn_tracker.rs:85-90`). With `geoip = None`
that is a silent allow forever. Add:

- a counter `waf_asn_lookup_failed_total{reason="no_provider"|"unknown_ip"}`;
- a health field `waf.asn = "active" | "disabled" | "no_geoip"`, computed from
  whether the tracker exists, its config, and whether a GeoIP provider was
  supplied;
- a startup warning when `asn_scraping.enabled` is true and no provider is
  configured, naming the consequence (lookups cannot resolve, thresholds cannot
  fire).

### C. Bound the tracker's state

`AsnTracker` keeps per-ASN unique-IP sets and windows. The review found the
expiry routine is implemented but not scheduled from any production path. Add
a periodic cleanup task on the configured interval, matching the rate limiter's
pattern (`src/waf/ratelimit.rs:209-227`), owned by the WAF lifecycle so it stops
with the worker. Expose the tracked ASN count as a gauge.

### D. Tests

1. **Block**: tracker enabled with a threshold, a provider stub returning an
   ASN over the threshold, one request → `Block` (or the configured
   enforcement class), and the pipeline does not reach attack inspection.
2. **Whitelist**: the ASN is allowlisted → `Pass`, no counter increment.
3. **Disabled**: `enabled = false` → `Pass`, tracker not consulted.
4. **No provider**: enabled without GeoIP → `Pass`, `no_provider` counter
   increments, health reports `no_geoip` (this is the current silent case).
5. **Fold semantics**: an ASN `Drop` and an attack-detection `Block` on the same
   request produce the stronger class once, not two enforcements.
6. **Cleanup**: entries past the window are evicted by the scheduled task.
7. **Guard**: a repo guard that fails if `check_request_full` stops calling
   `check_asn` (mutation-tested).

### E. Decision history

D5 was signed off 2026-11-24 as **wire it**, so the retirement branch (remove
the config surface, warn on an ignored option) is closed and must not be
implemented. The Phase 08 guard asserts that the pipeline calls `check_asn`; if
a future change retires the feature, it must delete the config surface and the
guard together rather than leaving a documented knob with no effect.

## Acceptance criteria

- A configured threshold changes the decision for a request from that ASN.
- "Enabled but unenforceable" is reported by health and counted, never silent.
- Tracker state is bounded by the scheduled cleanup.
- Exactly one enforcement outcome is recorded per request.

## Risks

- `resolve_asn` may be a lookup against a local database; it must not block the
  async executor. If it is synchronous file/DB work, wrap it in
  `spawn_blocking` or pre-resolve into a cache.
- A misconfigured threshold can block legitimate traffic; the config remains
  opt-in and default-disabled, and health names the active policy.
- Folding a new stage changes short-circuit order; the existing "interim
  denied" test set must be extended, not replaced.

## Out of scope

- Changing GeoIP database provisioning.
- ASN-based rate limits (only the scraping threshold is in scope).
- Mesh distribution of ASN lists.
