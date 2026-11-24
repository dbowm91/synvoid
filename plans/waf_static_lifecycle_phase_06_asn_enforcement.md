# Lifecycle Phase 06: ASN Scraping Enforcement

Status: **PLANNED** (2026-11-24). No code changes.
Audit: finding **F4** (Medium) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: none.
Depends on: decision gate **D5** (recommendation: wire it). If D5 chooses
retirement, see §E; the phase still exists, with the opposite deliverable.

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

### E. If D5 chooses retirement

Remove `asn_scraping` from the config model, `AsnTracker` and its assembly,
the `WafCore` field, and the docs; add a startup warning that the removed
option is ignored (so an existing config fails loudly rather than silently
doing nothing); keep the guard test asserting the config surface is gone. The
retirement path must not leave a documented knob with no effect.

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
