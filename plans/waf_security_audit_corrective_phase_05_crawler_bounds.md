# Security Audit Corrective Phase 05: Crawler Verification Bounds and Address Normalization

Status: **IMPLEMENTED (2026-12-02)** — permit-bound resolver work, mapped-address normalization, and queue fail-open visibility implemented and tested.
Audit: findings **C6** (Medium) and **C9** (Low) of
`plans/waf_security_audit_followup_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_audit_followup_corrective_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_05_bot_identity.md` (implemented
2026-12-01, review corrective the same day). Label-boundary confirmation, the
negative cache and the PTR error taxonomy stand; the bounds and the address
model do not.
Depends on: nothing. Decision **D-C5 = A** (signed off 2026-12-02): hold the
permit for the whole resolve; no counter guard and no separate pool. Do not run
concurrently with Phase 02 (both edit `src/waf/`).

## The findings

### C6 — the concurrency bound does not bound work

The consumer dequeues an address, acquires a permit, and spawns a task that
holds the permit while awaiting `timeout(lookup_timeout, spawn_blocking(resolve))`
(`crates/synvoid-waf/src/crawler_verify.rs:441-472`). When the timeout elapses
the task returns `Failed`, ends, and drops the permit — but `spawn_blocking`
cannot be cancelled, so the resolver thread keeps running. The semaphore
therefore bounds *pending awaiters*, not outstanding DNS work.

Trigger: an attacker who controls the PTR for their own addresses and delays
answers past `lookup_timeout` (2 s), from many source addresses. Impact: eight
permits turn over every two seconds while blocking threads accumulate toward
Tokio's blocking-pool ceiling, and queued resolver closures grow without bound.
The request path still never blocks (queue plus `try_send`), so this is a
resource-exhaustion path, not a latency path.

### C9 — IPv4-mapped peers never verify

`is_public_address` (`src/waf/assembly.rs:337-356`) and
`ReverseRecord::confirms` (`crates/synvoid-waf/src/crawler_verify.rs:211-224`)
compare `IpAddr` values exactly. On a listener bound to `::`, an IPv4 peer
arrives as `::ffff:a.b.c.d`:

- a mapped private address passes the public gate, because no v6 predicate
  matches it, so an internal client triggers a DNS lookup it should skip;
- a genuine crawler's forward set contains the v4 address, never the mapped
  form, so `confirms` is false and the client is `Unverified` — challenged or
  blocked under `crawler_verification = challenge|block`.

`synvoid_core::net::is_restricted_ip` already unwraps
`to_ipv4_mapped()` (`crates/synvoid-core/src/net.rs:39`); this phase reuses
that treatment instead of keeping a divergent copy.

## Design

### A. Hold the permit for the whole resolve (D-C5 option A)

Await the blocking `JoinHandle` with the permit alive; remove the outer
`timeout` that releases the slot, or keep it only as a measurement
(`synvoid_waf_crawler_lookup_slow_total`) that does not end the task. The
resolver's own budget (`getnameinfo`, the OS `resolv.conf` timeout) is the
actual ceiling, and the queue gauge exposes a backlog. The invariant becomes
"at most `concurrency` outstanding resolves", which is what the plan
claimed.

**Not selected (2026-12-02):** a dedicated bounded DNS thread pool with its own
queue and shutdown (B), and an in-flight counter guard that keeps the outer
timeout (A′). Both cap threads without the stall residual, but both add
machinery the semaphore plus the OS resolver budget already provide; A is the
smallest change that makes the stated invariant true.

### B. Normalize the address once, at the boundary

Map `to_ipv4_mapped()` to its v4 form before the public-address test, before
the cache lookup and insert, and inside `confirms`. Both spellings then share
one cache entry and one verdict. Delegate the public/private decision to
`synvoid_core::net::is_restricted_ip` and keep only the documentation-range
exclusion on top, so the WAF does not own a second special-use-range table.

### C. Document the fail-open

A full queue records `Unknown` (allow) by design
(`crates/synvoid-waf/src/crawler_verify.rs:391-407`). Keep it, but name the
bound in `docs/BOT_PROTECTION.md` and add an alerting threshold on
`synvoid_waf_crawler_lookup_total{result="queue_full"}` so a saturated
resolver is visible rather than invisible.

## Tests

- `timed_out_lookup_still_holds_a_permit_until_the_resolver_returns` — a fake
  resolver blocks on a barrier; while it is blocked, no second lookup starts.
- `slow_resolver_never_exceeds_concurrency_outstanding` — count live closures.
- `ipv4_mapped_private_address_is_not_public`.
- `ipv4_mapped_crawler_confirms_against_a_v4_forward_set`.
- `mapped_and_unmapped_forms_share_one_cache_entry` — one lookup, two hits.
- `queue_full_records_unknown_and_increments_the_metric` — pins the documented
  fail-open.

## Exit criteria

- Outstanding resolver work never exceeds `concurrency`, including after slow
  answers.
- A dual-stack listener verifies a real crawler exactly as a v4 listener does.
- The fail-open bound is documented with the metric that shows it.

## Risks and non-goals

- Removing the hard timeout means a resolver that ignores the OS budget can
  stall the consumer; the request path is unaffected and the gauge shows the
  backlog. A dedicated pool (the unselected option B) is the answer if that is
  unacceptable.
- Not adding crawler families, changing the UA token table, or touching the
  positive/negative TTL policy.
- No new dependency; `libc` is already a root dependency.

## Evidence

- **Design A — the permit is held for the whole resolve (D-C5 = A).**
  `crates/synvoid-waf/src/crawler_verify.rs`: the consumer task takes
  `acquire_owned()` and moves the permit into the per-lookup task as
  `let _permit = permit;`, where it outlives the blocking call. The outer
  `tokio::time::timeout` survives only as a **measurement**: on expiry it
  increments `synvoid_waf_crawler_lookup_slow_total` and then `resolve.await`s
  the same `JoinHandle` instead of dropping it, so the permit is released only
  when the resolver closure actually returns. The invariant is now "at most
  `concurrency` outstanding resolves", and the OS resolver budget is the real
  ceiling.
- **Design B — one address model at the boundary (C9).** `normalize_ip` in
  `crates/synvoid-waf/src/crawler_verify.rs` unwraps `to_ipv4_mapped()` and is
  applied before the public-address gate, before the cache lookup and insert,
  and inside `ReverseRecord::confirms`, so `::ffff:a.b.c.d` and `a.b.c.d` share
  one cache entry and one verdict. `src/waf/assembly.rs::is_public_address`
  delegates the public/private decision to `synvoid_core::net::is_restricted_ip`
  (which already unwraps mapped addresses) and keeps only the
  documentation-range exclusion on top, so the WAF no longer owns a second
  special-use-range table.
- **Design C — the fail-open is documented and measured.** `docs/BOT_PROTECTION.md`
  states the concurrency invariant, that the 2-second threshold emits
  `synvoid_waf_crawler_lookup_slow_total` without cancelling the resolver or
  releasing its permit, that the pending queue is bounded (1024), and that a
  full queue leaves the result `Unknown` (allow). It names
  `synvoid_waf_crawler_lookup_total{result="queue_full"}` as the alerting
  signal with a sustained-5-minute-window rule. The queue policy itself is
  unchanged.
- **Tests.** `crates/synvoid-waf/src/crawler_verify.rs`:
  `timed_out_lookup_still_holds_a_permit_until_the_resolver_returns`,
  `slow_resolver_never_exceeds_concurrency_outstanding`,
  `ipv4_mapped_crawler_confirms_against_a_v4_forward_set`,
  `mapped_and_unmapped_forms_share_one_cache_entry`,
  `queue_full_records_unknown_and_increments_the_metric`.
  `src/waf/assembly.rs`: `ipv4_mapped_private_address_is_not_public`.
- **Verification.** `cargo test --profile ci -p synvoid-waf --lib
  crawler_verify::tests`: **11 passed; 0 failed**, including the two
  permit-bound tests and the mapped-address tests. `cargo check --profile ci -p
  synvoid --all-targets` clean. `cargo clippy --profile ci --all-targets -p
  synvoid-waf -- -D warnings` clean apart from the pre-existing
  `third-party/minify-html-compat` warnings.
- **Revert guard (executed 2026-12-02).** Replacing `let _permit = permit;`
  with `drop(permit);` before the blocking resolve makes
  `timed_out_lookup_still_holds_a_permit_until_the_resolver_returns` fail
  (panic at `crates/synvoid-waf/src/crawler_verify.rs:785`, `exit 101`); the
  file was restored byte-for-byte. The `to_ipv4_mapped()` revert was designed
  but not executed by the orchestrator; the mapped-address tests are covered by
  inspection and by the passing suite, not by an executed reversal.
- **Deviations / honesty note.** The worker that implemented this phase was
  terminated after the code landed and before it could report; the test results
  above were re-run by the orchestrator on the final tree, and the
  revert-guard matrix is recorded as it was observed, not as it was planned. A
  resolver that ignores the OS budget can now stall one of the eight slots — the
  documented risk of the selected option; the dedicated pool (unselected option
  B) remains the answer if that is unacceptable.
