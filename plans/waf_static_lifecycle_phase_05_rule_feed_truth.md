# Lifecycle Phase 05: Rule-Feed State Truthfulness

Status: **IMPLEMENTED (2026-11-25)**.
Audit: findings **F8**, **F9**, **F10** (Medium) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: none.
Depends on: nothing; no decision needed.

**Evidence (implemented 2026-11-25).** One transition owns the state.
`apply_pending()` (`src/waf/rule_feed.rs:667`) reads the pending generation
once, applies exactly that value, and writes `current_version` and
`last_update` from the same value (`:705-706`) before returning an
`AppliedGeneration { version, rule_count, applied_at, patterns }`; the callback
receives the version and patterns that were applied. The separate `apply_rules`
path that could diverge from what it recorded no longer exists — the auto-apply
path in `refresh()` routes through the same transition. As a second line of
defence `apply_pending` compares the pending version it read against the slot at
write time and returns `ApplyError::Superseded { expected, actual }` rather than
recording a version it did not apply.

`refresh()` returns `CheckOutcome::{ NoChange { current }, Fetched { version,
applied } }` (`:58`) instead of `Option<String>`, so the caller is told what was
fetched rather than what was installed: `Fetched` carries the fetched version and
whether it was applied, `NoChange` carries the installed version for context.
`last_check` is written at the top of `refresh()` (`:536`), so it advances on
every attempt including a failed fetch, and remains distinct from `last_update`,
which only moves on a successful apply. A `tokio::sync::Mutex<()>`
`refresh_guard` (`:361`, acquired `:535`) is held across fetch, record and
optional apply, and is acquired by both the periodic task and the admin
endpoint, so two refreshes cannot interleave their generations.

The status surface now reports `pending_version`, `last_error` and
`has_pending_update` alongside `current_version`/`last_apply`, and the check
response reports `updated`, `current_version`, `new_version` and `pending`, so
"nothing new" and "new but not applied" are distinguishable. `discard_pending()`
clears the slot and returns the version it dropped. The `utoipa::ToSchema`
derives on `RuleFeedStatusResponse`, `RuleFeedCheckResponse` and
`RuleFeedApplyResponse` were updated with the new fields in the same change.

Tests added in `src/waf/rule_feed.rs`, all passing (29 passed, 0 failed in the
module): `manual_apply_records_and_returns_applied_generation` (F8),
`check_no_change_reports_installed_version_without_update` (F9),
`check_reports_pending_version_when_auto_apply_is_disabled`,
`concurrent_refreshes_apply_each_serialized_generation` and
`apply_rejects_superseded_pending_generation` (F10),
`auto_apply_reports_applied_and_clears_pending`,
`applied_version_and_patterns_survive_manager_reconstruction` (persistence), and
`failed_fetch_records_error_without_mutating_active_generation`. They run through
an injectable in-memory fetch seam (`set_test_fetch`), so no port is bound and no
external network is touched.

**Defect found while implementing, fixed and recorded rather than absorbed.**
`is_newer_version` (`crates/synvoid-utils/src/ip_utils.rs:132`) split a version
on `.` and kept only segments that parsed as `u32`. For `"v2"` against `"v1"`
both sides therefore produced an *empty* vector, the comparison loop ran zero
times, and the function answered "not newer" for every `v`-prefixed pair. The
effect was the mirror of F9 and worse than it: a feed publishing `v`-prefixed
versions would never update at all, while `last_check` kept advancing and
`/health` looked healthy. Three of this phase's tests failed on exactly that
before the fix. `numeric_parts()` now strips a leading `v`/`V` from the first
segment; `src/waf/rule_feed.rs` is the only consumer. This is recorded as a new
finding for the Phase 08 closeout, and the `rule_feed_apply_guard.rs` guard
should assert the comparator as well as the apply transition.

A second defect, in the same seam: `fetch_rules` held a `parking_lot` read guard
across `.await` (`let Some(fetch) = self.test_fetch.read().clone()`), which makes
the future non-`Send` and broke both the spawned refresh task and the axum
`Handler` bound for `POST /rules/check` — a failure that appears only in the
`--lib` test build, not under `cargo check`. The clone is now bound to a local
before the await.

Measured 2026-11-25: `cargo test -p synvoid --profile ci --lib waf::rule_feed` →
29 passed; `cargo test -p synvoid --profile ci --lib waf::` → all passed;
`cargo check -p synvoid --profile ci --lib --tests` clean.

Limit, stated rather than claimed: `docs/API_REFERENCE.md` was **not** updated in
this phase, although the plan asked for it here. The response shapes are
described by the `utoipa` schemas above, and Phase 08 already owns
`docs/API_REFERENCE.md` for "rule-feed check/apply response shape", so the prose
documentation is deferred there rather than duplicated.

## The findings

The rule-feed manager applies rules, reports versions, and records refresh
progress in three different places that are not kept consistent.

**F8 — manual apply reports the wrong version.** `apply_rules` applies the
pending set and logs its version but never writes `current_version` or
`last_update` (`src/waf/rule_feed.rs:585-600`). The admin handler then reports
`get_current_version()` as the version just applied
(`src/admin/handlers/rule_feed.rs:152-163`), so after a manual apply the
response names the *previous* version (or an empty string). The auto-apply path
does set both (`rule_feed.rs:490-497`), which is why the asymmetry was not
noticed.

**F9 — check reports an update when there is none.** `check_for_updates`
discards the fetch result and returns the current version
(`rule_feed.rs:729-732`); the handler maps `Ok(Some(_))` to `updated: true`
(`handlers/rule_feed.rs:92-105`). With a version already installed and no newer
one published, the endpoint reports an update; with auto-apply disabled, it
reports the *current* version rather than the pending one.

**F10 — overlapping refreshes desynchronise rules from version.** A refresh
writes the shared `downloaded_rules` slot and then calls `apply_rules`, which
reads that same slot (`rule_feed.rs:490-497`, `:585-597`). Two concurrent
refreshes can interleave so that one applies the other's rules while recording
its own version, after which later refreshes skip the generation that was never
applied. The manager has no refresh-wide serialisation, and the admin endpoint
can start a refresh independently of the periodic task.

## Design

### A. One transition function owns the state

`apply_rules` becomes the only function that moves pending → applied, and it
does so under a single write critical section:

```rust
struct AppliedGeneration {
    version: String,
    rule_count: usize,
    applied_at: u64,
    patterns: Vec<IpcPattern>,
}

fn apply_pending(&self, site: Option<&str>) -> Result<AppliedGeneration, ApplyError>
```

It reads the pending generation once, applies exactly that value, then sets
`current_version` and `last_update` from the same value, persists them, and
returns the struct. The callback receives the same version and patterns it
applied (`rule_feed.rs:594-597`).

### B. Check returns what it found, not what is installed

Replace the `Option<String>` return with an explicit outcome:

```rust
enum CheckOutcome {
    NoChange { current: Option<String> },
    Fetched { version: String, applied: bool },
}
```

- `NoChange` when the fetch found no newer version (report `updated: false`,
  and include the current version for context);
- `Fetched` when a newer version was retrieved, with `applied` reflecting
  auto-apply. The handler reports `updated: true`, the fetched `new_version`,
  and `pending: !applied`.

`last_check` is updated on every attempt, including a failed one, and remains
distinct from `last_update`.

### C. Serialise refresh and apply

Add one `tokio::sync::Mutex<()>` refresh guard held across fetch + record +
(optional) apply, acquired by both the periodic task and the admin endpoint.
The lock is **not** the state locks; it prevents interleaving while the
existing `parking_lot` reads stay short and synchronous. As a second line of
defence, `apply_pending` refuses a pending generation that changed while it was
being applied (compare the version it read with the slot at write time) and
returns a typed `Superseded` error rather than recording a version it did not
apply.

### D. Health and admin truth

- `/health` (or the WAF status block) exposes `current_version`,
  `pending_version`, `last_check`, `last_update`, and the last error.
- The admin apply response names the version it applied, from
  `AppliedGeneration`.
- `discard_pending` clears the pending version and reports it.

## Test plan

1. **Manual apply**: install v1, fetch v2 with auto-apply off, call apply;
   response names v2, `last_update` advances, `current_version` is v2.
2. **No-op check**: current v1, feed serves v1; `check` returns
   `updated: false` (fails today).
3. **Pending check**: current v1, pending v2, auto-apply off; `check` reports
   `updated: true`, `new_version = v2`, `pending: true`.
4. **Concurrency**: with an injectable fetch delay, run two refreshes where v2
   lands first and v3 second; assert the finally applied patterns correspond to
   the recorded version, and that a superseded apply returns `Superseded`
   rather than recording v2 while v3 is active.
5. **Auto-apply**: `updated: true` and `pending: false`, current version moves.
6. **Persistence**: the recorded version survives a manager reconstruction and
   matches the applied patterns.
7. **Failure**: a fetch/parse failure leaves the active generation untouched and
   records the error without advancing `last_update`.

## Acceptance criteria

- An admin apply names the version it actually applied.
- A check with nothing new reports `updated: false`.
- Applied rules and the recorded version are always from the same generation,
  including under concurrent refreshes.
- Health distinguishes last check from last successful apply.

## Risks

- Holding a refresh mutex across a network fetch serialises refreshes; that is
  the intent, but the fetch must have its existing timeout so a stalled feed
  cannot block the admin endpoint indefinitely.
- Persisting on every apply adds a write; it is one small file per apply, not a
  per-request cost.
- Changing the check response shape is an admin API change; update
  `docs/API_REFERENCE.md` and the OpenAPI annotations in the same phase.

## Out of scope

- Rule feed signing/trust (already implemented; the review did not find a gap).
- Pattern compilation cost.
- Mesh distribution of WAF patterns.
