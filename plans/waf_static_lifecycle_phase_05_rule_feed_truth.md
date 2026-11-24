# Lifecycle Phase 05: Rule-Feed State Truthfulness

Status: **PLANNED** (2026-11-24). No code changes.
Audit: findings **F8**, **F9**, **F10** (Medium) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: none.
Depends on: nothing; no decision needed.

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
