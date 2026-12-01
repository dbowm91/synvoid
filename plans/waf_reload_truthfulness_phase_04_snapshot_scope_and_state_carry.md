# Reload Phase 04: Snapshot Scope and the State the Swap Promised to Carry

Status: **IMPLEMENTED (2026-11-30)**.
Audit: findings **R4** and **R5** (Medium) of
`plans/waf_reload_truthfulness_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_reload_truthfulness_corrective_roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_phase_01_waf_policy_reload.md`
(the swap itself is correct; this phase finishes its snapshot and carry
claims).
Depends on: Phase 01. Decision **D-R4** was signed off 2026-11-30: option A,
per-request H1 refresh, is implemented and binding. The carry rule below is
implemented as the plan's default.

**Evidence (implemented 2026-11-30).** `EggserveH1Service` gained an optional
`waf_refresh` closure (`with_waf_refresh`) and resolves `ctx.waf` per request by
cloning the context and replacing only the WAF (`src/http/eggserve_h1.rs`);
both production constructors install it
(`src/http/server/accept_loop.rs`, `src/tls/server.rs`). `NeutralServiceContext`
now has a manual `Clone` impl: the derive required `W: Clone, D: Clone`, which
`WafCore` and the drain state cannot satisfy, so the per-request refresh could
not have compiled with the derive. `WafCore::rebuild` adopts the previous
core's live theme `ArcSwap` (`ErrorPageManager::adopt_theme_handle`) and carries
live challenge state into the freshly assembled manager via
`ChallengeManager::carry_state_from` (attempts copied, honeypot shared). The
challenge machinery itself is not rebuilt from the reloaded policy: the
startup assembly is the single source for it. **Amended 2026-12-01** — the
first implementation rebuilt PoW/CSS from the reloaded policy, which diverged
from startup (the assembly hardcodes the machinery off) and silently enabled
challenges on the first reload with no config edit. `[defaults.pow_challenge]`
and `[defaults.css_challenge]` edits are now named in `restart_required`.
`traffic_shaper` and `connection_limiter` remain deliberately uncarried (policy
shaped; counters reset). Evidence:
`cargo test -p synvoid --lib --profile ci waf::reload_tests` — pass, including
`reload_preserves_the_live_theme_handle` and
`reload_preserves_challenge_attempts_without_changing_the_machinery` (attempts
survive; enablement and difficulty stay what startup assembled);
`cargo test -p synvoid --test eggserve_h1_runtime_corrective --profile ci` — 12
passed, including the same-keep-alive-connection refresh test and the
no-refresh-closure test; `cargo test -p synvoid-repo-guards --test
h1_snapshot_guard` — 1 passed (both production `EggserveH1Service::new` sites
are followed by `.with_waf_refresh(`, and `WafCore::rebuild` contains
`adopt_theme_handle(` and `carry_state_from(`).

## The findings

**R4 — HTTP/1.1 pins a generation for the connection's lifetime.** The plain
accept loop loads the snapshot before spawning the connection task
(`src/http/server/accept_loop.rs:117-122`) and builds one
`EggserveH1Service` from it (`:214`). The TLS/H1 lane does the same
(`src/tls/server.rs:611-616`, service construction at `:640`). The service
holds `ctx: NeutralServiceContext<W, D>` for the connection and passes
`&self.ctx` to every request (`src/http/eggserve_h1.rs:719-745,816`). Only the
TLS/H2 path loads per request (`src/tls/server.rs:841`).

Consequently a keep-alive HTTP/1.1 connection established before a reload keeps
enforcing the previous endpoint policy, rate limit and WAF config for as long
as it stays open, while `/health` advertises the new generation. The phase plan
says the TLS lane loads "once per request" (`phase_01:181-184`) and the
closeout repeats it (`:17`); the code comment at `src/tls/server.rs:614` says
"for this connection's eggserve requests", so the implementer knew. Either the
claim or the behaviour has to change.

**R5 — two of the plan's carries are missing.** `WafCore::rebuild`
(`src/waf/mod.rs:556-640`) carries `auth_manager`, the trackers, `ip_feed`,
`threat_level`, `request_services`, `flood_protector`, `asn_tracker` and
`trust_token_key`, but not `challenge_manager` or `error_page_manager`, both
explicitly listed in the plan's carry set (`phase_01:77-80`). The consequences
are concrete:

- `ChallengeManager` holds `attempts: RwLock<HashMap<IpAddr,
  ChallengeAttempt>>` and a `HoneypotTracker`
  (`crates/synvoid-challenge/src/manager.rs:17-30`). A reload resets both, so
  an IP that had accumulated attempts (or triggered honeypot tracking) gets a
  fresh allowance and in-flight challenge state is lost.
- The admin captures `error_page_theme` once at startup
  (`src/server/listener_tasks.rs:175-176`) from
  `ErrorPageManager::theme_handle()` (`src/waf/endpoints.rs:22-32`). A rebuild
  creates a new `Arc<ArcSwap<ThemeConfig>>`, so after any reload
  `PUT /theme` (`src/admin/handlers/theme.rs:312`) writes to an orphan and the
  served block pages stop following admin theme edits, while a theme set before
  the reload is reverted to `[defaults.theme]`.

## Design

### A. Per-request snapshot without touching the context type

Do not add `WafHandle` to `NeutralServiceContext`: the context is generic over
`W: Waf`, and a handle resolves to `Arc<WafCore>`, which cannot be produced for
the test stubs. Instead give the H1 service an optional refresh closure:

```rust
pub struct EggserveH1Service<W, D> {
    ctx: NeutralServiceContext<W, D>,
    waf_refresh: Option<Arc<dyn Fn() -> Arc<W> + Send + Sync>>,
    // ...
}

impl<W: Waf, D> EggserveH1Service<W, D> {
    pub fn with_waf_refresh(
        mut self,
        refresh: Arc<dyn Fn() -> Arc<W> + Send + Sync>,
    ) -> Self { self.waf_refresh = Some(refresh); self }
}
```

In the per-request path, replace the direct `&self.ctx` use (line 816) with:

```rust
let mut ctx = self.ctx.clone();          // NeutralServiceContext: Clone
if let Some(refresh) = &self.waf_refresh {
    ctx.waf = refresh();
}
```

`NeutralServiceContext` is already `#[derive(Clone)]`
(`src/http/service_core.rs:30-31`); the clone is Arc moves, no policy copy.
The service is constructed once per connection, but the WAF is resolved per
request.

Wire both production sites:

```rust
let refresh = Arc::new({
    let handle = waf.clone();
    move || handle.load()
});
EggserveH1Service::new(ctx, ...).with_waf_refresh(refresh)
```

At the call sites `W` is inferred as `WafCore`, so `handle.load()` matches
`Arc<W>` without a conversion. Tests construct the service through `new` with
no refresh and keep the existing stub snapshot; none of the six
`tests/eggserve_*` files need to change, which is why this shape is chosen over
the handle-in-context variant the previous campaign rejected.

TLS/H2 is unchanged: it already loads per request (`src/tls/server.rs:841`).
H3 is out of scope (it does not use this service).

### B. Carry the error-page theme handle

Change `WafCore::rebuild` so the new core shares the previous manager's live
theme handle instead of allocating a new one. Add to `ErrorPageManager`:

```rust
/// Adopt an existing live theme handle (used by the reload swap).
pub(crate) fn adopt_theme_handle(&mut self, handle: Arc<ArcSwap<ThemeConfig>>) {
    self.theme = handle;
}
```

and in `rebuild`, after `new_with_rate_limiter`:

```rust
rebuilt
    .error_page_manager
    .adopt_theme_handle(Arc::clone(&previous.error_page_manager.theme_handle()));
```

Result: the admin's startup handle, the serving core, and every later
generation share one `ArcSwap`. `PUT /theme` keeps working across reloads, and
a runtime theme survives them. `[defaults.error_pages]` (the static page set)
still comes from the new policy; only the live theme value is carried.
`[defaults.theme]` edits are startup-only for a running process; the admin
`PUT /theme` is the runtime path. Record that rule in the docs rather than
adding a config-versus-runtime comparison to the manager.

### C. Carry challenge state without freezing config

**Amended 2026-12-01:** the implementation keeps the startup assembly as the
single source for the challenge config and carries live state onto it
(`ChallengeManager::carry_state_from`); rebuilding the machinery from the
reloaded partial projection silently enabled challenges that startup had left
off. The paragraph below is the original design, kept for the record.

Add a constructor in `crates/synvoid-challenge/src/manager.rs`:

```rust
/// Build a manager from `config`, carrying per-IP attempt and honeypot state
/// from `previous`. PoW/CSS managers are rebuilt from `config`, so difficulty
/// and policy changes still apply.
pub fn with_carried_state(config: ChallengeConfig, previous: &ChallengeManager) -> Self
```

Move (or clone when a lock cannot be moved) `attempts` and `honeypot`; rebuild
`pow`, `mesh_pow`, `css` from `config`. Keep `ChallengeManager::new` for
startup. In `rebuild`, call `ChallengeManager::with_carried_state(config, &previous.challenge_manager)`
instead of letting `new_with_rate_limiter` construct a fresh one — either by
passing the carried manager into `new_with_rate_limiter`, or by overwriting the
field after construction. Prefer the explicit constructor argument so the
compiler shows the carry rather than an assignment that a later edit can drop.

`traffic_shaper` and `connection_limiter` are deliberately **not** carried:
both are policy-shaped (`GlobalTrafficShaper` config, `max_connections`), and
carrying them would ignore config changes. Their counters reset on reload;
record that in the phase evidence and the closeout addendum, not as a silent
property.

## Rejected alternative: connection-scoped by design

The alternative was to keep the per-connection snapshot, correct
`phase_01:181-184`, closeout `:17` and the comment at `src/tls/server.rs:614`
to "one generation per connection for H1", and add a test pinning the
behaviour. It costs nothing to build and avoids a per-request atomic load and
context clone, but it was rejected because it makes a block's effect depend on
which protocol the client chose: a client holding an HTTP/1.1 keep-alive
connection keeps the pre-reload policy for the life of that connection, while
the same client on H2 is blocked immediately. For a WAF whose
incident-response action is "block, then reload", that is not a defensible
limit. The decision is recorded here so
a later reader does not re-open it as an oversight.

## Tests

- `h1_request_refreshes_the_waf_snapshot`: build the service with a refresh
  closure that returns stub `Arc<W>` values in sequence; drive two requests on
  one service; assert the second observed the second value. Removing the
  refresh (using `self.ctx.waf` only) must fail the test.
- `h1_without_a_refresh_closure_uses_the_context_snapshot`: pins the
  test/harness path (the closure is optional) and proves the service still
  works when constructed through `new` alone.
- `reload_preserves_the_live_theme_handle`: build a core, capture
  `theme_handle()`, `rebuild`, assert `Arc::ptr_eq`; write a theme through the
  captured handle and assert the rebuilt core's `error_page_manager.theme()`
  returns it.
- `reload_preserves_challenge_attempts`: record attempts on the previous
  manager, rebuild with a changed difficulty, assert the attempt count is
  preserved and the new difficulty is in effect.
- Repo guard: both `EggserveH1Service::new` production sites are followed by
  `.with_waf_refresh(`; `WafCore::rebuild` contains `adopt_theme_handle(` and
  `carry_state_from(`.

## Exit criteria

- An H1 request sent on a pre-reload keep-alive connection observes the new
  policy. The per-request refresh is binding; there is no connection-scoped
  variant to document.
- `PUT /theme` after a reload changes served block pages without a restart.
- Challenge attempts and honeypot tracking survive a reload; challenge
  difficulty/config changes still apply.
- `WafCore::rebuild`'s carry list matches `phase_01:77-80` or every omission is
  named in the evidence.

## Out of scope

- H3 generation scope (the plan records it as a stated limit of the trait
  boundary).
- Carrying `traffic_shaper`/`connection_limiter` counters.
- A general `NeutralServiceContext` redesign.

## Risks

- The refresh closure runs per request; it is one `ArcSwap::load_full`, the
  same cost the accept loop already pays per connection.
- `.with_waf_refresh` must be called in production; a missed call silently
  restores connection pinning. The guard exists for that reason.
- Adopting the theme handle means a `[defaults.theme]` edit needs a restart to
  take effect in a running process; this is a documented behaviour change for
  operators who edited theme via config and reloaded.
