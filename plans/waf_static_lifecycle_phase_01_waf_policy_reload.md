# Lifecycle Phase 01: WAF Policy Reload

Status: **REOPENED (2026-11-30)**. The swap, state carry and generation
machinery described below are implemented and remain in use; the reload input
and the call-site/profile coverage this plan assumed do not hold. Corrective
work is tracked as R1, R2, R6 and R7 in
`plans/waf_reload_truthfulness_corrective_roadmap.md` (Phases 01 and 02).
Audit: finding **F1** (High) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: none.
Depends on: nothing. Decision **D1** (reload atomically, carrying enforcement
state) was signed off 2026-11-24.

## The finding

`UnifiedServer` holds the WAF as a concrete `Arc<WafCore>` built once when
resources are constructed:

- `src/server/mod.rs:98` — `pub(crate) waf: Arc<WafCore>`;
- `src/server/resources.rs:327` — `create_waf(...)` is called from resource
  construction, i.e. at startup;
- `src/waf/mod.rs:224-248` — `WafCore` stores policy by value (`pub config:
  WafConfig`, `bot_detector`, `endpoint_blocker`, `rate_limiter`,
  `whitelist`, `attack_detection_config`).

The only production reload path replaces the config manager and nothing else:

- `src/worker/unified_server/lifecycle.rs:382-389` — `cm.load_main(...)`,
  `cm.discover_sites()`, `*shared_config.write().await = cm`, then logs
  `"config reloaded."`;
- `src/server/mod.rs:808-822` — `reload_config()` calls `cfg.reload_all()`,
  refuses when listener configuration changed, and returns `Ok`.

So a WAF-affecting edit (rate limits, blocked endpoints, bot defaults,
whitelist, attack-detection settings, tarpit defaults) is accepted, reported as
applied, and not enforced. Two adjacent facts narrow the claim and must be
preserved by the fix:

- `src/worker/unified_server/lifecycle.rs:700` calls
  `reload_attack_detector()` on a specific supervisor message, so
  attack-detection rules do have a live refresh path;
- mesh builds refuse hot reload outright
  (`src/worker/unified_server/lifecycle.rs:370`), currently as a supervisor
  `Warning` message rather than an admin-visible refusal.

## Design

**D1 (signed off 2026-11-24): rebuild atomically.** The design below is the
binding shape: build a new core from the reloaded policy, carry state handles
across the swap, and store it. There is no "restart required for WAF settings"
fallback.

### A. Make the served WAF swappable

`UnifiedServer.waf` becomes `ArcSwap<WafCore>` (`arc-swap` is already a
dependency — `WafCore` uses `ArcSwapOption` internally). Every reader takes a
snapshot with `load_full()` at the start of the request, so one request sees
one policy generation. Call sites to update are the current `self.waf.clone()`
and `state.waf.clone()` uses in `src/server/mod.rs:361-443`, `:623`, `:707`,
`:773`, `src/http/server/accept_loop.rs:118`, `src/http/service_core.rs:119`,
`:173`.

### B. Separate policy from state explicitly

Rebuilding the whole core would reset rate-limit memory, IP-feed state, threat
level, and probe trackers, which is both an enforcement hole (a reload clears
active limits) and a behavioural surprise. Introduce a `WafPolicyParts` struct
whose field list mirrors `WafCoreConfig`, constructed by a literal with **no
`..Default::default()`**, so adding a policy field later is a compile error in
the reload path rather than a silent omission.

Rebuild as `WafCore::rebuild(policy: WafPolicyParts, previous: &WafCore)`:

- rebuild: `rate_limiter` (new limits, previous memory carried through
  `RateLimiterManager::with_carried_state`), `bot_detector`,
  `endpoint_blocker`, `sensitive_endpoint_manager`, `config`, `whitelist`,
  `attack_detection_config` (then `reload_attack_detector()`),
  `traffic_shaping`/`bandwidth`, `tarpit_defaults`;
- carry by `Arc`/handle: `ip_feed`, `threat_level`, `probe_tracker`,
  `suspicious_word_tracker`, `upstream_error_tracker`, `challenge_manager`,
  `auth_manager`, `error_page_manager`, `site_detector_cache` (clear it, since
  the key hashes policy);
- generate the new core, then `store()` it; readers either see the old or the
  new generation, never a half-applied one.

### C. Make the reload report what happened

- Return a typed outcome from the reload path, not `Ok(())`:
  `ReloadOutcome { waf_rebuilt: bool, policy_generation: u64,
  restart_required: Vec<&'static str> }`.
- The admin route (`src/admin/handlers/config.rs:889` calls
  `pm.reload_config()`) surfaces `restart_required` in its response body; today
  a listener change is an error string and a WAF change is invisible.
- `/health` exposes `waf.policy_generation` and `waf.applied_at` so an operator
  can see that a reload actually rebuilt the core.
- On a mesh build, the refusal becomes a normal `restart_required` /
  `hot_reload_unsupported` result instead of a supervisor `Warning` that the
  admin caller never sees.

### D. Keep the listener rule

Listener sockets remain startup state and keep their current refusal
(`src/server/mod.rs:813-818`). The phase does not change bind behaviour.

## Test plan

1. **Policy applies without restart**: write a config with a blocked endpoint
   absent, reload, assert the request passes; add the endpoint, reload, assert
   the request is blocked. Same shape for one rate-limit value and for the
   whitelist.
2. **State survives reload**: saturate a rate limit, reload, assert the counter
   is still spent (the next request is limited) rather than reset.
3. **Atomicity**: a request in flight during the swap completes against one
   generation; a test that reads `policy_generation` before and after the swap
   never observes a torn core.
4. **Listener change**: still returns the restart-required error, and now names
   it in the response body.
5. **Mesh build**: reload returns `hot_reload_unsupported`, not success
   (feature-gated test).
6. **Health**: `waf.applied_at` and `policy_generation` advance only when a
   reload rebuilt the core.
7. **Guard**: a repo guard that fails if the reload path stops constructing a
   WAF (mutation: delete the rebuild call, the guard must fail).

## Acceptance criteria

- A WAF-affecting config edit followed by reload changes the decision the
  serving worker makes, without a restart.
- Rate-limit and feed state survive the swap; a reload cannot be used to clear
  active enforcement state.
- A reload that cannot apply says so, and names the restart-required parts.
- The mesh hot-reload refusal is visible to the admin caller.
- `/health` proves which policy generation is serving.

## Risks

- Carrying limiter memory across a policy change means a tightened limit is
  evaluated against old counters; that is intended (state is evidence), but the
  plan must not carry a *widened* limit's derived state implicitly — document
  the exact fields carried.
- `ArcSwap` on the request path adds one atomic load per request; negligible
  against the existing per-request work, but measure it in the phase's
  benchmark if one exists.
- Rebuilding managers per reload allocates; a reload storm is operator-driven,
  and the previous generation is dropped once readers finish.

## Out of scope

- Mesh propagation of WAF policy (mesh builds keep refusing hot reload).
- Reloading listener sockets.
- Splitting `WafCore` into separate crates.

**Evidence (implemented 2026-11-25).** The served WAF is now an atomic
generation. `WafHandle` (`src/waf/mod.rs`) wraps `Arc<ArcSwap<WafCore>>` plus a
generation counter and an `applied_at` timestamp; `load()` returns one
`Arc<WafCore>` snapshot and `store()` publishes a rebuilt core and returns the
new generation. `WafPolicyParts` mirrors `WafCoreConfig` with an **exhaustive
literal and no `..Default::default()`**, and one projection
`waf_policy_parts_from(&MainConfig, Option<RateLimitConfigStore>,
Option<AttackDetectionConfig>)` feeds both startup and reload, so the two cannot
drift. `WafCore::rebuild(policy, previous)` rebuilds the policy-derived managers
(bot, endpoint blocker, sensitive endpoints, `WafConfig`, whitelist,
attack-detection config, traffic shaping, tarpit defaults) and carries the
state-bearing handles (`ip_feed`, `threat_level`, `violation_tracker`,
`probe_tracker`, `suspicious_word_tracker`, `upstream_error_tracker`,
`auth_manager`, challenge/error-page managers, flood protector, trust-token
key); it clears `site_detector_cache` because that key hashes policy, and
rebuilds the live attack detector — a failure there is logged, not panicked,
because panicking in the reload path would leave the caller with no outcome.

Enforcement state survives the swap. `RateLimitConfigStore` moved out of
`RateLimiterState` and onto `RateLimiterManager`, and `GlobalRateLimiter` /
`SlottedIpRateLimiter` gained `update_config`, so
`RateLimiterManager::with_carried_state` shares the counter objects
(`site_shards`, the sliding windows and blackhole state, the slotted counter
arrays, the connection semaphore) while applying the new limits. The documented
trade-off, already accepted in this plan's Risks section: a request holding the
previous generation can evaluate one decision against the new limits; what a
reload can never do is clear counters. `memory_config` (shard topology) stays
startup state deliberately. `core_ip_config_from`/`core_global_config_from`
centralise the projection so startup and reload cannot diverge.

The swap boundary is per request, not per request *context*:
`NeutralServiceContext<W, D>` deliberately keeps `waf: Arc<W>` (one snapshot),
and the accept loop (`src/http/server/accept_loop.rs:118`) and TLS lane
(`src/tls/server.rs`) call `handle.load()` once per request. An earlier variant
put the `WafHandle` into the per-request context; that both mixed the swap
primitive into a request-scoped struct and deleted the generic `W` that six
`tests/eggserve_*` integration files use to inject a `StubWaf` (73 references
across them), and was reverted. HTTP/3 is served through `RootWafProcessor`
(`src/waf/adapter.rs:30`), which holds the handle and loads per trait call.

One reload implementation: `reload_waf_policy()`
(`src/server/mod.rs`) rebuilds from configuration and returns `ReloadOutcome`.
It is used by `UnifiedServer::reload_config`, by the supervisor IPC reload
branch in `src/worker/unified_server/lifecycle.rs` — which previously had no
WAF reference at all — and by the admin `POST /config/reload` handler, whose
non-mesh branch previously returned an "accepted" string without doing
anything. `/health` (`src/admin/mod.rs`, `health_check`) reports
`waf.policy_generation` and `waf.applied_at`; the admin response names the
applied generation and any restart-required parts; a mesh build refuses with a
`noop` result naming `hot_reload_unsupported` rather than an `applied` result
carrying a warning; and an admin instance with no worker-local handle says so
instead of claiming a rebuild.

Tests added in `src/waf/mod.rs` (`mod reload_tests`), all passing:
`reload_applies_a_blocked_endpoint_without_restart`,
`reload_applies_a_new_rate_limit_value`,
`reload_preserves_spent_rate_limit_counters`,
`generation_advances_once_per_rebuild`, and `reload_publishes_a_new_core` (the
mutation guard: without the rebuild+store the served `Arc` is unchanged and the
generation does not move). Measured 2026-11-25:
`cargo test -p synvoid --profile ci --lib waf::reload_tests` → 5 passed;
`cargo test -p synvoid --profile ci --lib waf::ratelimit` → 13 passed;
`cargo check -p synvoid --profile ci --lib --tests` clean;
`cargo clippy -p synvoid --profile ci --all-targets -- -D warnings` exit 0 (two
pre-existing `third-party/minify-html-compat` lifetime warnings only);
`cargo fmt --all` clean.

Deviations from the plan text, both deliberate. (1) A listener change now
returns `Ok(ReloadOutcome { restart_required })` instead of a hard error: the
policy part of the edit *is* applied and only the sockets need a restart, and
the plan's own design section asks for `restart_required` to be surfaced in the
response body. (2) The plan's whitelist reload case is covered at the
`WafPolicyParts`/rebuild level, not from configuration, because no config key
for a global client-IP whitelist exists — all three startup constructors pass
`whitelist: Vec::new()` (`src/server/resources.rs:347`,
`src/server/service_assembly.rs:256`, `src/worker/connection.rs:60`).

Limits that remain, stated rather than claimed. The listener-change path and
the mesh refusal are implemented but **not exercised by a test**: the former
needs a full on-disk `ConfigManager` fixture and the latter a mesh process
manager, neither of which was built; both are verified by reading only. HTTP/3
cannot pin one generation across `Http3WafBackend`'s separate check and
per-request access calls without changing the `synvoid-http3` contract, so H3
loads per trait call. `RateLimiterManager::new` spawns its cleanup task and so
requires a live Tokio runtime, which makes the type awkward to construct in
unit tests (the two non-async tests here had to become `#[tokio::test]`).

Defect found while implementing, recorded rather than silently fixed:
`RateLimitConfigStore` is defined twice with identical fields
(`src/waf/mod.rs:157` and `src/waf/ratelimit.rs:144`). Both are kept and
converted explicitly at the assembly boundary; unifying them is separate work.
