# Lifecycle Phase 01: WAF Policy Reload

Status: **PLANNED** (2026-11-24). No code changes.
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
