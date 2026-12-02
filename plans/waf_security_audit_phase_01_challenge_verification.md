# Security Audit Phase 01: Challenge Verification Is Reachable and Passable

Status: **IMPLEMENTED (2026-12-01)**. Decision D-A1 resolved as option A (wire
the machinery), because the operator asked for the plans to be implemented as
written.
Audit: finding **W1** (High) of
`plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_reload_truthfulness_phase_04_snapshot_scope_and_state_carry.md`
(implemented). That phase established that challenge machinery is assembled at
startup and a reload carries state only; this phase completes the assembly it
assumed, without reopening the reload contract.
Depends on: nothing in code. Decision **D-A1** is option A (wire the
machinery), resolved 2026-12-01.

**Corrective open (2026-12-01).** The post-implementation review found two
defects in this phase's surface: `verify_redirect_target`
(`crates/synvoid-http/src/challenge_paths.rs:460-489`) returns a same-origin
referer path beginning `//` or `/\` verbatim, so the 303 can become a
scheme-relative redirect; and `format_secure_http_only_cookie`
(`crates/synvoid-http/src/response_helpers.rs:118-123`) plus the page script
(`crates/synvoid-challenge/src/manager_pow.rs:305-310`) always set `Secure`, so
a plaintext listener can never complete a challenge. Both are scheduled in
`plans/waf_security_audit_corrective_phase_03_challenge_route_hardening.md`.

**Evidence (implemented 2026-12-01).**

- **A — one startup projection.** `challenge_config_from(bot, pow, css, theme)`
  (`src/waf/assembly.rs`) maps every field of `[defaults.bot]`,
  `[defaults.pow_challenge]` and `[defaults.css_challenge]` into
  `ChallengeConfig` and derives the priority from which mechanisms are enabled.
  `assemble_detectors` takes that config instead of the hardcoded
  `pow_enabled: false` / `css_enabled: false` block,
  `WafCoreConfig`/`WafPolicyParts` carry it as `challenge_config`, and
  `WafCore::rebuild` keeps the *previous* engine config (a reload carries state
  only, as the reload campaign established). The dead
  `WafConfig::enable_pow_challenge` field and its `WafConfig::new` argument are
  deleted (`crates/synvoid-waf/src/primitives.rs`); nothing projects a field
  nobody reads any more.
- **B — the missing surface.** `crates/synvoid-http/src/challenge_paths.rs`
  serves `/_waf_pow.js`, `/_waf_pow_nojs.js`, `/_waf_pow_fallback.js` and
  `/_waf_pow.wasm` from the bundled `static/` directory (cached once, 404 when
  absent or when PoW is off; `pow.wasm` is a build artifact, so its absence is
  404, never an error), and handles `POST /_waf_pow_verify`: 4 KiB cap (413),
  missing form (400), per-IP rate limit (429), invalid nonce (403 +
  `record_attempt` + `synvoid.waf.pow_verify_failure`), success (303 to a
  same-origin `Referer` or `/`, with the `nonce:challenge` cookie under
  `pow_verified_cookie_name` and `HttpOnly`/`Secure`/`SameSite=Strict`).
  `verify_pow` is documented as stateless: the cookie is the durable proof.
- **C — verification is consulted.** `WafCore::challenge_verified` parses the
  `Cookie` header once for both names and `ChallengeManager::check_cookie`
  decides; the bot stage maps a verified client to `Allowed` for the
  `Challenge` class only. `Block` and `Tarpit` are never downgraded.
- **D — per-site selection.** `bot_challenge_selection` maps
  `[site.bot] challenge_type` (`pow`, `css`, `mesh_pow`, `none`, plus the
  `*_then_*` orderings) onto an assembled mechanism, treats
  `enable_js_challenge = false` as `none`, and suppresses the class when the
  requested mechanism was not assembled instead of rendering an unsolvable
  page. `challenge_type = "none"` never disables the AI/scraper lists.
- **E — truthful restart messaging.** `[defaults.pow_challenge]` /
  `[defaults.css_challenge]` really are startup-assembled now, so the
  existing restart-required message is true and is documented as such in
  `docs/BOT_PROTECTION.md` and `docs/CONFIGURATION.md`.
- **/health** reports `waf.challenge` (`pow`/`css`/`mesh_pow`/`off`) via
  `WafCore::challenge_mode_state` (`src/admin/mod.rs`).

Proving tests: `challenge_config_from_defaults_maps_every_field` and
`challenge_config_priority_follows_enablement` (`src/waf/assembly.rs`);
`pow_assets_are_served_only_when_pow_is_enabled`,
`pow_verify_route_rejects_a_bad_nonce_and_sets_a_cookie_on_success`,
`pow_verify_redirects_off_site_to_the_root`,
`pow_verify_rejects_a_missing_or_oversized_form` and
`percent_encoded_form_fields_are_decoded_without_plus_folding`
(`challenge_paths.rs`); `verified_cookie_never_downgrades_a_block_or_tarpit`,
`site_challenge_type_none_never_challenges_and_still_blocks_ai_crawlers` and
`pow_page_form_action_is_routed` (`src/waf/mod.rs`).

Verification run 2026-12-01: `cargo test --profile ci --lib` → 1022 passed,
0 failed; `cargo test --profile ci -p synvoid-http` → 116 + 2 + 28 + 14
passed; `cargo clippy --profile ci --all-targets -p synvoid … -- -D warnings`
→ exit 0.

Deviation: the plan's exit criterion says a UA matching the automation list
receives the PoW page. In the shipped configuration that branch is shadowed —
`isbot` and the default scraper list classify `curl` before the automation
branch runs, so it is blocked or tarpitted first. The test therefore pins the
reachable contract (a verified cookie never downgrades Block or Tarpit; the
`Suppress` class issues nothing) instead of asserting an unreachable page.
`challenge_verified` is still what the bot stage consults, and `[defaults.bot]
enable_isbot_detection = false` (Phase 05) makes the automation branch
reachable for operators who want it.

## The findings

W1 is not one defect. It is five that compose into a funnel with no exit.

**1. The manager is built disabled.** There is one production construction:

    // src/waf/assembly.rs:264
    let challenge_manager = ChallengeManager::new(ChallengeConfig {
        cookie_name: bot_config.challenge_cookie_name.clone(),
        pow_enabled: false,          // hardcoded
        ...
        css_enabled: false,          // hardcoded
        honeypot_enabled: true,

`ChallengeManager::new` has no other non-test caller.

**2. The config field that should drive it is never read.**
`src/waf/mod.rs:431` projects `main_config.defaults.pow_challenge.enabled`
into `WafCoreConfig.enable_pow_challenge` (`crates/synvoid-waf/src/primitives.rs:75`).
Nothing reads the field; `grep -rn enable_pow_challenge` returns the
definition, the projection and one test. `[defaults.bot] enable_js_challenge`
and `js_difficulty` are written by the admin site handlers
(`src/admin/handlers/sites.rs:648,699`) and read by no decision path either.

**3. The PoW HTTP surface does not exist.** The generated page posts to
`/_waf_pow_verify` and loads `/_waf_pow.js`, `/_waf_pow_nojs.js`,
`/_waf_pow_fallback.js` and `/_waf_pow.wasm`
(`crates/synvoid-challenge/src/manager_pow.rs:245-327`; `static/pow.js:7`).
`crates/synvoid-http/src/challenge_paths.rs` routes exactly two prefixes,
`/_waf_css_challenge` and `/_waf_assets`. None of the PoW paths is handled
anywhere in `src/`.

**4. Verification is never consulted.** `ChallengeManager::check_cookie`
(`crates/synvoid-challenge/src/manager.rs:411`) has no caller outside the
challenge crate. The CSS asset sequence issues a verified cookie
(`challenge_paths.rs`, `CssAssetAction::RedirectWithCookie`) that no request
path reads. A client that solves either challenge is challenged again on the
next request.

**5. The per-site knobs are inert.** `SiteBotConfig` exposes
`enable_js_challenge`, `challenge_type` and `enable_css_honeypot`
(`crates/synvoid-config/src/site/defensive.rs:1-15`); `check_bot_protection`
reads only `block_ai_crawlers`.

The shipped consequence: `[defaults.pow_challenge].enabled` and
`[defaults.css_challenge].enabled` both default to **true**
(`crates/synvoid-config/src/defaults.rs:934-936`, `:813`), the bot stage
returns `Challenge` for suspicious clients, and the rendered page is
`generate_no_challenge_page` — "Your request has been blocked" with no way
forward (`crates/synvoid-challenge/src/manager.rs:543`).

## Design (option A, the default)

### A. One startup projection

Challenges are process-global by construction: per-IP attempt counters, CSS
sessions and honeypot state are process state. Per-site configuration must
therefore **select** behaviour, not build a second manager — the same rule the
reload campaign adopted.

Add to `src/waf/assembly.rs`:

    pub(crate) fn challenge_config_from(
        bot: &BotDefaults,
        pow: &PowChallengeDefaults,
        css: &CssChallengeDefaults,
        theme: &ThemeConfig,
    ) -> ChallengeConfig

Field mapping is field-for-field, no defaults invented in code:

| ChallengeConfig | Source |
|---|---|
| `cookie_name` | `bot.challenge_cookie_name` |
| `pow_enabled` | `pow.enabled` |
| `pow_difficulty` | `pow.difficulty` |
| `pow_adaptive_difficulty` | `pow.adaptive_difficulty` |
| `pow_max_difficulty` | `pow.max_difficulty` |
| `pow_timeout_secs` / `pow_window_secs` | `pow.timeout_secs` / `pow.window_secs` |
| `css_enabled` | `css.enabled` |
| `css_invalid_min` / `css_invalid_max` / `css_valid_count` | `css.invalid_count_min` / `_max` / `css.valid_count` |
| `css_asset_path` | `css.asset_path` |
| `css_window_secs` / `css_verification_window_secs` | `css.challenge_window_secs` / `css.verification_window_secs` |
| `challenge_max_attempts` / `challenge_rate_limit_window_secs` | `bot.challenge_max_attempts` / `bot.challenge_rate_limit_window_secs` |
| `honeypot_enabled` | `bot.enable_css_honeypot` (the trap flag, not CSS) |
| `theme` | `[defaults.theme]` |
| `challenge_priority` | see D below |

`assemble_detectors` gains `pow` and `css` parameters; its caller
(`src/waf/mod.rs:839`) receives them through `WafPolicyParts`, which
`waf_policy_parts_from` already builds from `MainConfig`. Remove
`enable_pow_challenge` from `WafCoreConfig` once nothing projects it — a field
that exists only to be ignored is the defect, not the fix.

### B. The missing surface

Extend `challenge_paths.rs` and the `ChallengePathWaf` trait (implemented by
`ChallengeManagerAdapter`, `src/waf/adapters.rs:76`) with:

    fn pow_enabled(&self) -> bool;
    fn verify_pow(&self, challenge: &str, nonce: &str) -> bool;
    fn pow_verified_cookie_name(&self) -> String;

| Path | Method | Behaviour |
|---|---|---|
| `/_waf_pow.js` | GET | `static/pow.js`, `application/javascript`, `no-store` |
| `/_waf_pow_nojs.js` | GET | `static/pow_nojs.js` |
| `/_waf_pow_fallback.js` | GET | `static/pow_fallback.js` |
| `/_waf_pow.wasm` | GET | `static/pow.wasm` when the build produced it, else 404 |
| `/_waf_pow_verify` | POST | form `challenge` + `nonce`, 4 KiB cap |

All five return 404 when `pow_enabled()` is false, matching the existing CSS
asset behaviour. `pow.wasm` is a build artifact: `build.sh:51-61` copies it
from `synvoid-wasm-pow`; the committed tree has only the JS files, and
`static/pow.js` already falls back when the fetch fails, so the route must not
assume it exists.

`/_waf_pow_verify` rules:

- body capped at 4 KiB before parsing; a longer body is 413;
- `verify_pow(challenge, nonce)` is stateless (SHA-256 leading zeros), so the
  cookie is the only durable proof — do not pretend the route consumes a
  one-time token;
- success: set `pow_verified` (Secure, HttpOnly, SameSite=Strict,
  `max-age = pow_window_secs`), 303 to the `Referer` when it is same-origin,
  else `/`;
- failure: 403, `record_attempt(ip)`, `synvoid.waf.pow_verify_failure` counter;
- the route runs before routing and before the bot stage, so it must be added
  to the challenge-path allowlist in the same place `/_waf_css_challenge` is.

### C. Verification is consulted

In `WafCore::check_request_full` stage 2, before `check_bot_protection`:

1. read the cookie named `challenge_manager.cookie_name()` and the CSS
   verified cookie (`css_verified_cookie_name()`) from `headers`;
2. call `check_cookie` once (`ChallengeResult::{Passed,NotSet,Failed,RateLimited}`);
3. pass `verified` into `check_bot_protection`.

`check_bot_protection` maps a `Challenge` outcome to `Allowed` when
`verified` is true. It never maps `Blocked` or `Tarpit` to `Allowed`: a
verified cookie proves a browser solved a puzzle, not that an AI crawler is a
browser. `RateLimited` keeps today's behaviour (rate-limited page).

One cookie parse per request; do not scan `Cookie` twice for the two names.

### D. Per-site selection

`site_bot_config.challenge_type` drives `ChallengePriority` per request:
`"pow"` -> `PowOnly`, `"css"` -> `CssOnly`, `"mesh_pow"` -> `MeshPowOnly`,
`"none"` -> no challenge issued for that site, anything else -> the global
default. `enable_js_challenge = false` is equivalent to `"none"` for
JS-capable challenge types and is documented as such. `enable_css_honeypot`
controls only whether the trap links are rendered into the page.

"none" must not silently allow a blocked bot: the AI and scraper lists still
apply. It only suppresses the `Challenge` class.

### E. Truthful restart messaging

After A–D, `[defaults.pow_challenge]` and `[defaults.css_challenge]` really are
startup-assembled, so the reload contract's
`"[defaults.pow_challenge] changed; restart the worker to apply it"`
(`crates/synvoid-config/src/lib.rs:395-401`) becomes true. Keep the message and
add a sentence to `docs/CONFIGURATION.md` and `docs/BOT_PROTECTION.md` saying
the challenge *engine* is startup-only while per-site selection is live.

## Tests

- `challenge_config_from_defaults_maps_every_field` — each key above, one
  assertion per row, including both false defaults.
- `pow_verify_route_rejects_a_bad_nonce_and_sets_a_cookie_on_success`.
- `pow_verify_route_is_rate_limited_per_ip` — `is_rate_limited` path.
- `pow_assets_are_served_only_when_pow_is_enabled` — all five paths, both
  states.
- `verified_cookie_suppresses_challenge_but_not_block` — same UA, three
  outcomes.
- `css_asset_sequence_issues_a_verified_cookie_that_is_honoured`.
- `challenge_type_none_never_challenges_and_still_blocks_ai_crawlers`.
- `pow_page_renders_the_form_action_the_router_serves` — pins the HTML/route
  contract so a rename cannot silently orphan it again.

## Exit criteria

- With `[defaults.pow_challenge] enabled = true`, a request whose UA matches
  the automation list receives the PoW page; posting a valid nonce yields the
  cookie and a subsequent request reaches the upstream without a challenge.
- With `enabled = false`, the five routes return 404 and the bot stage issues
  no challenge for that site.
- `/health` names the active challenge mode (add `waf.challenge` with
  `pow`/`css`/`off`) so an operator can see the effective state.
- No reload behaviour changes; `waf::reload_tests` stays 19.

## Risks and non-goals

- **Amplification.** A challenge page is cheap but not free. The route reuses
  `is_rate_limited` and the existing attempt window; do not add a new limiter.
- **Replay.** `verify_pow` is stateless; a leaked nonce plus challenge pair is
  reusable until the cookie window closes. Acceptable for a browser check;
  do not describe it as one-time.
- **Non-goal: mesh PoW.** `mesh_pow`* stay behind the mesh feature and out of
  this phase.
- **Non-goal: per-site challenge state.** State stays process-global.

