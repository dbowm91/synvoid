# Security Audit Corrective Phase 06: `[defaults.bot]` Challenge Fields Are Restart-Truthful

Status: **IMPLEMENTED (2026-12-02)** — the four-field projection is wired into
`restart_required_diff` and its six tests are green, with every guard shown to
fail when its comparison is removed.
Audit: finding **C7** (Low/Medium) of
`plans/waf_security_audit_followup_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_audit_followup_corrective_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_01_challenge_verification.md`
and `plans/waf_security_audit_phase_07_waf_hot_path.md`'s reload contract: the
challenge engine is startup-assembled and a reload carries state only.
Depends on: nothing. Decision **D-C6 = A** (signed off 2026-12-02): name the
four fields in the restart-required report; do not rebuild the engine.

## Evidence

**Implemented 2026-12-02.** `bot_challenge_restart_changes`
(`crates/synvoid-config/src/lib.rs:511-520`) compares `BotChallengeProjection`
(`:479-495`) — `challenge_cookie_name`, `challenge_max_attempts`,
`enable_css_honeypot`, `challenge_rate_limit_window_secs`, and nothing else — and
`restart_required_diff` pushes its one line at `:564`.
`src/waf/assembly.rs:240-249` states the pairing rule on `challenge_config_from`:
a bot key read there must join the projection, and a key *not* read there must
not, or a reloadable field becomes a false restart-required notice. The six
tests live in `crates/synvoid-config/tests/bot_challenge_reload_truth.rs` and
build their fixtures through `MainConfig::from_toml_str` rather than struct
literals, so a renamed key cannot silently stop binding and leave an assertion
that checks nothing: `challenge_attempt_limit_change_is_named_in_restart_required`
(`:49`), `challenge_cookie_name_change_is_named_in_restart_required` (`:71`),
`challenge_rate_window_change_is_named_in_restart_required` (`:96`),
`css_honeypot_toggle_is_named_in_restart_required` (`:121`),
`reloadable_bot_field_change_is_not_named_in_restart_required` (`:147`) and
`reload_message_lists_the_bot_table` (`:174`).
`cargo test --profile ci -p synvoid-config --test bot_challenge_reload_truth`
reports `6 passed; 0 failed; 0 ignored` (three runs, including the final state);
`cargo clippy --profile ci --all-targets -p synvoid-config -- -D warnings`
finishes with no diagnostics. The `-D warnings` must follow `--`: the literal
form without it is rejected by cargo with `unexpected argument '-D' found`, so
the trailing-`--` spelling is the command that was actually run.

**Revert guards (2026-12-02).** Each guard was reverted alone, run alone with
`-- --exact`, then restored and re-read. Removing `challenge_max_attempts`,
`challenge_cookie_name`, `challenge_rate_limit_window_secs` or
`enable_css_honeypot` from the projection fails its own test with `left: []`
against the expected line, at the `bot_challenge_restart_changes` assertion
(`tests/bot_challenge_reload_truth.rs:57`, `:82`, `:107`, `:133`). The cookie
guard is also the sharpest: removing only the field is rejected by rustc as an
unused lifetime parameter (`error[E0392]`), so the field is load-bearing for
compilation as well as for the report. Comparing the whole `[defaults.bot]` table instead of
the projection fails
`reloadable_bot_field_change_is_not_named_in_restart_required` (`:162`, "a
reloadable bot field must not be named"), which is the guard against the
whole-table mistake; discarding the `required.extend(...)` push fails
`reload_message_lists_the_bot_table` (`:193`, `left: []`). No guard was found
incapable of failing.

**Deviations.** The tree as inherited had `challenge_cookie_name` missing from
`BotChallengeProjection` while the surrounding doc comment still described four
fields; in that state the crate did not compile (`error[E0392]`) and the cookie
test could not pass, so the field was restored as `&'a str` — no other change to
the implementation was required. The guard runs used a private
`CARGO_TARGET_DIR` because the shared `target/ci` lock was held by concurrent
agents; the pass counts above come from the same command. The
`docs/CONFIGURATION.md` note now lists the four restart-required key names and
states that the rest of `[defaults.bot]` takes effect on reload; it was applied
by the orchestrator on 2026-12-02, in the note under the `[defaults.bot]`
defaults table.

## The finding

`challenge_config_from` (`src/waf/assembly.rs:241-291`) reads four
`[defaults.bot]` keys into the process-global `ChallengeConfig`:

- `challenge_cookie_name`;
- `enable_css_honeypot`;
- `challenge_max_attempts`;
- `challenge_rate_limit_window_secs`.

`WafCore::rebuild` keeps the previous manager (`src/waf/mod.rs:709`, `:742`),
and `restart_required_diff` compares `[defaults.pow_challenge]`,
`[defaults.css_challenge]`, `[defaults.theme]` and per-site TLS, but not
`[defaults.bot]` (`crates/synvoid-config/src/lib.rs:438-448`).

Trigger: tighten `challenge_max_attempts` (or rename the cookie, or change the
rate window) and reload. Impact: the admin reload reports success with an empty
restart-required list, the change is silently dropped, and the operator
believes a rate limit was tightened. `docs/CONFIGURATION.md:501-508` says the
engine is restart-required but names only `enable_css_honeypot`.

## Design

### A. Compare the four fields (D-C6 option A)

Add `bot_challenge_restart_changes(before, after) -> Vec<&'static str>` beside
`tls_client_auth_restart_changes`, comparing a small `PartialEq` struct of the
four fields — not the whole `[defaults.bot]` table, because the rest of it feeds
the rebuilt bot detector and does apply on reload. `restart_required_diff`
pushes one message:

`[defaults.bot] challenge settings changed; restart the worker to apply them`

Whole-struct equality per field set keeps a future field from being forgotten
only if the struct is the projection's input; the plan's guard is the test
below, not a comment.

### B. Documentation

Extend the `docs/CONFIGURATION.md` note with the four key names and say that
the per-site `[site.bot]` selection stays live.

**Not selected (2026-12-02):** rebuilding `ChallengeConfig` on reload (B),
which reopens the startup-assembly contract and would rotate the PoW secret
under live state, and making the two numeric rate-limit fields live through a
setter (C). C remains the fallback if tightening the attempt limit at runtime
turns out to be operationally necessary.

## Tests

- `challenge_attempt_limit_change_is_named_in_restart_required`.
- `challenge_cookie_name_change_is_named_in_restart_required`.
- `challenge_rate_window_change_is_named_in_restart_required`.
- `css_honeypot_toggle_is_named_in_restart_required` — the documented key.
- `reloadable_bot_field_change_is_not_named_in_restart_required` — for example
  `block_ai_crawlers`, which the rebuilt bot detector reads; this is the guard
  against comparing the whole table.
- `reload_message_lists_the_bot_table` — the admin response carries the line.

## Exit criteria

- Every `[defaults.bot]` field that feeds `ChallengeConfig` appears in the
  reload response when it changes.
- No reloadable bot field produces a restart-required message.
- `docs/CONFIGURATION.md` lists the four keys.

## Risks and non-goals

- Not making the challenge engine reloadable.
- Not comparing `[defaults.bot]` wholesale.
- No change to which mechanism is assembled or how a site selects one.
