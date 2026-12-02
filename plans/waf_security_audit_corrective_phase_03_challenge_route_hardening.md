# Security Audit Corrective Phase 03: Challenge Route and Cookie Hardening

Status: **IMPLEMENTED (2026-12-02)** — `//host`-style 303 targets rejected, `Secure` emitted only for TLS on both the response cookie and the page script, and the plaintext caveat documented. Decision signed off 2026-12-02.
Audit: findings **C4** (Medium) and **C8** (Low) of
`plans/waf_security_audit_followup_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_audit_followup_corrective_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_01_challenge_verification.md`
(implemented 2026-12-01, D-A1 = wire the machinery). This phase hardens the
surface it created; it does not change which mechanism is assembled.
Depends on: nothing. Decision **D-C3 = A** (signed off 2026-12-02):
scheme-aware `Secure`; do not refuse to assemble PoW without TLS.

## The findings

### C4 — the 303 target can leave the origin

`verify_redirect_target` (`crates/synvoid-http/src/challenge_paths.rs:460-489`)
strips the scheme, splits the referer at the first `/`, compares the authority
with `Host` case-insensitively, and returns the remaining path verbatim
(`:486`). For `Referer: https://example.test//evil.com` that path is
`//evil.com`, and `Location: //evil.com` is a scheme-relative URL — the browser
goes to `https://evil.com`. `/evil.com` is normalized to the same by Chromium
and Firefox.

The WAF serves a challenge page for whatever path the client requested, so a
victim who opens `https://example.test//evil.com` is shown a page whose URL is
that path; solving it produces exactly that referer. Whether a front proxy
collapses `//` decides whether the victim can be sent there; the response
itself must not depend on that.

### C8 — the cookie cannot be stored over plaintext

`format_secure_http_only_cookie` always appends `Secure`
(`crates/synvoid-http/src/response_helpers.rs:118-123`), and the generated page
writes `; Secure` itself (`crates/synvoid-challenge/src/manager_pow.rs:305-310`).
Browsers discard a `Secure` cookie set over `http`, so a challenged client on a
plaintext listener solves the work, reloads, is challenged again, and loops.
`docs/BOT_PROTECTION.md` never says the surface requires TLS.

## Design

### A. A single target rule

Accept the referer path only when it starts with exactly one `/` and is neither
`//` nor `/\`; reject control characters; otherwise return `/`. Keep the
authority comparison on the canonical host (reuse `canonical_authority` so
`Host: site:8443` and `Referer: https://site:8443/x` agree). Put the rule in a
named function and test it directly.

### B. Scheme-aware cookies (D-C3 option A)

Thread the connection scheme into `maybe_handle_challenge_paths` as an
`is_tls: bool` (the caller in request preparation knows the listener's
protocol; the route already receives `parts`). Emit `Secure` only when TLS, and
make the page's script decide the same way
(`location.protocol === 'https:'`) instead of hardcoding the attribute. Both
the server-set cookie and the JS-set cookie must agree, or the loop persists
for one of them.

**Not selected (2026-12-02):** refusing to assemble PoW when no TLS listener
exists (B). SynVoid sees plaintext behind a TLS-terminating proxy and cannot
tell, because it strips client `X-Forwarded-Proto`, so B would disable
challenges in exactly the topology most likely to use them.

### C. Documentation

State that a PoW cookie is proof of work, not a secret: over plaintext it is
observable and replayable, so the challenge is a speed bump only. Do not
present `Secure` as unconditional.

## Tests

- `pow_redirect_rejects_protocol_relative_and_backslash_paths` — `//evil`,
  `/\evil`, an absolute URL, and a mismatched authority all yield `/`.
- `pow_redirect_keeps_a_normal_same_origin_path` — `/landing?x=1`.
- `pow_redirect_rejects_control_characters`.
- `pow_cookie_is_secure_only_over_tls` — the formatting helper takes the
  scheme, not a constant.
- `plaintext_challenge_page_does_not_emit_a_secure_cookie` — generated HTML.
- `https_challenge_page_still_emits_a_secure_cookie` — regression.
- `challenge_round_trip_over_plaintext_sets_a_readable_cookie` — integration if
  the harness can drive two listeners; otherwise a response-level assertion.

## Exit criteria

- No generated `Location` can be interpreted as another origin, including
  through browser backslash normalization.
- A browser on an `http` listener can solve once and pass.
- The docs do not promise confidentiality the cookie does not have.

## Risks and non-goals

- A plaintext challenge is weaker by construction; the docs, not the code,
  carry that.
- The CSS trap's redirect to `/` has no input and is not changed.
- No new cookie attributes and no `SameSite=None`; `HttpOnly`, `SameSite=Strict`
  and the 303 stay as they are.
- Not adding a general `Referer` allowlist to other routes.

## Evidence

- `crates/synvoid-http/src/challenge_paths.rs`: `verify_redirect_target` now compares canonical authorities and delegates to `safe_referer_path`; the PoW verify route receives the listener scheme. The named redirect and plaintext response tests landed, including the allowed response-level round-trip assertion.
- `crates/synvoid-http/src/request_preparation.rs`: challenge TLS status is derived from the configured listener (including legacy HTTPS IDs) and carried to challenge dispatch.
- `crates/synvoid-http/src/response_helpers.rs`: `format_http_only_cookie` is scheme-aware for PoW; the existing secure formatter remains unchanged for the CSS trap and other callers.
- `crates/synvoid-challenge/src/manager_pow.rs`: both JS cookie-write paths derive `Secure` from `location.protocol`; named plaintext and HTTPS regression tests landed.
- `cargo test --profile ci -p synvoid-http --target-dir target/phase03-http`: passed (121 unit, 44 integration, 0 doc tests). `cargo test --profile ci -p synvoid-challenge --target-dir target/phase03-challenge`: passed (23 unit, 0 doc tests). All seven Phase 03 named tests passed.
- Each named test was also run with its relevant fix intentionally reverted; all seven failed on their expected assertion, and every temporary mutation was restored. Package Clippy (`--all-targets -- -D warnings`) and package `cargo check` passed; only pre-existing lifetime-syntax warnings in `third-party/minify-html-compat` appeared.
- **Documentation applied (2026-12-02, orchestrator):** the plaintext PoW caveat and the solve-redirect rule are now in `docs/BOT_PROTECTION.md`, in the challenge section after the PoW asset list. The paragraph below is the text that was applied.
