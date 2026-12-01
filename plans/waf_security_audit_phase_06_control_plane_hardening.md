# Security Audit Phase 06: Control Plane and Response Hardening

Status: **IMPLEMENTED (2026-12-01)**.
**Evidence (implemented 2026-12-01).** All seven findings are closed in
tree and pinned by the tests named below: the admin router now applies
`extract_client_ip_middleware` last, so `yara_rate_limit_middleware` reads a
resolved `ClientIp` (`yara_limiter_keys_by_client_ip_after_layer_reorder`,
with a `synvoid.admin_yara_missing_client_ip` counter for the residual case);
`inject_cors_headers` decides per request from the `Origin` header, echoes
only a matched exact or `*.suffix` origin, always emits `Vary: Origin`, and
emits no grant on a miss (`cors_echoes_only_a_matching_origin_and_sets_vary`,
`cors_wildcard_suffix_matches_one_label`,
`cors_credentials_without_explicit_origin_is_a_config_error`);
`validate_upstream_tls_policy` rejects `skip_verify` without a reason and
`verify = false` with `skip_verify = true`
(`skip_verify_without_reason_is_a_config_error`); `tls.ocsp_required` fails
startup when no staple can be loaded and `/health` reports `tls.ocsp` as
`off` / `active` / `configured_but_inactive`
(`ocsp_required_without_a_path_fails_startup`,
`ocsp_state_is_reported_in_health`);
`SiteSecurityHeadersConfig::resolved_enabled` is the single owner of the
header decision and is threaded into the redirect/error builders
(`site_can_disable_headers_while_global_is_on`,
`site_headers_apply_to_redirects`); opt-in
`security_headers.rewrite_upstream_cookies` adds `Secure` (TLS only),
`HttpOnly` and `SameSite=Lax` and drops a foreign `Domain`
(`upstream_cookie_rewrite_adds_flags_only_when_enabled`); and
`[tls] tls12_ciphers` is an allowlist applied only with
`enable_tls_12_fallback = true`, rejecting unknown names and warning on CBC
(`tls12_cipher_allowlist_is_applied_only_with_fallback`,
`configtest_rejects_unknown_tls12_cipher_names`).
Audit: findings **S1** (Medium), **S2**, **S3**, **S4**, **S5**, **S6a**,
**S6b** of `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_02_host_canonicalization.md`
(S6c lives there; this phase does not touch host parsing).
Depends on: nothing. Decision **D-A7** is the plan's default. S5's redirect
and error changes touch `response_builder.rs`, which Phase 02 also edits for
the port; if both run concurrently, land 02 first.

## The findings

**S1 — the YARA rate limiter keys everyone as `"unknown"`.**
`build_router_from_state` applies its layers in this source order
(`src/admin/mod.rs:462-471`):

    .layer(create_cors_layer(...))
    .layer(from_fn(security_headers_middleware))
    .layer(from_fn(extract_client_ip_middleware))
    .layer(yara_rate_limit_layer)

In axum the **last** applied layer is the **outermost** and runs first. The
YARA limiter is therefore outside the middleware that inserts `ClientIp`, and
`yara_rate_limit.rs:38-41` reads that extension before it exists, falling back
to `"unknown"`. Every caller shares one bucket: a single client can exhaust
the YARA submit/apply budget for everyone, and no per-IP budget exists.

The admin *auth* limiter is not affected: `protected_api` applies
`rate_limit_layer` inside the final router, so `extract_client_ip_middleware`
has already run. Its raw-XFF fallback in
`crates/synvoid-admin/src/rate_limit.rs` is unreachable behind the middleware
and is not a defect — this plan does not change it.

**S2 — CORS echoes without checking the request.**
`inject_cors_headers` (`crates/synvoid-http/src/headers.rs:66-108`) emits
`Access-Control-Allow-Origin: <configured` value for every response when
`allow_origin` is set, regardless of the request `Origin`, and never emits
`Vary: Origin`. `allow_credentials` is independent of the origin value. A
shared cache in front of the proxy can then serve one origin's response to
another.

**S3 — upstream verification can be disabled with no enforced reason.**
`skip_verify_reason` reaches `crates/synvoid-http-client/src/tls.rs:130,192`
only as a log string. Config validation accepts `skip_verify = true` with no
reason at all.

**S4 — OCSP is on by default and inert without a file.**
`cert_resolver.rs:79-99`: `ocsp_stapling_enabled` defaults true; with no
`ocsp_response_path` it warns and serves unstapled. There is no way to say
"required" and no health surface that distinguishes "off" from "configured
but inactive".

**S5 — per-site security headers are not authoritative.**
`global_security_headers` defaults true
(`crates/synvoid-config/src/security.rs:11`) and the gate is
`enabled.unwrap_or(false) || global_security_headers`
(`crates/synvoid-http/src/response_helpers.rs:60`). `enabled = false` cannot
turn headers off; `enabled = true` cannot turn them on for redirects, because
`response_builder.rs:133,165` consults only the global flag.

**S6a — upstream `Set-Cookie` flags pass through untouched.**
No transform adds `Secure`/`HttpOnly`/`SameSite` or strips a foreign `Domain`.

**S6b — no cipher policy for the TLS 1.2 fallback.**
`cert_resolver.rs:284-292` warns about CBC but applies provider defaults when
`enable_tls_12_fallback` is set.

## Design

### A. Put IP extraction outside the YARA limiter (S1)

Reorder the final chain so `extract_client_ip_middleware` is the last
`layer()` call, and make `yara_rate_limit_middleware` fail loudly when
`ClientIp` is absent:

    let client_ip = request.extensions().get::<ClientIp>()
        .map(|ip| ip.0.as_str())
        .unwrap_or_else(|| {
            metrics::counter!("synvoid_admin_yara_missing_client_ip").increment(1);
            "unknown"
        });

The counter is the regression alarm: it must stay at zero in a correctly
ordered router. Add a test that builds the router and asserts two peers get
independent buckets (drive the limiter to exhaustion from one and check the
other still passes).

Also remove the unused `_trusted_proxies` parameter from
`build_router_from_state` or use it to set the global, so there is one source
of truth for the trusted list. The global `TRUSTED_PROXIES` remains, but the
per-request clone becomes a borrow from `AdminState` if that is cheap; do not
change middleware semantics for it.

### B. Validate CORS origins and mark the response (S2)

Extend `SiteCorsConfig`:

    allow_origin: Option<String>       # existing; comma list now accepted
    allow_origins: Option<Vec<String>> # new; entries may be exact or *.suffix
    allow_wildcard_cors: bool          # existing; still required for "*"

Rules:

- if `allow_origins` is non-empty it wins; else `allow_origin` is parsed as a
  comma list;
- match the request `Origin` exactly, or by `*.suffix` on the host part;
- on match: emit `Access-Control-Allow-Origin: <the request origin>` (echo the
  matched value, not the configured wildcard) and `Vary: Origin`;
- on miss: emit **no** CORS headers. Do not 403; a browser will block, and a
  non-browser client does not care;
- `allow_credentials = true` requires at least one explicit origin (a
  `*.suffix` entry is explicit enough); reject with a validation error
  otherwise;
- preflight `OPTIONS` returns 204 with the same decision, and is exempt from
  the WAF body scan as it is today.

Cache interaction: the cache key already includes the request `Host`, but not
`Origin`; `Vary: Origin` is what makes a shared cache safe, so the header is
not optional when the body depends on `Origin`.

### C. Make `skip_verify` cost something (S3)

Validation rule (`crates/synvoid-config/src/validation.rs`, alongside the
site security checks):

- `skip_verify = true` requires a non-empty `skip_verify_reason`;
- the reason is logged at WARN once per site at startup and included in the
  startup security banner;
- `verify = false` and `skip_verify = true` in the same table is a validation
  error (two knobs, one meaning).

Do not add a release-build hard failure; operators legitimately use this
against self-signed origins. Make it visible and justified instead of silent.

### D. OCSP: required or absent (S4)

Add `ocsp_required: bool` (default false) beside `ocsp_stapling_enabled`:

| `enabled` | `path` | `required` | Result |
|---|---|---|---|
| false | any | any | no stapling, no warning |
| true | set, loads | any | stapled |
| true | set, fails | false | WARN, unstapled |
| true | set, fails | true | startup error naming the file |
| true | absent | false | WARN once, `/health` reports `configured_but_inactive` |
| true | absent | true | startup error |

`/health` gains a `tls.ocsp` field with those three states.

### E. One owner for the header decision (S5)

Resolve once per request:

    enabled = site.security_headers.enabled.unwrap_or(global_security_headers)

That single expression replaces the `||` at `response_helpers.rs:60`.
Then thread the resolved boolean (or the resolved config) into
`build_response_with_alt_svc` and the error/redirect builders
(`response_builder.rs:133,165`) so a redirect carries the same headers as a
proxied response. Where no site is known yet (health probe, pre-routing 404),
fall back to the global flag.

Semantics after the change:

| site `enabled` | global | Headers |
|---|---|---|
| unset | true (default) | on |
| unset | false | off |
| true | false | **on** (today: off for redirects) |
| false | true | **off** (today: on) |

Document the table; it is the contract.

### F. Optional upstream cookie hardening (S6a)

New `[site.security_headers] rewrite_upstream_cookies = false` (default off,
because rewriting a cookie can break a legitimate `Domain` setup):

- when on, add `Secure` (TLS requests only), `HttpOnly` and `SameSite=Lax`
  when absent;
- drop a `Domain` attribute that is not the request host or a parent of it;
- never touch `Set-Cookie` on a response the WAF itself generated.

Implement in `upstream_response_transform.rs` next to the existing
content-encoding rewrite, with one parser shared with the WAF cookie writer.

### G. TLS 1.2 cipher policy (S6b)

Add `[tls] tls12_ciphers = ["TLS_ECDHE_..."]` (rustls suite names), applied
only when `enable_tls_12_fallback` is true. Default: the ECDHE-AEAD suites
only; CBC names are accepted but log a WARN. An unknown name fails startup
validation (a typo must not silently fall back to provider defaults).

## Tests

- `yara_limiter_keys_by_client_ip_after_layer_reorder` — two peers, one
  exhausted, the other unaffected; `missing_client_ip` counter stays zero.
- `cors_echoes_only_a_matching_origin_and_sets_vary`.
- `cors_wildcard_suffix_matches_one_label`.
- `cors_credentials_without_explicit_origin_is_a_config_error`.
- `skip_verify_without_reason_is_a_config_error`.
- `ocsp_required_without_a_path_fails_startup`.
- `ocsp_state_is_reported_in_health`.
- `site_can_disable_headers_while_global_is_on`.
- `site_headers_apply_to_redirects`.
- `upstream_cookie_rewrite_adds_flags_only_when_enabled`.
- `tls12_cipher_allowlist_is_applied_only_with_fallback`.

## Exit criteria

- The YARA missing-IP counter is zero in a router-level test.
- A response to a disallowed `Origin` carries no `Access-Control-Allow-Origin`.
- `configtest` rejects `skip_verify` without a reason and an unknown cipher
  name.
- `/health` distinguishes the three OCSP states.
- `docs/CONFIGURATION.md` and `docs/API_REFERENCE.md` carry the new tables.

## Risks and non-goals

- **CORS is a behaviour change.** Sites that relied on the blind echo and a
  browser that sends no `Origin` are unaffected; sites that relied on the echo
  for an unlisted origin now get no header. Changelog and upgrade note.
- **Cookie rewriting.** Off by default for a reason; an opt-in that breaks a
  legacy app is the operator's explicit choice.
- **Non-goal: CSRF posture of the admin panel.** Not touched here.
- **Non-goal: admin auth bootstrap ordering.** The exemption is deliberate.
