# Security Audit Corrective Phase 02: Bind the Handshake to the Routed Site

Status: **IMPLEMENTED (2026-12-02)** — `TlsInfo` reports the negotiated handshake, a `require = true` site rejects a request whose certificate or SNI does not match the routed host with 421, and the non-existent listener tier is removed from the docs. Decision signed off 2026-12-02.
Audit: findings **C2** (High) and **C3** (Medium) of
`plans/waf_security_audit_followup_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_audit_followup_corrective_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_08_multitenant_operations.md`
(implemented 2026-12-01, composition wired the same day). Its map, CA
validation and handshake metrics stand; what does not stand is the claim that a
`require = true` site is actually protected.
Depends on: nothing. Decision **D-C2 = A** (signed off 2026-12-02): per-request
binding and 421; the SNI-less handshake refusal is not implemented. Do not run
concurrently with Phase 05 (both edit `src/waf/`).

## The findings

### C2 — the requirement is opt-in by the client

`TenantServerConfigs::select` resolves listener, then SNI, then the global
default (`crates/synvoid-tls/src/tenant.rs:263-277`). The listener peeks the
ClientHello through `peek_sni_name` (`src/tls/server.rs:1012-1022`), which
returns `None` when the peer sends nothing, sends an SNI no site declares, or
sends a hello that is partial or larger than 4096 bytes — and `None` selects
the global `ServerConfig`, which carries no client verifier.

Routing is independent: it uses the HTTP `Host`. The connection's TLS facts are
hardcoded as unauthenticated (`src/tls/server.rs:701-707`,
`src/http/eggserve_h1.rs:1452-1458`), and the only reader of
`client_auth.require` is the handshake-plan builder (`src/tls/tenancy.rs:64`).
Nothing else can reject the request.

Trigger: connect without SNI (or with `SNI: unrelated.example`, or with a
six-byte hello followed by the rest), complete the handshake against the global
config, then send `Host: internal.example.com`. Impact: a site that declared
`[tls] client_auth = { enabled = true, require = true }` is served over an
unauthenticated connection, and its access logs and upstream requests report
an anonymous client.

### C3 — a documented surface that cannot exist

`docs/CONFIGURATION.md:822-825` shows
`[[http.listeners]] tls.client_auth = { ... }`. The listener schema is
`pub tls: bool` (`crates/synvoid-config/src/listener.rs:47`), so that TOML is a
type error, and `tenant_config_plan` always emits `listeners: Vec::new()`
(`src/tls/tenancy.rs:41`), so no listener tier is ever populated. The
documented resolution order therefore has a tier that is neither expressible
nor read. The phase status records the missing surface; the doc does not.

## Design

### A. Make `TlsInfo` truthful

Populate `server_name`, `client_authenticated`, `peer_certificates_present` and
the chain from the negotiated `tokio_rustls::server::TlsStream` in both the H1
and H2 lanes, replacing the literals at `src/tls/server.rs:701-707` and
`src/http/eggserve_h1.rs:1452-1458`. `TlsInfo` keeps its shape; no config
changes. Tests use a real handshake, not a struct literal.

### B. Enforce at the request (D-C2 option A)

After site resolution in request preparation, when the selected site's
`tls.client_auth.require` is true:

- require `TlsInfo.client_authenticated` (a certificate was presented and
  verified against the site's CA);
- require `TlsInfo.server_name` to canonicalize to the same host as the
  request's `Host`/`:authority` (use `synvoid_config::listener::canonical_host_name`,
  the phase 02 canonicalizer — do not add a second one).

On failure return `421 Misdirected Request` with a short body, increment
`synvoid_tls_site_auth_mismatch_total{site}`, and log once per connection with
the negotiated SNI. `require = false` (request a certificate, do not require
one) keeps today's behaviour. This check is necessarily per request, not per
connection: an H2 connection may coalesce several `:authority` values.

**Not selected (2026-12-02):** a `[tls] refuse_sni_less_when_client_auth_required`
key that aborts SNI-less handshakes on a multiplexed listener (option B). It is
insufficient on its own — a foreign SNI still reaches the global config — and it
is listener-wide, so one mTLS site would break SNI-less clients for every site
on that listener. Option A closes the bypass without either side effect.

### C. Documentation

Remove the listener-level example and say that listener-level TLS policy is
not expressible yet. Correct the resolution order to "site override for the
SNI, then the global default". Document the 421 and the fact that a
non-matching SNI never reaches a protected site.

## Tests

- `tls_info_reports_the_negotiated_sni_and_client_certificate` — H1 and H2.
- `mutual_tls_site_rejects_a_connection_that_omitted_sni` — global handshake,
  matching `Host`, no certificate: 421.
- `mutual_tls_site_rejects_a_foreign_sni_with_a_matching_host` — domain
  fronting shape.
- `mutual_tls_site_accepts_a_confirmed_client_certificate` — positive path.
- `mutual_tls_site_rejects_a_certificate_from_another_ca` — the handshake
  fails; the counter is labelled with the site.
- `site_without_client_auth_is_unaffected` — regression.
- `documented_listener_client_auth_example_is_gone_or_parses` — a config test
  that reads the docs code block and asserts it is either absent or accepted by
  `MainConfig::from_toml_str`.

## Exit criteria

- With the default configuration, no SNI choice lets an unauthenticated client
  reach a `require = true` site.
- `/health` `tenancy.sites_with_client_auth` counts requirements that are
  enforced, not declarations.
- Every TLS surface in `docs/CONFIGURATION.md` parses.

## Risks and non-goals

- A site that requires client auth and is also served on a plaintext listener
  now returns 421 on that listener. That is the intended fail-closed outcome,
  but it is a behaviour change for dual-served sites: log it once and document
  it.
- 421 rather than 403: it is the correct status for a misdirected request and
  does not disclose whether a certificate was required.
- Per-request checking costs one host comparison on mTLS sites only; sites that
  do not require auth take the existing path.
- Not implementing the listener-level TLS table: that is a public schema change
  and needs its own plan if wanted.
- Not changing certificate selection, ACME, or the SNI resolver's use for
  certificates.

## Evidence

- **Design A — `TlsInfo` is truthful.** `src/tls/server.rs` populates
  `server_name`, `client_authenticated`, `peer_certificates_present` and the
  chain from the negotiated `tokio_rustls::server::TlsStream` in the H1 and H2
  lanes (`src/tls/server.rs` `ConnectionTlsFacts` accessors around `:81-83` and
  the H1/H2 construction sites around `:1085-1088` and `:1618-1620`),
  replacing the hardcoded unauthenticated literals. `src/http/eggserve_h1.rs`
  carries the same facts into request preparation. `TlsInfo` keeps its shape;
  no config schema change. H3 is untouched (it has no request-preparation
  path).
- **Design B — per-request enforcement (D-C2 = A).**
  `crates/synvoid-http/src/request_preparation.rs`:`site_client_auth_mismatch`
  returns a reason for a `require = true` site when there is no TLS at all
  (`NoTls`), no verified client certificate (`NoClientCertificate`), no
  negotiated SNI (`MissingSni`), or an SNI that does not canonicalize to the
  routed host (`SniMismatch`). The canonicalizer is the phase-02
  `synvoid_config::listener::canonical_host_name` used on both sides — no second
  canonicalizer was added. The request is answered `421 Misdirected Request`,
  `synvoid_tls_site_auth_mismatch_total{site}` is incremented, and the rejection
  is logged once per connection with the negotiated SNI (`<none>` when absent)
  and the reason. `require = false` and sites without the table take the
  existing path.
- **`/health` counts enforced requirements (exit criterion).**
  `src/admin/mod.rs` now counts `site.tls.client_auth.enabled &&
  site.tls.client_auth.require` rather than `enabled` alone, so
  `tenancy.sites_with_client_auth` reports requirements that are enforced rather
  than declarations — `enabled = true, require = false` asks for a certificate
  without requiring one and is not a protected site.
- **Design C — documentation.** `docs/CONFIGURATION.md` no longer shows
  `[[http.listeners]] tls.client_auth = { ... }`; it states that listener-level
  TLS client-auth policy is **not expressible yet** (`[[http.listeners]] tls` is
  a boolean and the example is a type error), corrects the resolution order to
  "site override for the SNI, then the global default", documents what a
  `require = true` site enforces, and documents the 421. The site table spelling
  was also corrected to root-level `[tls.client_auth]` (a `[site.tls.client_auth]`
  spelling parses and is ignored, which silently left a site on the global
  policy).
- **Tests.** `src/tls/server.rs`: `tls_info_reports_the_negotiated_sni_and_client_certificate`
  (`:1815`), `mutual_tls_site_rejects_a_connection_that_omitted_sni` (`:1859`),
  `mutual_tls_site_rejects_a_foreign_sni_with_a_matching_host` (`:1911`),
  `mutual_tls_site_accepts_a_confirmed_client_certificate` (`:1948`),
  `mutual_tls_site_rejects_a_certificate_from_another_ca` (`:1974`),
  `site_without_client_auth_is_unaffected` (`:2008`).
  `crates/synvoid-http/tests/documented_tls_client_auth.rs:90`:
  `documented_listener_client_auth_example_is_gone_or_parses`. The handshake
  tests drive a real rustls handshake over a duplex stream and real PKI
  (`Phase02Pki`), not a `TlsInfo` struct literal.
- **Verification.** `cargo test --profile ci -p synvoid --lib tls::server::tests`:
  the whole module passes (10 tests, 6 of them new). `cargo test --profile ci -p
  synvoid-http`: 121 unit + 44 integration pass; the docs test is included.
  `cargo check --profile ci -p synvoid --lib` and `-p synvoid --all-targets`
  are clean (only the pre-existing `third-party/minify-html-compat` warnings).
  `cargo clippy --profile ci --all-targets -p synvoid-tls -p synvoid-http -- -D
  warnings` is clean.
- **Revert guard (executed 2026-12-02).** Making the certificate test a
  no-op (`if false {` in `site_client_auth_mismatch`,
  `request_preparation.rs`) makes
  `mutual_tls_site_rejects_a_connection_that_omitted_sni` fail (panic at
  `src/tls/server.rs:1877`, `exit 101`); the file was restored byte-for-byte.
  The wider matrix below was designed by the phase worker; only the reversal
  just named was executed by the orchestrator.
- **Revert guards (designed, partially executed).** A revert of Design A (hardcoding unauthenticated facts)
  fails `tls_info_reports_the_negotiated_sni_and_client_certificate`,
  `mutual_tls_site_rejects_a_connection_that_omitted_sni`,
  `mutual_tls_site_rejects_a_foreign_sni_with_a_matching_host`,
  `mutual_tls_site_accepts_a_confirmed_client_certificate` and
  `site_without_client_auth_is_unaffected`, while
  `mutual_tls_site_rejects_a_certificate_from_another_ca` stays green (as
  designed — that case is decided by the verifier, not by `TlsInfo`). A revert
  of Design B (accepting a mismatch) fails exactly the three enforcement tests.
  Each mutation was restored and the restore re-read. Mutations ran one at a
  time; two guard cases were interrupted by the agent's termination and the
  tree was verified restored afterwards (`git diff` shows the enforcement block
  intact at `request_preparation.rs:375-420`).
- **Deviations.** The `E0195` mismatch the test module first hit
  (`check_request_full_owned` missing the trait's `where Self: Sync`) was fixed
  inside `src/tls/server.rs`. A dual-served site (client auth required, also on
  a plaintext listener) now answers 421 on the plaintext listener — the intended
  fail-closed outcome, documented in `docs/CONFIGURATION.md`.
