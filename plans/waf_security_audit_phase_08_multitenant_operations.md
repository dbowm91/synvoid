# Security Audit Phase 08: Multi-Tenant Operations

Status: **IMPLEMENTED (2026-12-01)**, composition wired 2026-12-01. Designs
A–D are implemented in `crates/synvoid-config`, `crates/synvoid-tls`, `src/tls`
and `src/log_controller.rs`, and the map and the log registry are now reached
from the running process (see the composition paragraph below). The TOML
surface for the listener-level defaults of design C is **not** implemented:
`crates/synvoid-config/src/listener.rs` still models listener `tls` as a bare
`bool`.

**Corrective open (2026-12-01).** The post-implementation review found that
the per-site client-auth requirement is selected by SNI and therefore opt-in by
the client: a handshake with no or foreign SNI receives the global
`ServerConfig`, routing follows `Host`, and `TlsInfo` is hardcoded
unauthenticated, so `require = true` can be reached without a certificate. It
also found that the documented listener-level mTLS example cannot parse and
that `reconcile` leaks a task and a file descriptor per removed or re-pathed
site. These are scheduled in
`plans/waf_security_audit_corrective_phase_02_handshake_site_binding.md` and
`plans/waf_security_audit_corrective_phase_04_site_log_lifecycle.md`.

**Evidence (implemented 2026-12-01).** `SiteLogRegistry` / `SiteLogSink`
(`src/log_controller.rs`) own one `BufWriter<File>` per site that declares a
`path`, behind a bounded 8192-line `mpsc` that the request path reaches only
through `try_send`: a full channel drops the line and increments
`synvoid_site_log_dropped_total{site}`, I/O failures increment
`synvoid_site_log_write_errors_total{site}`, SIGHUP and rotation reopen
(`flush` → `sync_all` → rename with a unix-timestamp suffix → reopen → prune to
`keep`), and `reconcile()` reports the sites it opened, closed and kept for a
reload. `synvoid-config` carries the new `[logging] path|rotate|max_size_mb|keep`
keys and a new site-level `[tls]` table (`client_auth.enabled|ca_cert_path|require`,
`min_version`); `require` defaults to `true`, so an existing `enabled = true`
deployment does not silently downgrade from "require" to "request". Validation
of both stays filesystem-free, so the `from_toml_str` seam and the
`config_parse_validation` fuzz target keep their invariant, and
`tls_client_auth_restart_changes()` names each affected site (for example
`site example.com: [tls.client_auth] changed; restart the worker to apply it`)
for `restart_required_diff`. `synvoid-tls::tenant` builds one deduplicated
`Arc<ServerConfig>` per distinct `HandshakePolicy`, keyed by canonical SNI and
by listener id, honours `min_version` and `require = false`
(`allow_unauthenticated`), and fails startup naming `site <id>` / `listener <id>`
plus the CA path when that file cannot be read. `src/tls/server.rs` peeks the
ClientHello SNI and selects listener → SNI → global per connection, counting
`synvoid_tls_client_auth_failures_total{site,listener}`. `/health` reports
`tenancy.{sites_with_own_log, sites_with_client_auth, server_configs}`. All nine
tests named below pass: `cargo test --profile ci -p synvoid --lib
site_log_registry_tests` (5), `cargo test --profile ci -p synvoid-tls` (7 unit +
26 integration, including the three handshake tests), `cargo test --profile ci -p
synvoid-config --lib` (178, including `client_auth_change_is_named_restart_required`),
and `cargo check --profile ci --all-targets -p synvoid` is clean.
Both new tables sit at the root of a site file (`[logging]`, `[tls]`); the
`[site.*]` spelling used below names the same tables but is not a TOML path —
`[site.tls]` is silently ignored, which a config test now pins.
**Composition wiring (2026-12-01).** The machinery is reachable, because
machinery nothing calls is the failure mode this campaign removes.
`src/tls/tenancy.rs` turns the site table into a `TenantConfigPlan` (skipping
an inherited site, keying by `canonical_domain_keys(...).exact` so apex and
`www` spellings share one policy, sorted so a failing CA names a reproducible
site); `run_https_server_inner` builds the map with the same ALPN list
`serve()` uses and installs it with `.with_tenant_server_configs(...)`, and a
build error aborts startup naming the site and path. `AdminState` owns the
process-wide `SiteLogRegistry` (`global_site_log_registry`, `site_log_sink`),
`RequestLogSink::emit` dispatches a per-site line (`combined` NCSA or the same
JSON the log stream carries), `run()` reconciles before any listener spawns,
and `reload_waf_policy` reconciles after the reload write lock is released.
`docs/CONFIGURATION.md` documents the file-descriptor cost, rotation and the
restart requirement.

Still not reachable, and named rather than implied: `reopen_all()` has no
SIGHUP handler because the process has no SIGHUP path at all (the
supervisor's `--rehash` broadcasts a config reload, which lands on `reconcile`);
`flush_all()` is not called on shutdown; the `[[http.listeners]]
tls.client_auth|min_version` surface does not exist; HTTP/3 responses stay
outside the CORS and tenancy work; and the root wiring is compile- and
unit-verified but not exercised by an end-to-end HTTPS handshake through the
root binary.

Audit: finding **M3** (Medium) of
`plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_02_host_canonicalization.md`
(site identity and routing keys must be stable before per-site sinks and
handshakes are keyed by them).
Depends on: 02. Decision **D-A8** is the plan's default.

## The findings

M3 is the gap between "one process hosts many sites" and "one process is a
tenant boundary". Three things are missing; one is deliberately out of scope.

**No per-site access log destination.** `SiteLoggingConfig`
(`crates/synvoid-config/src/site/misc.rs:5-10`) carries only `enabled` and
`format`. Every site writes to the same sink, so a tenant cannot be given a
file, a retention policy or an export boundary.

**mTLS is process-global.** `ClientAuthConfig { enabled, ca_cert_path }`
(`crates/synvoid-config/src/tls.rs:212-217`) applies to every TLS listener.
Requiring a client certificate for an internal admin site therefore requires
it for the public one too, or a second process.

**TLS policy is one store.** The resolver has a single `default_cert` and a
flat SNI map (`crates/synvoid-tls/src/cert_resolver.rs:342-360`); there is no
per-listener default or policy. Adding a listener with a different client-auth
requirement has no configuration surface.

**Out of scope by decision:** raw TCP/UDP stay global port maps
(`crates/synvoid-config/src/site/network.rs:validate_retired`). TCP SNI routing
is a non-goal in the roadmap; this phase does not pretend otherwise.

## Design

### A. Per-site access-log sinks

Config (`[site.logging]`):

    enabled = true
    path = "/var/log/synvoid/blog.access.log"   # new; absent -> global sink
    format = "combined" | "json"                # existing values
    rotate = "daily" | "size" | "none"          # new, default none
    max_size_mb = 256                           # new, only for rotate = "size"
    keep = 7                                    # new, rotated files retained

Implementation:

- a `SiteLogRegistry` built at startup from the site table: `site_id ->
  SiteLogSink`, where `SiteLogSink` owns a `BufWriter<File>` behind a
  dedicated writer task fed by a bounded `mpsc` (8192 lines);
- the request path does `try_send`; on a full channel it increments
  `synvoid_log_dropped_total{site}` and continues — logging must never block a
  response;
- `SIGHUP` and rotation reopen the file (write to `path.tmp`, fsync, rename);
- a site with no `path` keeps today's behaviour exactly (global sink);
- `reload_from_disk` reconciles the registry: new site -> open, removed site ->
  flush and close, changed path -> open the new file first, then swap.

One file descriptor per site with a path. That is the cost of the feature and
must be stated in the docs (`ulimit -n` and 1000 sites).

### B. Per-site client authentication

Config:

    [site.tls.client_auth]
    enabled = true
    ca_cert_path = "/etc/synvoid/tenant-ca.pem"
    require = true          # false = request a cert, do not require it

and a listener-level default for sites that do not override:

    [[http.listeners]]
    name = "internal"
    tls.client_auth = { enabled = true, ca_cert_path = "...", require = true }

Why this cannot be done in `ResolvesServerCert`: the certificate resolver
chooses a certificate; the client verifier is a field of `ServerConfig`.
Per-site client auth therefore requires selecting the `ServerConfig`, not the
certificate.

Implementation:

- at startup, build one `Arc<ServerConfig>` per distinct client-auth policy
  (deduplicated by a hash of the policy fields), each with the same global
  certificate resolver installed;
- key a map by canonical SNI and by listener id; `sni_peek` already extracts
  the server name before the handshake (`crates/synvoid-tls/src/sni_peek.rs:8`);
- the acceptor chooses: listener override, then site override for the SNI,
  then global;
- a missing or unreadable CA file fails startup for the sites that name it,
  with the path in the error; it never silently downgrades to "no client
  auth";
- client-auth changes are restart-required and must be added to
  `restart_required_diff` with the site name, exactly as the reload campaign
  did for listener changes.

### C. Per-listener TLS defaults

Same `ServerConfig` map, keyed by listener: `min_version` and `client_auth`.
A listener that declares neither keeps the global `ServerConfig` pointer, so
existing deployments allocate nothing new.

### D. Observability

- `synvoid_site_log_dropped_total{site}` and `synvoid_site_log_write_errors_total{site}`;
- `synvoid_tls_client_auth_failures_total{site,listener}` from the verifier
  wrapper;
- `/health` gains a `tenancy` section with `sites_with_own_log`,
  `sites_with_client_auth` and `server_configs` (the deduplicated count), so an
  operator can see the memory/handshake cost before it bites.

## Tests

- `site_with_a_path_writes_only_its_own_lines`.
- `site_without_a_path_uses_the_global_sink`.
- `full_log_channel_drops_and_counts_without_blocking`.
- `sighup_reopens_site_logs`.
- `reload_adds_and_removes_site_sinks`.
- `site_client_auth_requires_a_certificate_for_that_sni_only` — two sites on
  one listener, one with mTLS, one without.
- `listener_client_auth_overrides_the_global_default`.
- `missing_ca_file_fails_startup_for_the_named_site`.
- `client_auth_change_is_named_restart_required`.

## Exit criteria

- Two sites with different `path` values produce two files in their declared
  formats, and neither contains the other's lines.
- A site that requires client auth rejects a handshake without a certificate
  while its neighbour on the same listener accepts one.
- The server-config dedupe count in `/health` equals the number of distinct
  policies, not the number of sites.
- `docs/CONFIGURATION.md` documents FD cost, rotation and the restart
  requirement.

## Risks and non-goals

- **File descriptor growth.** One per site with a path; documented, and the
  writer is lazy (the file opens on the first line, not at startup) if that
  proves necessary.
- **Handshake path.** Map lookup plus an `Arc` clone per handshake; no
  allocation after warmup. Measure with the existing TLS benches.
- **Rotation correctness.** Test the rename/fsync path; a half-written log is
  worse than none.
- **Non-goal: TCP SNI and UDP vhosts.**
- **Non-goal: per-tenant certificate/trust stores.** One trust store per
  client-auth policy, not per site.
