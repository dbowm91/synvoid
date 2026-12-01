# Security Audit Phase 02: Host Canonicalization and Vhost Keying

Status: **IMPLEMENTED (2026-12-01)**, corrective applied 2026-12-01.
Audit: findings **M1** (High) and **S6c**, **O5**, **O6** of
`plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_reload_truthfulness_phase_01_reload_application.md`
(implemented; site pruning and re-keying live there and must keep working).
Depends on: nothing. Decision **D-A2** is the plan's default.

**Corrective (2026-12-01).** An independent review of the implementation found
three defects, all closed before the phase was accepted:

1. `update_sites` rebuilt the global tables but left the per-listener ones
   stale, so a caller with listener-scoped routing could be served the
   previous site's upstream. It had no production caller and could not rebuild
   all tables, so it was deleted; the reload path builds a replacement
   `Router`, whose constructor rebuilds every table and whose new epoch
   invalidates every memo. `route_memo_is_invalidated_by_reload` now exercises
   that shape.
2. `www.` expansion was applied to IP literals, fabricating `www.127.0.0.1`
   and making two distinct literal hosts collide. Expansion now skips a
   canonical key that parses as `IpAddr`
   (`crates/synvoid-config/src/listener.rs`, `canonical_domain_keys`), pinned
   by `ip_literal_domains_do_not_expand_www`.
3. Unroutable declared domains were silently skipped, so `example.com:notaport`
   or `*example.com` produced a site with no keys and a green `configtest`.
   `canonical_domain_key` (`crates/synvoid-config/src/listener.rs`) now rejects
   a bad port, a non-`*.`/`.` wildcard shape, `userinfo@`, brackets and
   whitespace, and `validate_declared_domains` rejects an empty key set;
   pinned by `declared_domains_that_cannot_route_are_rejected`.

**Evidence (implemented 2026-12-01).**
One canonicalizer — `synvoid_config::listener::{canonical_authority,
canonical_host_name}` (`crates/synvoid-config/src/listener.rs:196`, `:222`) —
applies the §A rules once, and `synvoid_http::CanonicalAuthority` is its
re-export. `ValidatedAuthority { host, port }`
(`crates/synvoid-http/src/framing.rs:241`) and `RequestMetadata`
(`crates/synvoid-http/src/request_parse.rs:38`) carry the canonical pair, and
`crates/synvoid-http/src/request_preparation.rs:178` routes with
`Router::route_canonical`, which allocates nothing on the exact-match path
(listener tables are keyed by `String`, `router.rs:64`, so the listener lookup
borrows the request's name instead of building a `ListenerId` per request).
Key building is `canonical_domain_keys`
(`crates/synvoid-config/src/listener.rs:519`), shared by the router
(`crates/synvoid-proxy/src/router.rs:299`) and by collision validation
(`:575`, called at `:929`). The reversed `matchit` router,
`reverse_domain_for_router` and the `Arc::from` lookup are deleted in favour
of `lookup` (`router.rs:472`) over `HashMap<Arc<str>, _>` plus the suffix
walk, with `WildcardKind` (`router.rs:18`) encoding `*.example.com` = one
label and `.example.com` = any depth. `RouteMemo` (`router.rs:1379`) carries
the router epoch (`:193`) and is consumed through `route_with_memo`
(`:1223`); `update_sites` (`:1313`) bumps the epoch and no longer clears
`listener_tables`.
Tests: `router::tests::{route_matches_host_with_port,
route_matches_ipv6_literal_with_port, route_ignores_trailing_dot_and_case,
route_keeps_www_equivalence, wildcard_matches_one_label_and_suffix_matches_many,
route_memo_is_invalidated_by_reload, route_memo_is_keyed_by_path}`;
`listener::tests::{config_rejects_apex_and_www_collision,
config_dedupes_port_variants, apex_and_www_on_distinct_listeners_is_allowed,
canonical_authority_applies_phase_02_rules,
canonical_host_name_keeps_wildcards_and_drops_ports,
canonical_domain_keys_separate_wildcard_depth}`;
`framing::tests::{absolute_form_agrees_with_canonical_host_and_port,
host_header_is_canonicalized_once, ipv6_literal_authority_loses_brackets,
malformed_authority_rejected}`;
`request_parse::tests::{metadata_host_is_canonical_and_keeps_the_port_beside_it,
metadata_falls_back_to_the_absolute_form_authority,
metadata_host_is_empty_without_any_authority}`.
Deviations: (a) the canonicalizer lives in `synvoid-config` rather than
`synvoid-http`, because `synvoid-proxy` cannot depend on `synvoid-http` and
validation must not drift from routing, so `synvoid_http::CanonicalAuthority`
is a re-export; (b) the memo key is `(host, path, listener)` rather than host
alone — `RouteTarget` is path-dependent (`site.upstream` routes, location
backends), so a host-only memo could serve another path's upstream; (c)
`route_with_memo` is implemented and tested but not yet threaded through the
connection lanes, so O6 is landed at the routing API and not yet wired into
`prepare_request_preflight`; (d) the `benchmarks/multi_service` `vhost-1000`
comparison was not run in this session.

## The findings

**M1 — the port is part of the routing key.** Two functions disagree about
what a host is:

    // crates/synvoid-proxy/src/router.rs:409
    fn clean_domain(domain: &str) -> String {
        domain.trim_start_matches("www.").to_lowercase()
    }

    // crates/synvoid-http/src/request_parse.rs:40-45
    let host = parts.headers.get("host")...  // raw, port included

`validate_host_authority` (`crates/synvoid-http/src/framing.rs:273-327`)
parses host and port separately to compare `Host` against the URI authority,
then returns `ValidatedAuthority { host: header_host }` with the port still
attached, and `extract_request_metadata` reads the header again. Nothing
strips it before the exact-match `HashMap`.

Verified live against the running instance (read-only GETs):

| Request | Status |
|---|---|
| `Host: bench.test` | 200 |
| `Host: bench.test:8082` | **404** |
| `Host: blog.test` | 200 |
| `Host: blog.test:8082` | 200 (the config lists every `:8082` variant) |
| `Host: localhost:8082` | 200 (same reason) |

The operator's workaround is visible in the shipped config: one site
enumerates `192.168.182.143:8082`, `127.0.0.1:8082`, `localhost:8082` and the
rest beside their portless forms. Any forgotten variant is a silent 404, and
`site_id()` is the first domain (`crates/synvoid-config/src/site/mod.rs:222`),
so the duplicated entries also decide the site id.

**S6c — `www.` is stripped on both sides, so apex and `www` collide.**
`build_domain_map_entry` cleans config domains the same way
(`router.rs:294-299`). A site with `domains = ["www.example.com"]` matches
`example.com` requests, and two sites that declare the apex and the `www` name
insert the same key — `HashMap::insert` means last one wins, silently, and
`validate_site_membership` only rejects identical *first* domains.

**O5/O6 — every request pays for the lookup.**
`route_with_table` allocates a `String` (`clean_domain`), an `Arc<str>` for a
lookup that accepts `&str` (`router.rs:1114`), and, on a wildcard miss, a
reversed `String` (`:1117`). Keep-alive clients repeat the same `Host` and
re-walk the same tables per request.

## Design

### A. One canonical host, produced at parse time

Add to `crates/synvoid-http`:

    pub struct CanonicalAuthority {
        pub host: String,        // lowercase, no port, no brackets, no trailing dot
        pub port: Option<u16>,   // for logs, redirects, alt-svc decisions
    }

Rules, applied once in `validate_host_authority` and reused by
`extract_request_metadata`:

- strip `userinfo@` (already done for comparison);
- strip IPv6 brackets and keep the bare address (`[::1]:8443` -> `::1`);
- strip a single trailing dot (`example.com.` -> `example.com`);
- ASCII-lowercase;
- split the port with the existing `split_host_port` helper and validate it;
- **do not** strip `www.` here. The equivalence moves to key building (B) so
  the raw name stays available for logging and for the collision check.

`ValidatedAuthority.host` becomes the canonical host, and the port is carried
beside it. `extract_request_metadata` returns the canonical pair instead of
re-reading the header. The framing Host/authority conflict check keeps using
the split form it already has.

### B. Canonical keys at build time

`build_domain_map_entry` and `update_sites` share one helper:

    fn canonical_site_domains(site: &SiteConfig) -> Vec<Arc<str>>

- strip port, brackets, trailing dot, lowercase (same rules as A);
- keep the `www.` equivalence by registering **both** forms as keys for the
  same site when the declared name starts with `www.`, and the plain form plus
  the `www.` form when it does not — that reproduces today's matching without
  rewriting the host into a lie;
- dedupe within the site (this is what makes today's `:8082` entries
  redundant rather than required).

Wildcard entries (`*.example.com`, `.example.com`) keep their existing
semantics and are canonicalized the same way.

### C. Reject collisions instead of letting the map decide

Extend site validation (`crates/synvoid-config/src/listener.rs`) to build the
same canonical key set for every site and fail when two sites claim one key.
The error names both sites and the key, for example:

    dedupe: site "blog.test" and site "www.blog.test" both claim "blog.test";
    declare one of them or split the listeners

This is operator-visible: a config that today starts and silently loses a site
now fails `configtest`. Record it in `CHANGELOG.md` and `docs/UPGRADE.md`.

### D. Lookup without allocation or reversal

Replace the exact map + reversed `matchit` walk in `route_with_table` with:

1. `exact.get(host)` — `HashMap<Arc<str>, _>` borrows `&str`, no `Arc` alloc;
2. suffix walk: for `a.b.example.com` try `a.b.example.com`, `b.example.com`,
   `example.com` in a `HashMap<Arc<str>, (Arc<SiteConfig>, WildcardKind)>`,
   longest first, where `WildcardKind` distinguishes `*.example.com` (one
   label) from `.example.com` (any depth);
3. per-listener default site;
4. fallback route.

The walk slices the canonical host; it allocates nothing. The reversed
`matchit` router and `reverse_domain_for_router` are deleted, not kept as a
parallel path.

### E. Per-connection route memo (O6)

Keep the resolved `RouteTarget` for the connection together with the router
epoch:

    route_memo: Option<(u64 /* epoch */, Arc<RouteTarget>)>

The epoch increments in the same place the router is rebuilt on reload. A miss
or an epoch change falls through to D. This removes the routing layer from the
steady-state profile for keep-alive traffic without introducing a shared cache
that would need its own invalidation.

### F. What does not change

- `site_id()` stays the declared first domain, so existing site ids, metrics
  and admin URLs are untouched.
- Listener membership semantics are untouched.
- `update_sites` keeps its full rebuild; its `listener_tables.clear()` should
  be deleted in this phase because the function has no production caller and
  a future caller would silently route nothing.

## Tests

- `route_matches_host_with_port` — `example.com:8443`, `example.com:80`,
  `example.com` all hit the same site.
- `route_matches_ipv6_literal_with_port` — `[::1]:8443` and `[::1]`.
- `route_ignores_trailing_dot_and_case`.
- `route_keeps_www_equivalence` — site declared as `example.com` answers
  `www.example.com` and the reverse.
- `config_rejects_apex_and_www_collision` — error names both sites.
- `config_dedupes_port_variants` — `example.com` and `example.com:8080` in one
  site produce one key and no error.
- `wildcard_matches_one_label_and_suffix_matches_many` — pins D's semantics.
- `route_memo_is_invalidated_by_reload`.
- `benchmarks/multi_service` `vhost-1000` shows no regression versus the
  recorded 2026-11-11 baseline (same host, same profile).

## Exit criteria

- The live probe that found the defect returns 200 for
  `Host: bench.test:8082` against a site that declares only `bench.test`.
- `configtest` fails a configuration that relies on the collision.
- No allocation on the exact-match path (verified by inspection; the
  `Arc::from` at `router.rs:1114` is gone).
- `cargo xtask verify` green.

## Risks and non-goals

- **Behaviour change.** Configs that declare `www` and apex as separate sites
  now fail validation. This is the point, but it must be called out in the
  upgrade guide.
- **Wildcard parity.** The suffix walk must match `matchit` semantics exactly;
  the test matrix above is the guard. If parity proves hard, keep `matchit`
  for wildcards only and still remove the exact-path allocations.
- **Non-goal: listener rebinding.** `Host` on a different port still routes
  through the listener that accepted it; there is no cross-listener fallback.

