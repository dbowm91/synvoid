# Reload Phase 05: Supply the ASN Provider

Status: **IMPLEMENTED (2026-11-30)**.
Audit: finding **R8** (Medium) of
`plans/waf_reload_truthfulness_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_reload_truthfulness_corrective_roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_phase_06_asn_enforcement.md` (the
pipeline and health states are correct; this phase supplies the provider that
phase left to the caller).
Depends on: Phase 01 (the reload must rebuild from a real `main.toml` for a
`[geoip]` edit to reach the projection). Decision **D-R5** (build the provider
from `[geoip]`; keep `no_geoip` only when absent or unloadable) is implemented
as written.

**Evidence (implemented 2026-11-30).** `waf_policy_parts_from` now builds the
provider from `main_config.geoip` (`GeoIpManager::new(…, &[], None)`) and
records a `ProviderIdentity` (configured path, file length + mtime, normalised
country lists) in `WafPolicyParts.geoip_identity`; an `enabled` `[geoip]` that
yields no provider is counted
(`synvoid_waf_asn_provider_load_failed_total`) and warned with the path. The
identity travels through `WafCoreConfig` into
`assembly::assemble_traffic_controls` and `AsnTracker::new(config, geoip,
identity)`; `WafCore::rebuild` carries the tracker only when both the ASN
config and the identity are unchanged, logging the reset when either changed.
`WafCore::asn_enforcement_state()` reports `active` only when the provider can
answer (list-only, or a configured database that loaded) and `no_geoip` for an
absent provider **or** a configured database that failed to load — the latter
also fires the `synvoid_waf_asn_provider_load_failed_total` counter and a
warning naming the path, because `GeoIpManager::new` returns a provider even
when the database is unparseable. `WafCore::asn_provider_database()` reports the
database path, `<path> (not loaded)` or `list-only`, and `/health` exposes it as
`waf.asn_provider_database`; `docs/CONFIGURATION.md`, `docs/API_REFERENCE.md`
and `docs/FEATURE_STATUS.md` describe the same database. Evidence:
`cargo test -p synvoid --lib --profile ci waf::reload_tests` — 19 passed,
including `waf_policy_parts_from_projects_geoip_enabled_and_path`,
`configured_but_unloadable_geoip_reports_no_geoip` (garbage database → state
`no_geoip`, label `<path> (not loaded)`),
`asn_enabled_without_geoip_still_reports_no_geoip` (control), 
`provider_without_a_database_counts_unknown_asn` (list-only → `active`),
`reload_carries_the_tracker_when_the_provider_is_unchanged` and
`reload_resets_windows_when_the_database_identity_changes`. Known limits,
recorded rather than hidden: per-request classification still reports
`UnknownAsn` for an unloaded database (the provider object exists and the
lookup failed; counted and fail-open) while health reports `no_geoip`; a
real MaxMind fixture is not available, so the identity/label logic for a
loaded database is unit-tested directly
(`provider_identity_distinguishes_loaded_from_unloadable`) while an actual ASN
lookup against a loaded database remains untested; and a same-length, same-mtime database rewrite is invisible to the
metadata identity until the next change.

## The finding

**R8 — the pipeline is wired to a provider that no production path supplies.**
`waf_policy_parts_from` hardcodes `geoip: None`
(`src/waf/mod.rs:396`). Every production constructor goes through it —
`src/server/resources.rs:322-336` at startup,
`src/server/mod.rs:853` on the shared reload, the IPC branch (removed by Phase
02), and `src/worker/connection.rs:35`. The only place an
`Arc<GeoIpManager>` is built for the WAF is the test seam at
`src/waf/mod.rs:2019-2027`. DNS builds one for its own lookup
(`src/server/resources.rs:198-200`), but it is not passed to the WAF.

Consequences:

- `check_asn` always takes the `NoProvider` path and fails open with
  `synvoid_waf_asn_lookup_failed_total{reason="no_provider"}`. That part is
  truthful.
- `asn_enforcement_state()` reports `no_geoip`
  (`src/waf/mod.rs`, `assemble_traffic_controls`), even when the operator has
  configured `[geoip] enabled = true` with `database_path`, `block_countries`
  or `allow_countries`. `/health` then tells the operator the opposite of what
  their config says, and no ASN threshold can ever fire.
- The closed campaign's exit criterion ("a configured ASN threshold either
  enforces, or `/health` says why it cannot") is met only in the letter: health
  says `no_geoip` for every configuration, including the ones that should not
  be in that state.

The Phase 06 plan recorded this as out of scope ("Changing GeoIP database
provisioning", `phase_06:185`). That was a reasonable boundary for a pipeline
phase, but the effect is that R8's feature has never been reachable. This phase
is the provisioning phase.

## Design

### A. The projection builds the provider

In `src/waf/mod.rs::waf_policy_parts_from`, replace the literal:

```rust
let geoip = crate::geoip::GeoIpManager::new(
    main_config.geoip.clone(),
    &[],
    None, // third argument as used by the existing test seam
)
.map(Arc::new);
WafPolicyParts { geoip, /* ... */ }
```

Use the same `GeoIpConfig` the DNS path uses (`main_config.geoip`), and the
same `&[]` site list (per-site GeoIP policy remains unrepresentable, as
`resources.rs:188-197` records). Constructing the manager is cheap for the
list-only configuration and reads the database for a path-based one; it happens
once per reload, not per request.

If `enabled` is true and `GeoIpManager::new` returns `None`:

- log at `warn` with `database_path`, `enabled`, and the reason the manager
  could not be built (the constructor does not return the reason today; add
  it or log the inputs it was given);
- increment `synvoid_waf_asn_provider_load_failed_total` once per attempt;
- keep `geoip: None` so `check_asn` stays fail-open with `no_geoip`.

Startup and reload share the projection, so the startup warning and the reload
warning are the same code.

### B. Carry the tracker only when the provider is the same

`WafCore::rebuild` currently carries the tracker when
`previous_tracker.config() == next_config` (`src/waf/mod.rs:558-564`, carried
at `:631-635`). That
would rebuild the tracker on every reload now that the projection allocates a
new `Arc<GeoIpManager>` each time, resetting ASN windows — the state loss D1
forbids.

Add a provider identity computed by the projection. `AsnScrapingConfig` has no
database path of its own (`crates/synvoid-config/src/defaults.rs:486-507`), so
the identity is derived from `main_config.geoip`, whose `database_path` is the
provider source:

```rust
/// What the provider was built from, so a reload can tell whether it changed.
#[derive(PartialEq, Eq)]
pub(crate) struct ProviderIdentity {
    database: Option<(PathBuf, u64, u64)>, // path, len, mtime, if a file backs it
    block_countries: Vec<String>,
    allow_countries: Vec<String>,
}
```

`waf_policy_parts_from` computes it from `main_config.geoip` (metadata read
only; no database parse) and puts it in a new
`WafPolicyParts.geoip_identity` field, so `rebuild` has both halves without
reaching into config. `AsnTracker::new` takes the identity as an argument and
stores it; `provider_identity()` returns it. Change the carry condition to:

```rust
let next_identity = ProviderIdentity::from_config(&policy.geoip, &next_asn_config);
let carry = match (&previous.asn_tracker, &next_asn_config) {
    (None, None) => true,
    (Some(t), Some(c)) => t.config() == c && t.provider_identity() == next_identity,
    _ => false,
};
```

Capture the identity before `policy` is destructured/moved. On a changed
identity, keep the current behaviour (build the new tracker, log that windows
reset because the provider changed). On an unchanged identity, carry the old
tracker and drop the freshly built `Arc` (or skip the build when the policy
has not changed — an optimisation, not a requirement).

### C. Health and docs

- `asn_enforcement_state` stays `active` only when scraping is enabled **and**
  a provider exists; add a `provider_database` field to the asn health object
  (path or `"list-only"`) so `active`/`no_geoip` is actionable.
- `docs/CONFIGURATION.md` `[geoip]` section: state that ASN scraping uses the
  same database and that enabling `[defaults.asn_scraping]` without `[geoip]`
  reports `no_geoip` and never blocks.
- `config/main.toml.example`: a comment on `[defaults.asn_scraping]` pointing
  at `[geoip] database_path`.

### D. Do not change the fail-open decision

`check_asn` keeps `NoProvider → Pass` with the counter and the health state.
The campaign's D5 ("fail open only with an explicit `no_geoip` state and a
counter") is not reopened; this phase only makes the provider reachable.

## Tests

- `configured_geoip_is_projected_into_the_waf`: build a `MainConfig` with
  `geoip.enabled = true` and a list-only configuration (the existing seam at
  `src/waf/mod.rs:2019` shows `GeoIpManager::new` returns `Some` for that
  shape), enable `asn_scraping`, and assert
  `WafCore::asn_enforcement_state() == "active"`. Removing the projection
  change must fail this test.
- `asn_enabled_without_geoip_still_reports_no_geoip`: the current behaviour,
  kept as the control; assert the counter increments and the decision is
  `Pass`.
- `provider_without_a_database_counts_unknown_asn`: provider present, no
  database, a lookup returns `UnknownAsn` and increments the labelled counter;
  never a silent allow.
- `reload_carries_the_tracker_when_the_provider_is_unchanged`: reload with the
  same `main.toml`; assert the tracker `Arc` or its window state is preserved
  (e.g. a window opened before the reload is still open).
- `reload_resets_windows_when_the_database_identity_changes`: point
  `database_path` at a temp file, reload, rewrite the file (new mtime), reload
  again; assert the tracker was rebuilt and the reset was logged.
- Projection test: `waf_policy_parts_from_projects_geoip_enabled_and_path`
  (no WAF needed) so a future projection edit cannot drop the field silently.

Mutation check: delete the `geoip` projection and confirm
`configured_geoip_is_projected_into_the_waf` fails; delete the identity
comparison and confirm the carry test fails.

## Exit criteria

- A configured `[geoip]` makes `waf.asn` `active` when scraping is enabled.
- No provider keeps `no_geoip` with the counter and a warning naming the path.
- A reload with an unchanged database preserves ASN windows; a changed
  database resets them and says so.
- `[geoip]` and `[defaults.asn_scraping]` docs describe the same database.

## Out of scope

- Per-site GeoIP policy (`SiteGeoipConfig` remains unrepresentable).
- The ASN scraping fetch/update loop and its schedule.
- Blocking on `UnknownAsn`; the fail-open decision is unchanged.
- A new GeoIP database fixture or download logic.

## Risks

- `GeoIpManager::new` may read the database synchronously; the projection now
  runs under the config write lock. If the read is slow, build the provider
  after taking a clone of `main.geoip` and dropping the lock, then rebuild the
  core with the result.
- A list-only provider makes `active` true without ASN data; the health field
  must say `provider_database: "list-only"` so `active` is not read as "ASN
  thresholds can fire".
- The tracker carries the old provider Arc on an unchanged identity; if the
  file changed without a metadata change (same len/mtime), the old database is
  used until the next identity change. Record that as a known limit rather
  than hashing the database on every reload.
