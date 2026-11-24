# Phase 04: Honeypot Runtime Configuration and Storage Realization

Status: **PROPOSED** — not started.
Audit: findings **H1** (High), **H6** (Low/Medium), **H7** (Low), **H8**
(Medium, pre-existing; mitigated here, fixed separately).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: none (first honeypot phase).
Depends on: nothing; Phase 05 consumes the resolved runtime config this phase
introduces.

## Findings

### H1 — the storage path is hard-coded and fails for a normal service account

`PortHoneypotConfig::default()` sets
`storage.database_path = "/var/lib/synvoid/honeypot.db"`
(`crates/synvoid-honeypot/src/config.rs:486-495`). The application maps the
persisted config into a fresh runtime default and copies only four fields
(`src/honeypot_port/mod.rs:12-24`), so there is no way for an operator to set
the path. On a non-root account without a pre-created `/var/lib/synvoid`, the
construction fails with `Permission denied (os error 13)` (probe, 2026-11-20),
and `build_port_honeypot` turns that into `warn!` + `None`
(`src/worker/unified_server/init_waf.rs:129-137`). The shipped
`config/main.toml` has no `[honeypot_port]` section, so the default
`enabled = true` (config model) is what attempts to start.

The storage layer itself is correct: it creates the parent `0700`, rejects
symlinks, opens `NOFOLLOW`, and hardens the file
(`crates/synvoid-honeypot/src/storage.rs:352-395`). The defect is the input
path and the missing config surface.

### H6 — `protocols` accepts UDP, but only TCP is served

The persisted default is `["tcp","udp"]`
(`crates/synvoid-config-model/src/honeypot_port.rs:12-15`). The runtime
explicitly supports TCP only (`runner.rs:71-82` rejects a config without TCP;
`transport_protocols` is otherwise ignored). `build_port_honeypot` silently
returns `None` when no protocol is TCP (`init_waf.rs:116-121`), and
`MainConfig::validate` never validates the section
(`crates/synvoid-config/src/main_config.rs:281-...`). A config that requests
UDP is either silently served as TCP or silently not started.

### H7 — a dead duplicate config struct

`crates/synvoid-config/src/defaults.rs:663-683` defines a second
`HoneypotPortConfig` with `enabled: false` and ports
`[22, 80, 443, 3306, 6379, 8080, 8443]`. It is not exported by
`crates/synvoid-config/src/lib.rs` and has no users; `MainConfig` uses the
config-model type. It is a trap for the next reader and a default that
contradicts the effective one.

### H8 — the platform data dir is not trustworthy (pre-existing)

`PlatformPaths::for_app` on Linux reads `XDG_DATA_DIRS` and uses the whole
value as one directory
(`crates/synvoid-platform/src/fs.rs:136-140`). `XDG_DATA_DIRS` is a
colon-separated search path, not the per-user data directory; the per-user
variable is `XDG_DATA_HOME`. On the review host
`XDG_DATA_DIRS=/usr/local/share:/usr/share:/var/lib/snapd/desktop`, so
`PlatformPaths::new().data_dir()` is that entire colon-joined string, and the
worker sandbox's `ensure_dir(paths.data_dir())`
(`src/server/worker_sandbox.rs:239`) and the honeypot default would inherit
it.

This bug predates the campaign and affects more than the honeypot. It is
recorded here because the obvious fix for H1 ("use `PlatformPaths::data_dir()`")
would silently move the honeypot database to a nonsense path on any host where
`XDG_DATA_DIRS` is set. The honeypot resolution must not depend on it until the
platform bug is fixed; the platform fix needs its own tests and migration
note.

## Required design

### A. Add the missing persisted fields

Extend `crates/synvoid-config-model/src/honeypot_port.rs` with serde-defaulted
`Option`s, preserving old files:

```rust
pub struct HoneypotPortConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_honeypot_ports")]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub protocols: Vec<String>,
    #[serde(default = "default_site_scope")]
    pub site_scope: String,
    /// Overrides the data-dir default. Relative paths resolve against the
    /// configuration directory.
    #[serde(default)]
    pub storage_path: Option<String>,
    /// Defaults to 0.0.0.0 for compatibility (see Phase 05 for the default
    /// review).
    #[serde(default)]
    pub bind_address: Option<String>,
    /// Random-mode rotation interval. Exact `ports` do not rotate.
    #[serde(default)]
    pub rotation_interval_secs: Option<u64>,
}
```

Keep the surface to these three additions. `min_port`, `max_port`,
`num_honeypot_ports`, timeouts, payload limits, AI, and threat intel stay
runtime-only, as `docs/HONEYPOT.md:71` already states, until a concrete
operator need exists.

### B. Resolve the storage path from the deployment's data dir

1. In `src/worker/unified_server/init_waf.rs`, resolve the data directory
   before mapping, in this order:
   - `config.persistence.data_dir` if set (the documented persistent-data
     root, `config/main.toml.example:524`);
   - `$XDG_DATA_HOME/synvoid` if set;
   - `$HOME/.local/share/synvoid` for a non-root account;
   - `/var/lib/synvoid` when no environment override exists.
   Do **not** use `PlatformPaths::data_dir()` until H8 is fixed: on a host
   where `XDG_DATA_DIRS` is set it returns the whole colon-separated search
   path as one directory. Put the order in one tested helper (e.g.
   `resolve_honeypot_data_dir(config, env)`) rather than inlining it, so the
   precedence cannot drift between the startup path and the tests.
2. Change `runtime_config_from_persisted` to take that directory and set:
   - `runtime.storage.database_path = persisted.storage_path` resolved against
     the config dir if relative, else `data_dir.join("honeypot.db")`;
   - `runtime.bind_address` parsed from `persisted.bind_address` (validated
     earlier);
   - `runtime.rotation_interval_secs = value` and
     `min_rotation_interval_secs = max_rotation_interval_secs = value` so the
     runner's random interval cannot drift from the operator's setting.
3. Keep `enabled` mapping as-is in this phase; Phase 05 implements the
   decided default (`enabled = false`).

The resolved path is what `/health` will report in Phase 05, so the mapping
must be a pure function of `(persisted, config_dir, data_dir)` and unit-tested.

### C. Validate the section

Add `HoneypotPortConfig::validate(&self) -> Result<(), ConfigValidationError>`
in `synvoid-config` (a free function is fine; the model crate stays
dependency-free), and call it from `MainConfig::validate` and from the admin
PUT handler before committing.

Rules:

- `enabled` is not a validation input; validate the values regardless so a
  typo is caught before the operator enables the feature.
- `ports`: non-empty; no `0`; no duplicates; at most 512 entries
  (`MAX_LISTENERS`, `crates/synvoid-honeypot/src/config.rs:36` — hard-code the
  limit here with a comment, since the config crate must not depend on the
  honeypot crate).
- `protocols`: non-empty; every entry must be `tcp`. Reject `udp` with a
  message that says UDP is not implemented and the value must be removed (see
  the decision below).
- `bind_address`: if `Some`, must parse as `std::net::IpAddr`.
- `storage_path`: if `Some`, must be non-empty and must not end in a path
  separator.
- `rotation_interval_secs`: if `Some`, must be at least 60 and at most 86 400.
- `site_scope`: non-empty.

`MainConfig::validate` currently does not touch `honeypot_port`
(`crates/synvoid-config/src/main_config.rs:281`). Add the call there. The
admin handler (`src/admin/handlers/honeypot.rs:91-137`) must validate before
assigning/persisting, not after.

### D. Remove the dead duplicate

Delete `HoneypotPortConfig` and its private
`default_honeypot_ports` from `crates/synvoid-config/src/defaults.rs` after
confirming no references (the current review found none). Do not re-export it.

### E. Decide UDP handling

Recommended: reject `udp` at validation and change the persisted default to
`["tcp"]`. The runtime cannot serve it, and a security feature must not
silently drop a requested transport. This is a breaking change for an existing
`protocols = ["tcp","udp"]` file: the error must be explicit
("UDP honeypot transport is not implemented; remove 'udp' or set
enabled = false") and recorded in `CHANGELOG.md` plus the phase closeout.

Alternative (record if chosen): accept `udp` as "requested" and report
`realized_protocols = ["tcp"]` in `/health` (Phase 05) instead of rejecting.
This preserves compatibility but keeps a configuration knob that does
nothing; it is only acceptable if the capability report is mandatory.

## Test plan

- `synvoid-config`:
  - a legacy four-field TOML parses and the new fields are `None`;
  - validation rejects empty/duplicate/zero/too-many ports, `udp`, invalid
    bind, empty storage path, out-of-range rotation;
  - `MainConfig::validate` propagates the honeypot error with the field name.
- `synvoid-config`/root mapping:
  - `runtime_config_from_persisted` with an explicit storage path;
  - with `persistence.data_dir` set and no explicit path;
  - with neither, using a temp `data_dir`;
  - relative `storage_path` resolves against the config dir;
  - bind and rotation values land in the runtime struct.
- Admin handler: PUT with an invalid config returns 400 and does not mutate
  the in-memory or on-disk config.
- Honeypot crate: a runtime with a temp DB path constructs and persists a
  connection (promote the review probe into
  `crates/synvoid-honeypot/tests/honeypot_runtime.rs`; it runs as the build
  user and is the regression for H1).
- Default-path resolution (`resolve_honeypot_data_dir`):
  - `persistence.data_dir` wins over every environment value;
  - `XDG_DATA_HOME` is used when set;
  - `$HOME/.local/share/synvoid` is used for a non-root account with no
    override;
  - `/var/lib/synvoid` is the last resort;
  - **`XDG_DATA_DIRS` is ignored** (regression for H8: a value like
    `/usr/local/share:/usr/share` must never become the data directory).

## Acceptance criteria

- An operator can set the storage path and bind address in
  `[honeypot_port]`; old files keep parsing.
- A default non-root install resolves to a writable data directory using the
  resolver order above (`persistence.data_dir`, `XDG_DATA_HOME`, `$HOME`,
  `/var/lib/synvoid`), and the failure mode for an unwritable path is a
  startup error reported in Phase 05, not a silent `None`.
- The honeypot default never resolves to a colon-joined path; H8 stays
  recorded as a separate platform fix.
- `udp` is either rejected with an explicit message or reported as
  unrealized; it is never silently served as TCP.
- Only one `HoneypotPortConfig` exists in the workspace.
- No filesystem check in validation depends on the worker's CWD.

## Out of scope

- Changing the default `enabled` or bind address (Phase 05).
- Exact-port and multi-listener behavior (Phase 06).
- Admin status/control wiring (Phase 07).
- UDP transport implementation.

## Risks

- Extending the documented four-field surface is a compatibility change. Serde
  defaults keep old files parsing; the docs and admin DTO must move together,
  and the `PUT` must validate.
- Changing `protocols` to reject `udp` can stop a deployment at config load.
  The message must be actionable and the CHANGELOG must call it out.
- Resolving `storage_path` relative to the config dir is a change from the
  runtime's CWD behavior; the resolved path is reported in `/health` so the
  operator can verify it.
- H8: the platform data-dir bug is not fixed here. The honeypot resolver
  deliberately bypasses `PlatformPaths::data_dir()`; if a later refactor
  "simplifies" it back, the storage path can become a colon-joined string.
  The resolver test that asserts `XDG_DATA_DIRS` is ignored is the anchor.
