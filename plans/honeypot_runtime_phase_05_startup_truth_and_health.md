# Phase 05: Honeypot Startup Truth and Health Capabilities

Status: **PROPOSED** — not started.
Audit: findings **H2** (High) and **H5** (Medium).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: Phase 04 (the resolved runtime config and storage path this phase
reports).
Depends on: Phase 04.

## Findings

### H2 — a honeypot that never starts is indistinguishable from one that is off

`build_port_honeypot` returns `Option<Arc<PortHoneypotRunner>>`
(`src/worker/unified_server/init_waf.rs:99-138`). It returns `None` for three
different situations, and nothing survives to distinguish them:

1. `enabled = false` (intended);
2. no supported protocol (`:116-121`, info log);
3. runner construction failed, including an unwritable storage path or a
   storage schema error (`:129-137`, warn log);
4. the caller never looks again.

The value is threaded into `DataPlaneServices.port_honeypot_runner`
(`src/worker/unified_server/services.rs:56`) and `init_mesh` for threat
publishing, but nothing reports whether a listener is actually bound.
`/health` (`src/admin/mod.rs:470-490`) has `dns.capabilities` only. The
existing admin status endpoint cannot help because its controller is never
constructed (Phase 07).

A config that says `enabled = true` and a process with no honeypot listener is
exactly the class of defect the DNS campaign fixed with
`dns.capabilities.realized` vs `config_requested`.

### H5 — the default is enabled while the docs say disabled, and it binds everywhere

- The persisted model defaults `enabled: true`
  (`crates/synvoid-config-model/src/honeypot_port.rs:8-9`); the shipped
  `config/main.toml` has no section, so a default install attempts to start.
- The runtime binds `0.0.0.0` (`crates/synvoid-honeypot/src/config.rs:460`) on
  random ports in `[8080, 9090]` (the persisted list is collapsed to a range;
  Phase 06 fixes that).
- `docs/HONEYPOT.md:48` says "The honeypot is **disabled by default**. No
  ports are opened...", then a later note (`:73`) admits the struct default is
  `true`. Two contradictory statements in one document.

A default-on deception service that opens sockets on all interfaces is a
surprising network-surface change. Whether that is acceptable is a product
decision, not a bug fix; the plan must record the choice.

## Required design

### A. One runtime handle with an explicit outcome

Replace `Option<Arc<PortHoneypotRunner>>` in the composition with a
`HoneypotRuntime` value that carries the outcome:

```rust
pub struct HoneypotRuntime {
    /// The persisted section, for config_requested.
    pub configured: synvoid_config::honeypot_port::HoneypotPortConfig,
    /// The resolved runtime config (storage path, bind, rotation).
    pub config: synvoid_honeypot::PortHoneypotConfig,
    /// None when disabled or when construction failed.
    pub runner: Option<Arc<synvoid_honeypot::PortHoneypotRunner>>,
    /// Set when construction failed; None when disabled or healthy.
    pub init_error: Option<String>,
}
```

`build_port_honeypot` returns `Arc<HoneypotRuntime>` (never `None`), so the
admin state can always answer. `DataPlaneServices` stores
`port_honeypot: Option<Arc<HoneypotRuntime>>`; `init_mesh` reads
`runtime.runner` for the threat publisher. Keep a compatibility accessor if a
test depends on the old field name.

Increment a metric on construction failure
(`honeypot_init_failures_total`) and on a non-TCP-only config if Phase 04's
validation is bypassed. Log at `error!` with the resolved storage path, not
`warn!` with only the error.

### B. `/health` reports `honeypot.capabilities`

Attach the runtime to `AdminState` the way DNS attaches its checker:

- `AdminState` gains `honeypot_runtime: Arc<RwLock<Option<Arc<HoneypotRuntime>>>>`
  with `set_honeypot_runtime` / `honeypot_runtime` (mirror
  `src/admin/state.rs:410-424`).
- `src/server/listener_tasks.rs` calls the setter after
  `build_admin_state`, from `state.data_plane.port_honeypot`
  (`src/worker/unified_server/state.rs:323`).
- `health_check` (`src/admin/mod.rs:470`) adds:

```json
"honeypot": {
  "capabilities": {
    "config_requested": {
      "enabled": true,
      "ports": [8080, 8443, 9090],
      "protocols": ["tcp"],
      "bind_address": "0.0.0.0",
      "storage_path": "/var/lib/synvoid/honeypot.db",
      "rotation_interval_secs": 1800
    },
    "realized": {
      "running": true,
      "active_ports": [8123],
      "listener_count": 1
    },
    "last_error": null
  }
}
```

`realized.active_ports` comes from the runner (Phase 06 makes it a list;
until then it is the single current port or an empty list when stopped).
`last_error` is `init_error` or the runner's most recent bind error. When
`enabled = false`, `realized.running = false` and `last_error = null`; when
construction failed, `last_error` is the error.

Use a stable, serializable DTO (`HoneypotCapabilities`) so the JSON shape is
tested, not assembled inline.

### C. Default and exposure (decided)

Decided:

- `HoneypotPortConfig::default().enabled = false`, matching the crate runtime
  default (`PortHoneypotConfig::default()`), the README, and
  `docs/HONEYPOT.md:48`. A honeypot is an opt-in deception service.
- Keep `bind_address = 0.0.0.0` as the runtime default *when enabled*, because
  the feature's purpose is to attract external scanners, but expose the field
  (Phase 04) and document that `127.0.0.1` is available for local-only
  deception.
- Fix the docs contradiction.

Migration note for the closeout: an existing install that relied on the
implicit `enabled = true` default loses the honeypot until it sets
`enabled = true`. The CHANGELOG must say so. Operators who never configured
the section were running a default-on honeypot on 8080/8443/9090; this change
is a security improvement, not a regression.

The rejected alternative (for the record) was to keep `enabled = true` but
default `bind_address = 127.0.0.1`, requiring an explicit `0.0.0.0` for
external exposure. It preserves the feature for default installs but still
changes the network surface.

### D. Metrics

Add, next to the existing `honeypot_*` counters:

- `honeypot_init_failures_total`;
- `honeypot_running` gauge (1 when at least one listener is active, else 0);
- `honeypot_listener_bind_failures_total` (filled in Phase 06).

## Test plan

- `synvoid-config-model`: `HoneypotPortConfig::default().enabled == false`
  (if the recommended decision is taken); an old four-field TOML still parses.
- `src/honeypot_port` / `init_waf`: `build_port_honeypot` with an unwritable
  storage path returns `HoneypotRuntime { runner: None, init_error: Some(..) }`
  and does not panic; with `enabled = false`, `init_error = None`.
  Use a temp file as the parent of the DB path to force a portable error;
  do not rely on `/var/lib` permissions.
- `src/admin`: build an `AdminState`, set a stub runtime, call the health
  handler, and assert the three states (disabled, running, failed). Prefer a
  unit test of the capability DTO plus one handler test, so the JSON shape is
  covered without a live server.
- Root integration: a worker-like startup with a temp storage path and
  `enabled = true` produces a `/health` body with `realized.running = true`
  and the resolved storage path.

## Acceptance criteria

- `/health` always answers for the honeypot: disabled, running, or failed,
  with `config_requested` and `realized` separated and `last_error` set.
- A construction failure is an `error!` + metric + `last_error`, not a silent
  `None`.
- The default is documented and implemented identically (recommended:
  disabled).
- The resolved storage path is visible in `/health`.

## Out of scope

- Port selection/multi-listener (Phase 06).
- Admin status/control (Phase 07; it will reuse the same capability DTO).
- Changing the runtime bind default when the feature is explicitly enabled.

## Risks

- Flapping the persisted default is a visible behavior change; it must be in
  the CHANGELOG and the phase closeout, with the exact old/new values.
- `/health` is unauthenticated liveness; reporting the storage path is
  acceptable (the admin config endpoint already exposes it to authenticated
  operators) but must not include secrets. The path is not a secret.
- `HoneypotRuntime` becomes a composition type; keep it in
  `src/honeypot_port` (root composition), not in the reusable crate, so the
  crate stays application-neutral.
