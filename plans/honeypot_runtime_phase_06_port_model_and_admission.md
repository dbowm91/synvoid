# Phase 06: Honeypot Port Model and Admission Wiring

Status: **PROPOSED** — not started.
Audit: findings **H3** (Medium) and **H9** (Medium).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: Phase 04 (config surface) and Phase 05 (health reports the
realized port set).
Depends on: Phases 04, 05.

## Decision

The first draft proposed deleting `PortManager`, `RateLimitedPortHoneypot`,
and the responder registry. The resolved decision is **wire them**. This phase
makes `PortManager` the single port/rotation/pause model, puts the rate-limiter
trait in the accept path, and makes the responder registry produce responses.
`HoneypotMeshController` (Phase 07) and the admin controller share the same
`PortManager` instance so pause state cannot diverge.

## Findings

### H3 — configured ports are not honored and only one listener runs

`runtime_config_from_persisted` collapses the persisted list into a range
(`src/honeypot_port/mod.rs:14-19`); `select_random_port` returns one random
port (`crates/synvoid-honeypot/src/runner.rs:562-566`); `run()` awaits one
`start_on_port` at a time (`:294-353`). `num_honeypot_ports` is honored only by
`PortManager` (`crates/synvoid-honeypot/src/rotation.rs:43`), which the runner
does not use.

### H9 — admission and response components sit beside the live listener

`PortManager` selects ports and responders
(`rotation.rs:144-190`), but the runner never consults it. The listener sends
only a `ProtocolDetector` banner (`listener.rs:296-340`) and never calls a
`HoneypotResponder`; the registry (`responses.rs:105-145`), the
static/vulnerable/AI responders, and `ResponseModeConfig` are unused.
`RateLimitedPortHoneypot` and its `HoneypotRateLimiter` trait
(`runner.rs:576-603`) have no caller.

## Required design

### A. `PortManager` is the single port model

1. `PortHoneypotRunner::new` builds `Arc<PortManager>` from the runtime config
   and the responder registry and stores it on the runner.
2. `run()` uses:
   - `port_manager.select_ports()` for the first set;
   - `port_manager.should_rotate()` for the random/hybrid modes;
   - `port_manager.rotate()` for the next set;
   - `port_manager.is_paused()` / `paused_reason()` before selecting.
3. `PortMode` mapping:
   - persisted `ports` non-empty → `Stable { ports }`, so exact ports never
     rotate and are served simultaneously;
   - `stable_ports` non-empty (runtime) → `Stable` as today;
   - otherwise → `Random { min_port, max_port, num_honeypot_ports }`.
   `runtime_config_from_persisted` maps the persisted list to
   `stable_ports` with `service = "auto"` and `responder = "default"`; the
   listener still detects the protocol per connection, so the service label is
   only a responder hint. Do not keep a second `ports` field and a second
   selection algorithm.
4. `PortManager::record_port_active` is called when a socket binds and a
   clear/rotation path removes it; `get_active_ports()` is the status source.
5. The controller (Phase 07) and the mesh facade share the same `Arc`, so
   `pause`/`resume` changes what the runner sees.

### B. Multi-port listener with one admission budget

Refactor `PortHoneypotListener`:

- Replace `current_port: RwLock<u16>` with `active_ports: RwLock<Vec<u16>>`;
  `current_port()` returns the first for compatibility, `active_ports()`
  returns the set.
- Add `start_on_ports(self: &Arc<Self>, ports: &[u16]) -> Result<Vec<u16>, io::Error>`:
  1. bind every port on `config.bind_address`; collect successes/failures;
  2. if none bind, return an error naming the requested ports;
  3. spawn one accept loop per socket under a `tokio::task::JoinSet`;
  4. each loop calls a shared `admit_and_spawn(stream, remote_addr, port)`;
  5. drain the join set before returning.
- `admit_and_spawn` is the current inline admission block (global semaphore,
  per-IP count, `IpConnGuard`, rate limiter, `handle_connection`). The
  semaphore and per-IP map stay shared, so N listeners do not multiply the
  caps.
- `shutdown()` broadcasts as today; all accept loops exit. A later
  `start_on_ports` subscribes fresh.

### C. Rate limiting in the accept path

Wire `RateLimitedPortHoneypot` and `HoneypotRateLimiter` into admission:

1. Add `rate_limiter: Option<Arc<dyn HoneypotRateLimiter + Send + Sync>>` to
   the listener (passed from the runner).
2. Before acquiring the global/per-IP permits, call
   `should_accept_connection(remote_ip)`. On `allowed = false`, increment a
   rejected metric, log at debug, and drop the stream. On `allowed = true`,
   continue to the semaphores.
3. Implement the trait once in the composition root over
   `synvoid_rate_limit::IpRateLimiter` (the mechanism crate already owns
   sliding windows and `RateLimitResult`). The honeypot crate must not depend
   on `synvoid-rate-limit`; the root adapter implements the trait and passes
   it in. This keeps the standalone crate application-neutral.
4. Defaults: per-IP connection rate derived from the existing
   `max_connections_per_ip` and `max_concurrent_connections`, with a
   conservative floor. Add the runtime-only knobs
   (`rate_limit_per_minute`, `rate_limit_burst`) to `PortHoneypotConfig`;
   they are not part of the three approved persisted fields unless an operator
   asks for them.
5. Keep `RateLimitedPortHoneypot` as the composition-facing facade over the
   runner and the limiter; the accept path uses the same trait instance, so
   the wrapper does not enforce a second, different limit.

### D. Responders produce responses

1. Build `HoneypotResponderRegistry` from the runtime config once, register
   the static/vulnerable responders (and AI responders only when
   `ai_config` is enabled and the embedding application supplies an
   `AiResponder`).
2. `PortManager::select_ports` returns `(port, responder)`. Pass the responder
   into `handle_connection` alongside the detector.
3. Response path:
   - detect the protocol from the initial payload as today;
   - if a responder is present, build a `HoneypotContext` and call
     `responder.respond_async(payload, &context)`;
   - write the returned `HoneypotResponse.data`; honor `close_connection` and
     `follow_up_expected`;
   - if the responder returns empty data, or no responder is configured, send
     the detector banner as the fallback (current behavior).
4. `ResponseModeConfig` (`cycling`/`vulnerable`) selects the responder order.
   The default configuration must keep the current banner behavior for the
   existing fixtures; add an equivalence test before changing the default
   response bytes.
5. AI responders stay disabled unless configured; the `AiResponderBudget`
   circuit breaker remains the gate.

### E. Tests

New `crates/synvoid-honeypot/tests/honeypot_runtime.rs`:

1. **Exact ports**: three free loopback ports; start; `active_ports().len() ==
   3`; connect to each; three persisted records with the matching
   `local_port`.
2. **Count**: random mode with `num_honeypot_ports = 2` → exactly two distinct
   active ports.
3. **Shortfall**: occupy one exact port; two listeners start; `last_error`
   names the occupied port; no substitution.
4. **Rotation/pause**: random mode rotates after the interval; `PortManager`
   `pause` closes the listeners (`active_ports` empty) and `resume` restores
   them; exact ports do not rotate.
5. **Shared caps**: two listeners with `max_connections_per_ip = 1`; the
   second connection from the same IP is rejected.
6. **Rate limiter**: a fake limiter allows N then denies N+1; the listener
   sends nothing for the denied connection and increments the rejected
   metric.
7. **Responders**: a fake responder returns a fixed payload; the listener
   sends it; with no responder, the detector banner is sent (equivalence for
   the default config).
8. **Shutdown**: `stop()`, await, `active_ports` empty, join set drained.

Unit tests:

- `runtime_config_from_persisted` maps `ports` to stable ports exactly.
- `PortManager` random/stable/hybrid selection and `should_rotate`.
- `admit_and_spawn` shares the semaphore/IP map across two sockets.

## Acceptance criteria

- `ports = [a, b, c]` means those three sockets listen simultaneously, or a
  reported subset; no random range substitution.
- Random mode starts exactly `num_honeypot_ports` distinct ports.
- Rotation and pause go through `PortManager`; the controller sees the same
  state.
- The global/per-IP caps are shared across listeners.
- The rate limiter rejects over-limit connections before a handler task is
  spawned.
- A configured responder's bytes are sent; the detector banner remains the
  fallback.
- No dead port/rate/responder component remains: `PortManager`,
  `RateLimitedPortHoneypot`, the limiter trait, and the responder registry are
  all reachable from the live path.

## Out of scope

- UDP transport.
- Per-port AI providers or new responder types.
- A new mesh message (Phase 07/08).
- Persisting rate-limit knobs in `[honeypot_port]` (runtime-only for now).

## Risks

- Responder wiring changes what a connection receives. The default config must
  be proven byte-equivalent first; otherwise the change is a behavioral
  regression for operators who rely on the banner.
- Rate limiting before admission can drop connections that the semaphore
  would have queued. That is the intent (a scanner flood should be cheap to
  reject), but the metric and log must make it visible.
- `PortManager` random selection does not check availability; the bind in
  `start_on_ports` remains the authority, so a TOCTOU race produces a reported
  shortfall, not a crash.
- Binding many ports increases the exposed surface. Validation caps the list
  and Phase 05's default (disabled) keeps exposure opt-in.
- Sharing one `PortManager` across the admin and mesh facades means a pause
  from either source affects both; that is the desired truthful behavior, but
  the audit event must record which source issued it.
