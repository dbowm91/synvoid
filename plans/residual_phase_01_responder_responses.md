# Residual Phase 01: Responder Response Selection

Status: **IMPLEMENTED (2026-11-20)**.
Audit: residual **R1** (Medium).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: the first campaign's Phase 06 (`PortManager`/multi-listener).
Depends on: nothing; the port plumbing is already in place.

Evidence: `PortHoneypotRunner::new` now builds a real
`HoneypotResponderRegistry` (the vulnerable-app set for `ssh`/`http`/`mysql`/
`redis`/`elasticsearch`/`docker`/`jenkins`/`tomcat`, a `static` responder, and
a protocol-aware `default` used for `service = "auto"`); AI responders are
registered only by `new_with_ai_responder` when `ai_config.mode` is enabled
and the embedding application supplies one. `PortManager` carries the selected
responder per port, `start_on_ports` takes `(port, Option<responder>)`
bindings, `admit_and_spawn` forwards them, and `handle_connection` builds the
`HoneypotContext` and consults the responder only when
`response_mode.mode == "responder"` (bounded by `read_timeout_ms`); `banner`
and the default `cycling` mode are byte-identical to before, and an open AI
circuit writes `fallback_response`. New metrics:
`honeypot_responder_selected_total{kind}`,
`honeypot_responder_empty_fallback_total`,
`honeypot_responder_error_total{kind}`. Files touched:
`crates/synvoid-honeypot/src/{listener,listener_tests,runner,rotation,responses,config}.rs`
and the new `crates/synvoid-honeypot/tests/honeypot_responses.rs`; no
`src/honeypot_port/` or `src/server/` plumbing change was needed because no
root-crate caller uses the changed signatures. Verification: honeypot suite
226 unit + 9 responder + 5 runtime tests pass with and without `--features
mesh`; `clippy -D warnings` is clean on all targets.

## The finding

`PortManager::select_ports` returns a `(port, Arc<dyn HoneypotResponder>)`
pair (`crates/synvoid-honeypot/src/rotation.rs:144-190`), but the live path
discards the responder:

- the runner collects only the port
  (`crates/synvoid-honeypot/src/runner.rs`, `let ports: Vec<u16> = selections...`);
- `admit_and_spawn` and `handle_connection` have no responder parameter;
- `handle_connection` sends only
  `ProtocolDetector::get_banner_for_service` (`listener.rs:296-340`).

The `HoneypotResponder`/`HoneypotResponderRegistry` traits
(`responses.rs:80-145`), the static/vulnerable/AI responders, and
`ResponseModeConfig` (`config.rs:355-360`) are therefore not used by the live
path. The responder registry is constructed only inside the unused
`PortManager` path and falls back to `StaticResponder::http()` on a miss.

## Design

### A. Build a real registry

`PortHoneypotRunner::new` currently constructs an empty
`HoneypotResponderRegistry`. Build it from the configured services/response
mode:

- register the built-in `VulnerableAppResponder` set used by
  `PortManager::get_cycle_services` (`ssh`, `http`, `mysql`, `redis`,
  `elasticsearch`, `docker`, `jenkins`, `tomcat`) plus a `static`/`default`
  responder;
- register AI responders only when `ai_config` is enabled and an
  `AiResponder` is supplied by the embedding application (the crate stays
  application-neutral);
- keep `HoneypotResponderRegistry::get_or_default` behavior, but make a miss
  an explicit `banner` fallback rather than an HTTP responder.

`PortManager::build_mode` already resolves `stable_ports.service` through the
registry. The persisted exact ports use `service = "auto"`; map `"auto"` to the
`default` responder so the detector still classifies the protocol but the
responder supplies the body.

### B. Carry the responder with the socket

1. Change `PortHoneypotRunner::run` to keep the selected pairs:
   `let selections = self.port_manager.select_ports();` and pass a
   `HashMap<u16, Arc<dyn HoneypotResponder>>` (or a slice of
   `(u16, Option<Arc<...>>)`) to the listener.
2. Change `PortHoneypotListener::start_on_ports` to accept that map and pass
   the per-port responder into `admit_and_spawn`.
3. `admit_and_spawn` passes `Option<&Arc<dyn HoneypotResponder>>` to
   `handle_connection`.
4. `handle_connection` builds a `HoneypotContext` after the initial read:
   `remote_ip`, `remote_port`, `local_port`, `service`, `protocol`, `payload`,
   `payload_hex`, `detected_pattern`, `bytes_received`, `duration_ms`,
   `connection_start`.

### C. Response policy

Add an explicit mode to `ResponseModeConfig` (or interpret the existing
`mode` string):

- `"banner"` — current behavior: detector banner only (`default_services`).
- `"responder"` — ask the responder:
  `responder.respond_async(&payload, &context).await`;
  - write `HoneypotResponse.data` when non-empty;
  - honor `close_connection` (stop reading and close) and
    `follow_up_expected` (continue reading);
  - on empty data or error, fall back to the detector banner and emit a
    fallback metric.
- `"cycling"` (current default) — keep the banner for now. Flipping it to the
  responder requires the byte-equivalence fixtures below.

AI responders remain gated by `AiResponderBudget` (circuit breaker/concurrency);
when the circuit is open, use the configured fallback response, not the
detector banner, if the response mode is `"responder"`.

### D. Metrics

- `honeypot_responder_selected_total{kind}`;
- `honeypot_responder_empty_fallback_total`;
- `honeypot_responder_error_total{kind}`.

## Test plan

New `crates/synvoid-honeypot/tests/honeypot_responses.rs`:

1. **Exact bytes**: a fake responder returning `b"HTTP/1.1 200 OK\r\n..."`
   is installed for a port; connect, send a GET, and assert the response
   starts with those bytes.
2. **Per-port**: two exact ports with two different fake responders; each
   connection receives its own responder's bytes.
3. **Banner fallback**: `mode = "banner"` or no responder → the current
   detector banner is sent (byte-equivalence with the existing listener
   fixtures).
4. **Empty responder**: a responder returning empty data falls back to the
   banner and increments the fallback metric.
5. **Close semantics**: `close_connection = true` closes after the response;
   `follow_up_expected = true` keeps reading.
6. **AI budget**: an AI responder whose circuit is open returns the fallback,
   not an error or a hang.

Existing `listener_tests` must stay green; they call `handle_connection`
directly, so update the signature with `None` (banner path).

## Acceptance criteria

- A configured responder's bytes are what a matching connection receives.
- The detector banner remains the default/fallback and is byte-equivalent to
  today for `banner`/`cycling`.
- Per-port responder selection works for exact/stable ports.
- Empty/error/AI-circuit cases fall back deterministically and are metric-visible.
- No listener test regression.

## Risks

- Responder bytes differ from the detector banner. That is why `cycling`
  stays on the banner until the equivalence fixtures pass; flipping the
  default is a separate, test-backed change.
- The responder runs after the initial read; a slow/AI responder needs a
  deadline from `connection_timeout_ms`/`read_timeout_ms` or the AI budget.
- The `HoneypotContext` contains attacker bytes; do not log `payload_hex` by
  default (the storage writer already bounds/truncates it).

## Out of scope

- Changing the default response mode.
- Adding new responder types.
- Mounting the FileManager module.
