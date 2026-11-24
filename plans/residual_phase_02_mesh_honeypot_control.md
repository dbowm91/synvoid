# Residual Phase 02: Mesh Honeypot Control

Status: **IMPLEMENTED (2026-11-20)**.

Evidence: `HoneypotControl` is field 184 of the `MeshMessage` oneof (typed
`HoneypotControlCommand`, golden round-trip pins every field and the tag). The
handler resolves the sender from `MeshPeerRegistry` (the authenticated session
registry), requires `MeshNodeRole::GLOBAL`, and verifies Ed25519 over
`"honeypot-control-v1" | request_id | command | reason | duration_secs |
timestamp | source_node_id` with every variable field u32-length-prefixed; it
rejects unknown peers, non-global roles, a source mismatch, a missing/bad
signature, an out-of-window timestamp, and a duplicate `(peer, request_id)` in
a bounded 4096-entry / 600 s cache, each with a distinct reason recorded in a
bounded audit log. The message's `source_role`/`signer_public_key` are advisory
and ignored. `synvoid-mesh` exposes the narrow `HoneypotControlSink` trait and
`MeshApplicationCapabilities.honeypot_control` as a late-bound slot; the root
binds `MeshHoneypotControlSink` in `cross_wire_mesh_services` and maps
Enable/Disable/Pause/Resume onto `PortHoneypotController`, whose last-command
record now carries `source = mesh:<node>`. `[honeypot_port].mesh_control_enabled`
defaults to false and is re-read at apply time; a disabled gate or an empty slot
is a typed failure, never a false success. Control travels on the acknowledged
stream path (`handle_peer_message` writes a `MeshAck`); the datagram arm is
retained but `handle_incoming_datagram` has no live caller in this tree. Also
closes the Phase 01 follow-up: `PortHoneypotController::new` now builds the
built-in responder registry, and a start/stop/start test proves a
controller-created runner keeps the configured responder instead of the banner.
Audit: residual **R2** (High, feature gap).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: first campaign Phase 07 (`HoneypotMeshController` shared facade).
Depends on: Phase 01 is not required, but both touch the controller; land 02
after the responder path is stable to avoid a moving response path in tests.

## The finding

The mesh protocol has no honeypot command. `HoneypotMeshController`
(`crates/synvoid-honeypot/src/mesh_control.rs`) is constructed and shares the
admin `PortManager`, but nothing transports a command. A mesh node can publish
threat indicators (`announce_honeypot_indicator`) but cannot ask a peer to
pause or resume its honeypot.

The proto already has the right patterns: a `oneof payload` with fields up to
183, `HotThreatGossip` (774), `BlocklistEventGossip` (800), and
`YaraRuleAnnounce` (893) carry `source_node_id`, `source_role`, `signature`,
and `signer_public_key`. Dispatch is a match in
`transport_peer.rs:1985+`; `MeshApplicationCapabilities`
(`transport_peer.rs:214-220`) is the narrow application seam. `MeshNodeRole`
is a bitflags newtype in `crates/synvoid-config/src/mesh.rs:77-87`
(`GLOBAL = 0b010`).

## Design

### A. Wire message

Add to `crates/synvoid-mesh/src/mesh/proto/mesh.proto`:

```proto
message HoneypotControl {
    string request_id = 1;
    uint32 command = 2;       // 0 enable, 1 disable, 2 pause, 3 resume
    optional string reason = 3;
    optional uint32 duration_secs = 4;
    uint64 timestamp = 5;
    string source_node_id = 6;
    uint32 source_role = 7;   // advisory only; never trusted for authorization
    bytes signature = 8;
    optional string signer_public_key = 9; // advisory only; never trusted
}
```

and in `MeshMessage`'s `oneof payload`:

```proto
HoneypotControl honeypot_control = 184;
```

184 is the next free field after the current maximum (183). Update the enum
variant in `protocol.rs`, the `protocol_proto_encode.rs` / `_decode.rs`
mappings, and `protocol_message.rs` (category `Control`/`Honeypot`, message id
= `request_id`). Add a golden round-trip test pinning all fields.

### B. Authentication and authorization

Do **not** trust `source_role` or `signer_public_key`; they are attacker
controlled.

1. Resolve the sender's registered verifying key from the authenticated peer
   registry using `peer_id` (the transport already authenticates the peer).
2. Require the registered role to contain `MeshNodeRole::GLOBAL`
   (`role.contains(GLOBAL)`); reject edge/origin and unknown peers. This is the
   conservative first-release scope; an org-scoped variant can be added later.
3. Verify an Ed25519/hybrid signature over a domain-separated, length-prefixed
   payload:

   ```
   "honeypot-control-v1" | request_id | command | reason | duration_secs |
   timestamp | source_node_id
   ```

   Length-prefix every variable field so `"a:b"` cannot be reinterpreted. The
   signer must be the peer's registered key (or an explicitly configured
   trusted control key, if the deployment uses one).
4. Replay: reject timestamps outside `REPLAY_WINDOW_SECS` and dedupe
   `request_id` in a bounded cache (the envelope's `message_id` is
   `request_id`; the transport already has a seen-cache, but the handler must
   still enforce the timestamp window and an idempotent apply).
5. Config gate: add `mesh_control_enabled = false` to `[honeypot_port]`
   (default disabled). A disabled receiver rejects/ignores the command; the
   sender's audit records the rejection. This is a deliberate config-surface
   extension; document it and validate it with the other honeypot fields.
6. Audit: log and audit-event the source node, command, reason, duration, and
   result. Extend the controller's `last_command` record with a `source`
   (`admin` vs `mesh:<node>`), so status is truthful about who acted.

### C. Application seam and late binding

`synvoid-mesh` must not depend on `synvoid-honeypot`. Add a narrow trait in the
mesh crate:

```rust
#[async_trait]
pub trait HoneypotControlSink: Send + Sync {
    async fn apply(&self, command: HoneypotControlCommandWire) -> Result<(), String>;
}
```

`MeshApplicationCapabilities` gains
`honeypot_control: Option<Arc<dyn HoneypotControlSink>>`.

The honeypot runtime is built **after** `init_mesh` in `startup_plan`
(`init_mesh` at ~206, `build_port_honeypot` at ~199? verify order), so bind the
sink late:

1. Create a `HoneypotControlSlot` in the root composition:
   `Arc<RwLock<Option<Arc<HoneypotMeshController>>>>`.
2. Pass a sink adapter holding the slot into `init_mesh` /
   `initialize_mesh_transports`.
3. After `build_port_honeypot`, store the runtime's mesh controller in the
   slot.
4. If the slot is `None` when a command arrives, return a typed
   `Unavailable`; never panic and never apply a command to a disabled honeypot.

The root sink maps the wire command to the controller:

- `Enable` → `controller.start().await`;
- `Disable` → `controller.stop().await`;
- `Pause { reason, duration }` → `controller.pause(&reason, duration)`;
- `Resume` → `controller.resume()`.

Bound `reason` (e.g. 256 bytes) and `duration_secs` (1..86400) before applying;
an invalid command is rejected without changing state.

### D. Feature/profile behavior

- Root `mesh`: the message/sink exists and `init_mesh` registers the adapter.
- Non-mesh: no transport, no sink; the admin controller still works.
- The honeypot crate stays application-neutral (no mesh dependency); the wire
  DTO lives in `synvoid-mesh`, the controller mapping in the root.

## Test plan

Two-node mesh harness (reuse `mesh_two_node_contract`):

1. Global A sends `Pause` to edge B (B has `mesh_control_enabled = true`);
   B's controller is paused; B's active ports close; B's status shows
   `paused` and `source = mesh:A`.
2. `Resume` restores B's listeners.
3. Negative: edge→global rejected (role); unknown peer rejected; unsigned/
   tampered signature rejected; timestamp outside the window rejected;
   duplicate `request_id` applied once; gate disabled rejected.
4. A command for a disabled/failed honeypot returns `Unavailable`, not a
   false success.
5. Non-mesh build compiles and the admin control path is unchanged.
6. Golden round-trip: every field and the command enum survives encode/decode.

## Acceptance criteria

- Only a signed, in-window, authorized global peer can change another node's
  honeypot state, and only when the receiver opted in.
- All negative cases are rejected and audited; the message-supplied role/key
  is never trusted.
- The admin and mesh paths share one controller/`PortManager`; pause state and
  active ports agree.
- The command applies to a running honeypot and reports a truthful failure
  when it is disabled/failed.
- The new field is wire-compatible with old nodes (unknown payload is dropped
  or ignored, not misapplied).

## Risks

- Wire change: a new oneof field is backward-compatible for old peers that
  drop unknown payloads, but the encode/decode/golden tests must pin it. Do not
  bump `MESH_MESSAGE_VERSION` unless the compatibility check requires it.
- Authorization bugs are high impact. The handler must resolve the key from
  the authenticated peer, not the message; add a guard test that removes the
  message-supplied key path.
- Distributed control is worker-local: a node with multiple unified workers
  runs one honeypot per worker. **Decision:** the command applies in the worker
  that handles the mesh message, through that worker's controller and
  `PortManager`, and the audit/status record `source = mesh:<node>`. Do not add
  an IPC fan-out in this phase. If several workers each run a mesh transport,
  each applies the (idempotent) command independently; document that per-worker
  semantics rather than implying a node-wide coordinator.
- A peer can pause a defender's honeypot (a denial-of-service vector) if
  authorization is too broad. Global-only + opt-in is the mitigation; consider
  a rate limit per source node.

## Out of scope

- Org-scoped control and delegated roles (future).
- A full distributed command log/consensus; this is a signed best-effort
  command with audit.
- Changing the mesh threat-intel publisher.
