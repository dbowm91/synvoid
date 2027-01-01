# Site configuration across POPs

SynVoid supports two models for keeping site files consistent across multiple
mesh nodes or VPS POPs.

## Per-POP application (fleet default)

`mesh.site_config_replication` defaults to **`false`**.

Each POP owns its local `sites/*.toml` and in-memory config. An automation tool
(such as [Carton](https://github.com/dbowm91/carton)) pushes the same site
payload to **every** admin/agent URL (`POST`/`PUT`/`DELETE` `/api/agent/sites/...`
on each POP). Each node writes locally and applies its own data-plane router.

Operator UI writes (`POST`/`PUT`/`DELETE` `/api/sites/...`) also stay local-only
in this mode: they do **not** fan out over mesh site-config sync.

**Deletes** under this model must be issued on every POP (or via the agent API on
each POP). Removing a site on one node does not remove it elsewhere.

Agent API responses are unchanged: `data_plane` reports the local worker apply;
audit `propagation_status` is `not_applicable` unless mesh replication is
explicitly enabled.

**When to use:** 2–3 independent POPs, fewer than ~50 sites, external orchestrator
already targets each admin endpoint.

## Mesh site-config replication (opt-in)

Set:

```toml
[mesh]
enabled = true
site_config_replication = true
```

Then:

1. The admin process registers the mesh **apply receiver** at startup
   (`AdminState::setup_site_config_sync`).
2. Operator and agent site creates/updates on a mesh **origin** fan out to other
   origins for the same site service via `broadcast_site_config_to_origins`.
3. Deletes on an origin fan out as tombstones (`broadcast_site_delete_to_origins`).
4. Receivers persist TOML (or remove the file), reload in-memory config, and
   rebuild the live router. Without a registered callback, peers reject sync with
   `no_callback`.

Topology still matters: only nodes marked as origins for a site participate in
fan-out. This mode suits multiple origins sharing one mesh service identity, not
replacing per-POP agent pushes unless every POP is in that origin set.

## Verification

- `cargo test -p synvoid-mesh --test mesh_site_config_delivery --profile ci`
  exercises the stream/ack path when the receiver is wired.
- `cargo test --test site_replication_fleet_model --profile ci` pins the
  default fleet model and replication validation.
- Staging two-node procedure: [`two-node-trial-site-replication.md`](two-node-trial-site-replication.md)