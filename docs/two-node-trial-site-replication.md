# Two-node trial: site configuration across deadpool and Pi

This documents how site TOML changes move between nodes in the **mesh trial layout** (`~/synvoid-two-node/` on deadpool and Pi).

## Default behavior (fleet model)

`mesh.site_config_replication` defaults to **`false`** (see [`SITE_REPLICATION.md`](SITE_REPLICATION.md)). Editing `sites/*.toml` on one host **does not** sync to the other. The earlier trial observation (deadpool-only `# repl-test-deadpool-only` missing on Pi) matches this design, not a broken replicator.

Per-POP updates use:

- Admin/agent API on **each** node (`PUT`/`POST` `/api/sites/...` or `/api/agent/sites/...`), or
- An external orchestrator that targets every admin URL.

## Opt-in mesh replication (origins)

When **multiple origins** share one mesh service identity and you want one write to fan out:

```toml
[mesh]
enabled = true
site_config_replication = true
```

Then **admin mutations on an origin** call `broadcast_site_config_to_origins` (see `src/admin/handlers/sites.rs`). Receiving origins persist TOML, reload, and ack on the mesh stream.

Trial checklist when enabling replication on the Pi origin:

1. Set `site_config_replication = true` in **both** nodes' `config/main.toml` (requires `mesh.enabled = true`).
2. Restart both processes after the flag change.
3. Apply site changes via **admin API** on the Pi (origin), not by editing files only on deadpool.
4. Confirm delivery: `cargo test -p synvoid-mesh --test mesh_site_config_delivery --profile ci` (automation); on hosts, grep logs for site-config sync/ack after an admin `PUT`.

## What replication does *not* do

- **Edge-only file edits** on deadpool do not propagate to Pi when deadpool is not an origin for that site's fan-out topology.
- **Deletes** require tombstone fan-out; with replication off, delete on each POP separately.
- **Backend static files** (`backend/index.html`) are not mesh site-config payloads; only site TOML / router config travels on `SiteConfigSync`.

## Verification in the two-node matrix

| Action | `site_config_replication = false` | `site_config_replication = true` + admin PUT on origin |
|--------|-----------------------------------|------------------------------------------------------|
| Edit `sites/trial.toml` on deadpool only | Deadpool only | Deadpool only (file-only still local) |
| Admin `PUT` site on Pi origin | Pi only | Pi + peer origins (stream/ack) |
| Change `backend/index.html` on Pi | Visible via mesh **HTTP proxy** to Pi backend, not file sync | Same (content is upstream, not TOML) |