# Fleet-wide admin operations

SynVoid scales HTTP/WAF work with **Tokio threads inside each worker process** (`[process_manager].worker_threads`). Optional **multiple worker processes** (`[process_manager].worker_count > 1`) are independent data planes: they do **not** share memory, sessions, or CSRF state.

## Per-POP (per worker) admin

Each serving worker that has `[admin] enabled = true` binds its own admin listener (`bind_address:port`). There is **no global admin aggregator** in-process.

| Concern | Behavior |
|---------|----------|
| Admin URL | One base URL **per worker/POP** (host/port from that process's `[admin]` section). |
| Browser session | Sessions and CSRF tokens are **worker-local**. Logging into worker A does not authenticate requests to worker B. |
| `POST /api/config/reload` | Reloads **this worker's** in-memory WAF policy only. |
| `PUT /api/config/*` | Persists to shared `main.toml` / site files on disk, but runtime subsystems (DNS, mesh identity, listeners) may need **restart or `synvoid --rehash`** — read each endpoint's `AdminMutationResult.message` and `propagation` field. |
| Metrics/logs WebSockets | Each connection attaches to **one** worker's broadcaster. |

For a fleet with more than one worker process, operators either:

- Open the admin UI against the worker they intend to control, or
- Use bearer-token API calls against each admin base URL, or
- Drive **fleet-wide** actions through the supervisor (`synvoid --rehash`, `systemctl reload synvoid`, supervisor gRPC `ReloadConfig`) as documented in `docs/PROCESS_MANAGEMENT.md`.

## Carton and multi-POP pushes

[Carton](https://github.com/dbowm91/carton) (and similar config push tools) should treat each POP's admin API as a separate target:

1. Resolve the admin URL for **each** POP (from inventory/DNS or your orchestration metadata).
2. Authenticate with a bearer token accepted on that instance (`[admin].token` or a named `[admin.api_tokens]` entry).
3. Apply the same change to every target, or stage per-POP if you run heterogeneous configs.

Carton does not automatically fan out a single admin URL to the whole fleet. Session cookies must not be reused across POPs.

## Shared configuration vs local runtime

Disk-backed config (`main.toml`, `sites/`) is usually shared (NFS, git deploy, configuration management). After a shared file changes:

- **WAF/site reload** may be worker-local (`POST /api/config/reload` per POP) or fleet-wide (`synvoid --rehash`).
- **DNS, mesh, listeners, process counts** typically require **process restart** on each node that runs the affected capability — see `docs/CONFIGURATION.md` and mutation responses from the admin API.

## TLS and certificates across POPs

Mesh `SiteTlsCert*` messages are **not wired** to automatic certificate distribution (see `docs/WAF_MESH.md`). TLS issuance remains **per POP**: each instance holds its own certificates (local ACME, uploaded certs, or operator workflow). HTTP-01 challenges must reach **every** POP that terminates TLS for the name being validated — coordinate with native ACME work (for example PR #81) so all edges answer the challenge, not only the config-writing node.