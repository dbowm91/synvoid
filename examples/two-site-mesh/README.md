# Two-site mesh (edge + origin) outline

This is a **configuration sketch** for the medium-term goal: a public **edge**
synvoid that terminates visitor traffic and a private **origin** that serves
static (or app) content only over the mesh. It does not start processes or
generate certificates.

The loopback **HTTP mock** for multi-site static hosting remains
[`../public-sites`](../public-sites/README.md) (plain HTTP on `127.0.0.1:8080`).

## Roles

| Node | Public HTTP(S) | `[tunnel.mesh]` | Typical site backend |
|------|----------------|-----------------|----------------------|
| Edge | Yes | `enabled = true`, seeds/peers to origins | `type = "mesh"` → named `local_upstreams` service |
| Origin | No (or admin-only on loopback) | `enabled = true`, `local_upstreams` for the service | `default` HTTP to local static/app port |

Post-quantum **TLS key exchange** is compiled into default release builds
(`synvoid-tls` / `synvoid-http-client` rustls `prefer-post-quantum`). Mesh
mutual TLS uses separate node certificates (operator CA), not the public site
cert. See [SMALL_VPS_MESH](../../docs/SMALL_VPS_MESH.md).

## Qualification before real hosts

Run the maintained three-node loopback fixture (generates configs and CAs).
The binary must be mesh-enabled; default features alone do not qualify mesh
forwarding.

```sh
cargo build --locked --profile ci --no-default-features --features mesh --bin synvoid
python3 -I scripts/qualify-mesh-static.py --fixtures-only
sudo unshare --net bash -euc '
  ip link set lo up
  exec python3 -I scripts/qualify-mesh-static.py --synvoid target/ci/synvoid
'
```

CI runs the same shape (including network isolation) via
[mesh-static-qualification](../../.github/workflows/mesh-static-qualification.yml).

## DNS (two locations, stage 1)

- Point the **public** site names (A/AAAA) at the **edge** only.
- Keep mesh UDP listeners on **private** interfaces; firewall to listed peers.
- Authoritative DNS for visitors is usually your registrar or a dedicated DNS
  host; synvoid `[dns]` zones are optional for internal names, not required for
  this stage.

## Files here

- `sites/edge-mesh.example.toml` — edge vhost with a mesh backend (fill domains,
  TLS, and mesh service name to match your `main.toml`).

Each node still needs its own `main.toml` with `[tunnel.mesh]` (identity paths,
`role`, seeds/peers, and `local_upstreams`). Copy the structure from
`scripts/qualify-mesh-static.py` (`fixture()`), then replace loopback addresses
with production IPs and your operator CA paths.