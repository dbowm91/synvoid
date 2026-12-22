# A small SynVoid VPS fleet

This is a staged deployment design, not a qualified high-availability profile.
Start with direct proxying for Eggpool; the current mesh edge buffers a response
before sending it on. The direct SSE path and the mesh HTTP path are separate.

## Start with two nodes

- Run one public edge and one private origin. First exercise the same
  roles on loopback with an operator CA and a disposable static site.
- In deployment, bind the mesh UDP listeners to private interfaces and restrict
  them at the host firewall to the listed peers. Use strict mutual TLS and
  node-bound identities; do not reuse public HTTPS certificates as mesh
  identities. Keep the admin interfaces private.
- Configure explicit service IDs and a nonempty allowlist of authorized nodes for
  each origin service. An empty service allowlist does not mean deny all.
- Keep the public site's TLS and health checks on the edge. Use a small,
  deterministic origin response for checks that must prove end-to-end routing.
  A local health endpoint can be green when the origin is unreachable.

## Scale edges and origins separately

- Add a second public edge behind a health-checking ingress load balancer.
  DNS alone does not give the same failover behavior. Each edge should be able
  to route to the authorized origin, not relay through the other edge.
- Add another origin only for services that really can run as independent
  replicas. Replicate static artifacts with the same release identifier and
  verify each origin serves it. Do not rely on mesh to replicate application
  files, session state, or balances.
- Treat a three-voter Raft cluster as a separate step if you need quorum-backed
  admission or revocation through an outage. Place the voters in distinct
  failure domains. Two voters do not survive a voter loss; three survive one.
  Test the loss of quorum and rejoin before relying on it. The DHT is not a
  substitute for canonical state.
- Do not assume per-node limits give a fleet-wide limit. Keep one authoritative
  Eggpool accounting backend for the trial; don't run independent writable
  prepaid ledgers behind a shared public endpoint.

## Promotion checks

1. Two real processes: verified mTLS, an authorized request to a static service,
   correct bytes, distinct site/service routing, and an unavailable-origin
   response with no direct fallback. Check ordinary startup after a peer restart.
2. Two origins: verify a read can recover to the healthy origin, a write is not
   replayed, and the fallback cannot cross service boundaries. Exercise startup
   and recovery in both orders.
3. Multiple edges: remove an edge, then an origin; verify the ingress health
   check removes the right edge and the remaining route serves the intended
   release. Measure memory and concurrency on the VPS size being considered.
4. Before moving inference onto mesh: prove the first event arrives while the
   upstream is still open, response memory stays bounded with slow clients,
   client cancellation reaches Eggpool promptly, and transport errors don't
   become successful completions or trigger POST replay. Run funded accounting
   checks through that exact path before serving paid traffic.

See [WAF mesh configuration](WAF_MESH.md) and the
[distributed state contract](../architecture/distributed_state_contract.md).
