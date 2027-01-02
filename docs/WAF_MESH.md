# WAF Mesh Networking

SynVoid supports peer-to-peer mesh networking for distributed DDoS mitigation, threat intelligence sharing, and coordinated protection via QUIC-based communication.

## Opt-In by Default

**Mesh networking is disabled by default.** A standalone SynVoid instance operates completely independently without any WAF-to-WAF, server-WAF, or VPN-WAF connections. (The `mesh` Cargo feature is compiled in by default, but runtime participation requires `enabled = true` below — `MeshConfig::enabled` defaults to `false`.)

> **Section location:** the mesh runtime and the mesh forwarding config are read from the nested `[tunnel.mesh]` section (`MainConfig::tunnel.mesh`, read by `init_mesh_control_plane`, the worker's `init_mesh_and_threat_intel`, and `--mesh-agent`). A top-level `[mesh]` section is still accepted by the parser, but it does **not** start the mesh subsystem and is not the source of the worker's mesh forwarding config. Listener-to-service mapping is site configuration (`[proxy.listener_backends]`). Write every mesh example below under `[tunnel.mesh]`, and site-side examples under the site file's `[proxy]`.

To enable mesh networking:

```toml
[tunnel.mesh]
enabled = true
# `role` is a numeric bitmask, not a string: EDGE=1, GLOBAL=2, ORIGIN=4,
# GLOBAL|EDGE=3. String values such as `role = "edge"` fail to parse.
role = 1  # or 2 for global/directory nodes

# Optional: customize connection settings
[tunnel.mesh.connection]
min_peer_connections = 1
max_peer_connections = 20
```

Changing mesh identity, seeds, `[tunnel.mesh]` transport settings, or connection defaults requires a **process restart** (or supervisor-driven worker restart). They are not applied by WAF `POST /api/config/reload`. After editing `main.toml`, run `synvoid --rehash` or restart the worker so `init_mesh` / `MeshTransport` rebuilds from the new config.

## Overview

The WAF mesh enables multiple SynVoid instances to communicate directly using QUIC, forming an intelligent protection network.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         WAF Mesh Network                                    │
└─────────────────────────────────────────────────────────────────────────────┘

        ┌──────────────────────────────────────────────────────────────┐
        │                                                              │
        │   ┌────────┐     ┌────────┐     ┌────────┐                 │
        │   │  WAF   │◄───►│  WAF   │◄───►│  WAF   │                 │
        │   │ Node 1 │     │ Node 2 │     │ Node 3 │                 │
        │   └────────┘     └────────┘     └────────┘                   │
        │        │              │              │                       │
        │        │   QUIC Streams (Encrypted) │                       │
        │        │              │              │                       │
        │        ▼              ▼              ▼                       │
        │   ┌─────────────────────────────────────────┐               │
        │   │     Shared Threat Intelligence         │               │
        │   │     • IP Reputation Database           │               │
        │   │     • Attack Pattern Signatures       │               │
        │   │     • Bot Detection Results            │               │
        │   │     • Blocklist Synchronization       │               │
        │   └─────────────────────────────────────────┘               │
        │                                                              │
        └──────────────────────────────────────────────────────────────┘
```

## Key Capabilities

### 1. Distributed DDoS Mitigation

When one node detects an attack, all nodes benefit:

```toml
[tunnel.mesh]
enabled = true
bind_address = "0.0.0.0"
port = 50051  # MeshConfig default is 50051

# Connect to peers (seeds are a LIST of tables, not a key/value map)
[[tunnel.mesh.seeds]]
address = "waf-2.internal:50051"
public_key = "base64-encoded-global-node-public-key"

[[tunnel.mesh.seeds]]
address = "waf-3.internal:50051"
public_key = "base64-encoded-global-node-public-key"

# Share threat intelligence (opt-in; both default to `enabled = false`)
[tunnel.mesh.threat_intel]
enabled = true
push_enabled = true
sync_enabled = true

[tunnel.mesh.yara_rules]
enabled = true
```

### 2. Threat Intelligence Sharing

> **Authority split:** Raft is the canonical, authoritative replicated state (node admission, revocations, org/tier keys). The DHT is **advisory** — it distributes indicators, YARA manifests, and route hints, but it is never zone authority and never a resolution fallback. A write that cannot reach quorum reports `PropagationStatus::QuorumUnavailable`; mesh propagation is best-effort (`QueuedBestEffort`) and never silently reports success. See `architecture/distributed_state_contract.md`.

Attack information propagates across the mesh in real-time:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Threat Intelligence Flow                                  │
└─────────────────────────────────────────────────────────────────────────────┘

  Attack Detected at Node A
         │
         ▼
  ┌─────────────┐
  │  Analyze    │ ← Attack type, source IP, signature
  │  Attack     │
  └─────────────┘
         │
         ▼
  ┌─────────────┐
  │  Propagate  │ ──► All connected nodes
  │  to Mesh    │     receive updated blocklist
  └─────────────┘
         │
         ▼
  ┌─────────────┐
  │  Updated    │ ◄── Immediate protection
  │  IP Rep     │     against attack source
  └─────────────┘
```

### 3. Traffic Scrubbing

Deploy scrubbing centers that inspect and clean traffic:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    DDoS Mitigation Architecture                              │
└─────────────────────────────────────────────────────────────────────────────┘

                   Attack Traffic
                        │
                        ▼
           ┌────────────────────────────┐
           │    Edge WAF Nodes          │
           │  (Traffic Aggregation)     │
           └────────────┬───────────────┘
                        │
                        ▼
           ┌────────────────────────────┐
           │    Scrubbing Center       │
           │  ┌────────────────────┐  │
           │  │  WAF Mesh Cluster │  │
           │  │                   │  │
           │  │  ┌───┐  ┌───┐    │  │
           │  │  │WAF│  │WAF│    │  │
           │  │  └───┘  └───┘    │  │
           │  │  ┌───┐  ┌───┐    │  │
           │  │  │WAF│  │WAF│    │  │
           │  │  └───┘  └───┘    │  │
           │  └────────────────────┘  │
           └────────────┬───────────────┘
                        │
                        ▼
           ┌────────────────────────────┐
           │   Clean Traffic            │
           │   to Origin Servers        │
           └────────────────────────────┘
```

### 4. DHT-Based Rule Distribution

YARA rules and threat intelligence are distributed via the mesh DHT for decentralized propagation:

#### YARA Rules Distribution

Global nodes publish signed YARA rules to the DHT:

```
┌─────────────────────────────────────────────────────────────────────┐
│                      YARA Rule Distribution                        │
└─────────────────────────────────────────────────────────────────────┘

  Global Node publishes rules
         │
         ├──► publish_rules_to_dht()
         │        │
         │        └──► DHT key: yara_rule:{content_hash}
         │                     DHT key: yara_rules_manifest:{node_id}
         │
         └──► broadcast DhtRecordAnnounce to k closest peers
                      │
                      ▼
           Peers store in local DHT cache
                      │
                      ▼
           Non-global: sync_from_dht() → apply newest version
```

| DHT Key Pattern | Purpose | TTL |
|-----------------|---------|-----|
| `yara_rule:{content_hash}` | Actual rule content (content-addressed) | 24 hours (86400s) |
| `yara_rules_manifest:{node_id}` | Global node's current ruleset metadata | 24 hours (86400s) |
| `yara_chunk:{content_hash}:{index}` | Gzip-compressed chunk, used when the ruleset exceeds 32 KiB (`YARA_RULE_CHUNK_SIZE`) | 24 hours (86400s) |

Only **source text** is distributed. Compiled YARA artifacts are never published or fetched: a legacy `compiled_hash` on an inbound manifest is ignored, and `YaraCompiledRuleContentRecord` is retained for wire compatibility only (`crates/synvoid-mesh/src/mesh/yara_rules.rs`, "Phase 26: no compiled-blob publication").

**Signature Verification:** YARA rules are signed using Ed25519. Both manifest and rule content signatures are verified during DHT sync before acceptance. Manifests beyond the freshness window (`YARA_TIMESTAMP_PAST_BOUND_SECS` = 24h, `YARA_TIMESTAMP_FUTURE_BOUND_SECS` = 60s) are skipped, and multi-signature manifests must meet a 2/3 threshold of `trusted_signers`.

#### Threat Intelligence Distribution

Threat indicators use composite DHT keys for type-specific lookups:

```
┌─────────────────────────────────────────────────────────────────────┐
│                  Threat Intelligence Distribution                   │
└─────────────────────────────────────────────────────────────────────┘

  Threat detected at node
         │
         ├──► Signed with Ed25519 (signer_public_key embedded)
         │
         ├──► DHT key: threat_indicator:{ip}:{threat_type}
         │        Example: threat_indicator:1.2.3.4:IpBlock
         │
         └──► One-hop broadcast to k closest peers
                      │
                      ▼
           Peers verify signature using from_node's public key
                      │
                      ▼
           Store if signature valid, skip if invalid
```

| DHT Key Pattern | Purpose |
|-----------------|---------|
| `threat_indicator:{ip}:{threat_type}` | Per-type indicator (composite key prevents collision) |

**Important:** The composite key format (`{ip}:{threat_type}`) is required. A key without threat_type will NOT match type-specific queries.

#### Re-announcement

Global nodes periodically re-announce active indicators:
- YARA rules: every `yara_rules.re_announce_interval_secs` (default: 3600s)
- ThreatIntel: re-announce runs every 300s internally (`DEFAULT_RE_ANNOUNCE_INTERVAL_SECS`). This interval is **not** operator-configurable — `synvoid_config`'s `[mesh.threat_intel]` DTO has no `re_announce_interval_secs` field, so setting it in TOML is silently ignored.

Non-global nodes do not re-announce: both `publish_rules_to_dht()` and `re_announce_local_indicators()` return early for a non-global role, and both additionally skip while `hub_only_mode` is set.

#### Configuration

```toml
[tunnel.mesh.yara_rules]
enabled = true
sync_interval_secs = 3600
re_announce_interval_secs = 3600
require_signature = true  # Verify Ed25519 signatures (default: true)
trusted_signers = ["base64-encoded-global-node-public-key-..."]
max_rules_size_kb = 1024
hub_only_mode = false
```

```toml
[tunnel.mesh.threat_intel]
enabled = true
push_enabled = true
sync_enabled = true
sync_interval_secs = 300
threat_sync_interval_secs = 3600
push_severity_threshold = "high"
min_ttl_seconds = 60
max_indicators_per_message = 100
hub_only_mode = false
```

Threat-indicator signatures are gated by `trusted_signers` (the Ed25519 public keys accepted from peers); there is no `require_signature` toggle on `[mesh.threat_intel]`.

## Configuration

### Basic Mesh Setup

```toml
[tunnel.mesh]
enabled = true
bind_address = "0.0.0.0"
port = 50051          # default: 50051
role = 1              # EDGE; GLOBAL=2, ORIGIN=4, GLOBAL|EDGE=3

# Optional: network name. This is NOT the node's mesh identity.
# network_id = "production"
#
# `node_id` here is only a fallback. `MeshConfig::node_id()` prefers
# `[tunnel.mesh.node_identity] node_id`, and `load_node_identity()` overwrites
# both from the identity secret (`derive_node_id`, yielding
# `node-<hex(sha256("public-key-from:" || ed25519_verifying_key)[..8])>`, or
# `mesh-<uuid>` when no identity material exists). The identity secret is an
# Ed25519 seed and the published `public_key` is its verifying key, so message
# signatures verify against the identity the handshake binds. Read the realized
# value from `GET /api/mesh/status` (`node_id`) before writing it into a peer's
# `peered_wafs`, or the allowlist will never match.
# node_id = "edge-us-east-1"

# A two- or three-node topology cannot satisfy the default minimum of 3.
[tunnel.mesh.connection]
min_peer_connections = 0

# Seeds are a LIST of tables (MeshSeedNode), not a key/value map.
# `public_key` supplies the authorized global-node key used for discovery.
[[tunnel.mesh.seeds]]
address = "global-1.example.com:50051"
public_key = "base64-encoded-global-node-public-key"
node_id = "global-1"
network_id = "production"

# Connection settings (MeshConnectionConfig)
[tunnel.mesh.connection]
keepalive_interval_secs = 10     # default: 10
announce_interval_secs = 30      # default: 30
health_check_interval_secs = 30  # default: 30; must be positive
min_peer_connections = 1         # default: 1
max_peer_connections = 20        # default: 20
```

There is no `[mesh.sync]` or `[mesh.limits]` section. `MeshConfig` has no `sync`, `limits`, or bandwidth-cap fields; unknown TOML keys are silently ignored, so those examples were inert. Synchronization is configured per subsystem (`[tunnel.mesh.threat_intel]`, `[tunnel.mesh.yara_rules]`) and peer counts are bounded by `[tunnel.mesh.connection]`. Bandwidth sampling interval is `bandwidth_report_interval_secs` (default 60s).

### Routing Settings

```toml
[tunnel.mesh.routing]
enabled = true             # default: true
max_hops = 3               # default: 3
query_timeout_ms = 5000    # default: 5000
retry_attempts = 2         # default: 2
peer_query_count = 3       # default: 3
allow_all_services = true  # default: true
route_queries_per_minute = 6000     # default: 6000
mesh_messages_per_sec = 10000       # default: 10000

[tunnel.mesh.service_policy]
deny = ["admin-api"]                  # always wins
# allow = ["blog-public", "blog-alt"] # empty = every service
```

## HTTP Mesh Proxying

A site can forward HTTP requests through the mesh to a service hosted by an
origin node. The edge selects a service ID; the origin resolves that ID against
its own operator-configured `local_upstreams` and opens the backend connection.
`BackendType::Mesh` dispatches directly through the worker-local mesh proxy —
the `MeshBackendPool` HTTP dispatch role is retired, so no backend pool needs to
be populated.

### Service Identity

Configure the site backend with `type = "mesh"` and an explicit service ID:

```toml
# config/sites/blog.example.com.toml
[site]
domains = ["blog.example.com"]

# Required by the site schema even when the backend is mesh. It is not used for
# the mesh hop (the origin resolves the service ID), but a site file without it
# fails to load with "missing field `upstream`".
[site.upstream]
default = "http://10.0.1.10:8080"

[proxy.backend]
type = "mesh"
upstream = "blog-public"
```

`blog-public` is the origin's `[tunnel.mesh.local_upstreams.blog-public]` key.
The edge sends it ahead of the HTTP/1.x request as a typed, versioned
service-target preface. The client `Host` header is preserved to the backend,
but it does **not** select the service when the preface is present. An unknown
service ID fails closed with `502 Bad Gateway`; the origin never falls back to
`Host` and never connects to a URL supplied by a peer.

`http://host[:port]` remains accepted as a compatibility service ID. Legacy
peers that do not send the preface are resolved as `http://<Host header>`, so a
service can be published under both forms while peers migrate:

```toml
[tunnel.mesh.local_upstreams.blog-public]
upstream_url = "http://10.0.1.10:8080"

[tunnel.mesh.local_upstreams."http://blog.example.com"]
upstream_url = "http://10.0.1.10:8080"
```

Do not use the compatibility form for new deployments: it reconstructs the key
from the request `Host`, so a client-controlled `Host` decides which configured
service is used.

### Listener, Site, and Service Mapping

`[[http.listeners]]` names are local configuration. They select the site and
the listener-scoped mesh service, but listener identity is never sent over the
mesh. Optional `[proxy.listener_backends]` maps a listener name to a mesh
service ID for a site whose backend is `type = "mesh"`:

```toml
[[http.listeners]]
name = "public-http"
address = "0.0.0.0"
port = 80

[[http.listeners]]
name = "public-alt"
address = "0.0.0.0"
port = 8081

# config/sites/blog.example.com.toml
[site]
domains = ["blog.example.com"]
listeners = ["public-http", "public-alt"]

[proxy.backend]
type = "mesh"
upstream = "blog-public"

[proxy.listener_backends]
public-http = "blog-public"
public-alt = "blog-alt"
```

Precedence is: location backend, then listener override, then site backend.
The site-level `proxy.backend.upstream` remains the default when a listener has
no entry. `listener_backends` is valid only with a site-level mesh backend; a
location-level backend always wins and is never remapped per listener.

Listener bind changes, mesh service changes, and listener/service mapping
changes are restart-required. The supported mesh data plane is one
`UnifiedServerWorker` per node; the mesh egress handle is worker-local and
multi-worker mesh state is not supported.

### Origin Trust and Peering

Only the origin's operator-configured `local_upstreams` are connectable. A
configured service may point at a private, loopback, RFC1918, or ULA address;
that is allowed because the target is operator-controlled. A peer can never
supply a URL, so no peer-controlled address reaches the backend connection.

`peered_wafs` is an allowlist of node IDs enforced on route disclosure and
again on the forwarded request. An unlisted peer does not receive the route
when it queries; if it sends a request anyway, the origin returns `403
Forbidden` with a short text body and never includes the upstream URL. An empty
`peered_wafs` list keeps the legacy "not restricted" semantics. Entries with
`allowed = false` are discarded, so a list containing only denied entries ends
up empty — configure at least one `allowed = true` peer if you intend to
restrict the service.

Each entry can also carry `role`, the role the peer is granted in the
handshake: `"edge"` (the default), `"origin"` or `"global"`. It is a grant, not
a hint: the peer's `Hello` role must match it. A peer that claims `ORIGIN` or
`GLOBAL` without a matching entry is rejected with both roles in the log. An
unlisted peer is also rejected in this release: joining without an allowlist
entry requires proof of work plus a role signature, and the edge-side role
signature is not issued until the signing-key binding work lands. List every
peer that may join, with its role. This is the migration point for existing
deployments — an origin that is not listed with `role = "origin"` in the
dialing node's `peered_wafs` is no longer accepted as an origin. `role` here is
unrelated to the numeric `[tunnel.mesh] role` bitmask, which is the node's own
role.

The `node_id` values must be the peers' **realized** mesh identities, which are
derived from their published Ed25519 verifying keys rather than taken from
`[tunnel.mesh] node_id`. The id is
`node-<hex(sha256("public-key-from:" || verifying_key)[..8])>`, and the same
verifying key is what the peer's message signatures verify against. Query
`GET /api/mesh/status` on the peer (field `node_id`) and use that value;
a hand-picked label silently matches nothing, and an allowlist that matches
nothing refuses every peer.

```toml
[tunnel.mesh.local_upstreams.blog-public]
upstream_url = "http://10.0.1.10:8080"

[[tunnel.mesh.local_upstreams.blog-public.peered_wafs]]
node_id = "node-1f2e3d4c5b6a7988"   # realized id, not a label
allowed = true
role = "edge"

[[tunnel.mesh.local_upstreams.blog-public.peered_wafs]]
node_id = "node-0a1b2c3d4e5f6071"
allowed = true
role = "edge"
```

#### Re-key migration: node ids changed

Earlier releases published `sha256("public-key-from:" || identity_secret)` as the
node's "public key" and derived `node-<first 8 bytes of that hash>`. The
published key is now the identity's Ed25519 verifying key (the same key the
signer holds), so every realized `node_id` changes once per node. There is no
in-place alias: an old id does not match a new key.

To migrate:

1. Start every node once on the new release and read its realized
   `node_id` from `GET /api/mesh/status`. A peer that presents the old
   hash-shaped key is rejected with
   `peer presented a legacy hashed identity key; re-key the node`.
2. Replace the `node_id` in every peer's `peered_wafs` grants (and in seed
   `node_id` pins) with the new value.
3. Regenerate anything that bound the old identity: organization member
   certificates, mesh CA/leaf material and pinned fingerprints, and any
   `trusted_signers` entries that named the old signing key.
4. Restart the mesh. Peer sessions established before the re-key do not
   survive it.

Service policy precedence is:

1. `[tunnel.mesh.service_policy].deny` always wins.
2. `[tunnel.mesh.service_policy].allow` must contain the service when the list
   is non-empty; an empty `allow` means every service.
3. `[tunnel.mesh.routing].allow_all_services` / `allowed_services` applies
   last.

On the forwarded request, unknown services return `502`, service-policy or
peering denials return `403`, and neither response exposes the configured
upstream URL. A denied route query returns no route at all.

### Body and Media Policy

Each service has its own body policy:

```toml
[tunnel.mesh.local_upstreams.blog-public.body_policy]
max_request_body_bytes = 8388608      # 8 MiB; matches the retry replay cap
max_response_body_bytes = 268435456   # 256 MiB
streaming = true                      # default: true
allow_chunked = true                  # default: true
allow_transforms = true               # default: true
```

- `max_request_body_bytes` / `max_response_body_bytes` cap the relayed body.
  When a cap is omitted (internal `None`), it inherits
  `connection.max_peer_http_body_bytes` /
  `max_peer_http_response_body_bytes`, whose defaults stay at 64 KiB.
- `streaming = true` relays request and response bodies incrementally between
  the QUIC stream and the origin connection, preserving the original framing
  (fixed-length, chunked, or close-delimited). Memory stays bounded per stream
  (16 KiB copy buffers) rather than scaling with body size.
- `streaming = false` buffers the whole body at the origin rather than relaying
  it incrementally.
- `allow_chunked = false` rejects chunked requests with `501`. Chunked
  responses continue to be relayed.
- `allow_transforms` controls the text/CSS/JS response transforms. A
  streaming-mode response is buffered for transforms only when it is
  fixed-length and no larger than the transform buffer cap
  (`min(service response cap, 1 MiB)`); larger and chunked responses stream and
  bypass transforms, recorded by
  `synvoid.mesh.proxy.transforms_bypassed_streaming` and a log line.

Fixed-length bodies over the service cap are rejected before forwarding: `413`
for a request and `502` for a response. Chunked bodies cannot be sized up
front, so the cap is enforced while copying; crossing it aborts the stream (a
chunked request receives `413`; after response headers have been sent the
origin resets the QUIC stream instead of ending it successfully). Close-delimited
responses likewise distinguish a clean FIN from a reset or read failure.
WebSocket and `CONNECT` requests are rejected with `503` over mesh.

End-to-end ceilings: the edge proxy currently buffers the request body for
provider fanout/retry (8 MiB) and buffers the response body before returning it
to the client (50 MiB). A per-service cap above those values is accepted by the
origin but is not reachable through an edge, and an over-limit request fails
before the service cap can apply. Keep service caps at or below 8 MiB
(request) and 50 MiB (response) until the edge forwards bodies incrementally.
Origin-side streaming still bounds origin memory, but it does not remove the
edge buffer. The streaming copy forwards available partial reads rather than
waiting for a full 16 KiB buffer, and bounds backpressured writes with its idle
and total deadlines. A peer stopping the response stream cancels the pending
origin response read/copy. At the buffered edge, malformed/truncated bodies,
missing FIN, and receive resets are errors, never a successful partial response;
response-byte evidence prevents retrying that attempt even for a safe method.

These measures do not make client-visible streaming end-to-end. The response
body type on the HTTP edge is still infallible and fully collected, and response
transforms/cache/accounting assume a whole body. The local-origin fallback also
still collects the entire body, and the 8 MiB request replay cap is currently
checked after collection; these need independent bounding before enabling a
fallible, backpressured response body across the full HTTP edge.

### Support Statement

- Supported HTTP methods and body sizes are governed by the per-service and
  per-location policy; body caps come from the per-service `body_policy` and
  default to 64 KiB in each direction.
- Chunked request and response bodies are supported; chunked requests are
  `501` when `allow_chunked = false`.
- WebSocket and `CONNECT` are not supported over mesh; both are rejected with
  `503`.
- Private, loopback, RFC1918, and ULA origins are supported only for services
  configured in `local_upstreams` and requested by an authorized peer.
- Blog media and uploads are supported only up to the effective end-to-end
  ceilings (8 MiB request, 50 MiB response at the edge) and the configured
  per-service caps. The 666 MB video and full-size media uploads are not
  supported through mesh; keep them direct to the origin until an end-to-end
  edge-streaming qualification exists.
- Multiple listeners can select different mesh services through
  `listener_backends`; listener identity itself never crosses the mesh.
- Multi-worker mesh is not supported: the mesh egress handle is worker-local.
- Mesh-backed sites are served on HTTP/1.1 and HTTP/2 listeners (plaintext and
  TLS). The HTTP/3 client ingress pipeline does not dispatch mesh backends.

## Security

### Encryption

Mesh traffic runs over QUIC. `MeshTlsConfig` enforces mutual TLS by default and pins the minimum version to TLS 1.3; `strict_certificate_validation` and `enforce_mutual_tls` both default to `true`:

```toml
[tunnel.mesh.tls]
cert_path = "/etc/synvoid/certs/mesh.crt"
key_path = "/etc/synvoid/certs/mesh.key"
ca_path = "/etc/synvoid/certs/ca.crt"
auto_generate_certs = false   # default: false
ca_mode = false
min_tls_version = "1.3"       # default: "1.3"
enforce_mutual_tls = true     # default: true
strict_certificate_validation = true  # default: true
auto_monitor_expiration = true        # default: true
certificate_pin_public_keys = ["base64-encoded-spki-pin-..."]
```

There is no `verify_certificates` or `enable_post_quantum` field on `[mesh.tls]`. Certificate verification is not optional — it is `strict_certificate_validation` (default `true`); disabling it is an explicit operator downgrade.

**Peer certificates must name the peer's node id.** The mesh certificate
manager verifies a peer chain against `ServerName = <peer node_id>`, so the
leaf's SAN must contain that id (as a DNS name), in addition to whatever
address the peers dial (`IP:127.0.0.1` for loopback). A certificate that only
covers the dialed address is rejected with
`certificate not valid for name "node-…"`.

**Server verification is mandatory.** quinn refuses a client configuration
with server verification disabled, so `mode` selects how the mesh treats peer
identity; it cannot disable transport verification. `ca_path` is therefore
required whenever mesh is enabled, and a configured `ca_path` is now used as
the client's trust anchor instead of the platform store.

### Site TLS certificate mesh messages (unwired)

The mesh protocol defines `SiteTlsCertSync`, `SiteTlsCertRequest`, and
`SiteTlsCertResponse` for distributing site TLS certificates between nodes.
**No handler in this tree consumes or emits these messages** — site TLS
remains **per POP** (local ACME, uploaded certs, or operator workflow).

For multi-POP fleets, plan certificate issuance so validation reaches every
edge (HTTP-01 must hit any POP that terminates the name). Native ACME
automation is tracked separately (coordinate with PR #81); do not assume mesh
will push certificates until a future milestone wires these message types.

### TLS Passthrough and WAF Enforcement

By default, enabling `tls_passthrough = true` keeps L7 WAF inspection enabled. Set `tls_passthrough_enforce_waf = false` only for an intentional bypass; encrypted traffic is then forwarded directly to the origin without inspection.

To force WAF L7 inspection even with TLS passthrough enabled, use `tls_passthrough_enforce_waf`. These keys live in the site file's top-level `[proxy]` section (`SiteConfig.proxy`), not in `main.toml`; the site is identified by `[site] domains` on the single process-wide HTTP listener (`[server]`/`[tls]`):

```toml
# config/sites/example.com.toml
[site]
domains = ["example.com"]

[site.upstream]
default = "http://127.0.0.1:8000"

[proxy]
tls_passthrough = true

# Force WAF L7 inspection despite TLS passthrough
tls_passthrough_enforce_waf = true
```

When enabled, the WAF will still apply layer 7 attack detection rules to passthrough traffic. Note that this requires additional configuration to terminate TLS at the WAF for inspection, then re-encrypt to the origin.

**Warning**: TLS passthrough with `tls_passthrough_enforce_waf = false` means attacks embedded in encrypted traffic will not be detected by the WAF. Only layer 3/4 protections (IP rate limiting, connection limits) apply.

To enforce that all TLS passthrough sites have either WAF enforcement or rate limiting configured, enable the strict policy:

```toml
[security]
strict_tls_passthrough_policy = true  # Default: false
```

When enabled, `validate_tls_passthrough_waf_policy()` returns an error for any TLS passthrough site that explicitly disables WAF enforcement and lacks rate limit configuration, preventing silently unprotected sites in production.

### Authentication

SynVoid has transitioned from a shared-secret model to **Decentralized Admission (Consensus-Gated PKI)**. Nodes no longer derive their identity from a shared genesis key; instead, they generate unique local keys and request admission to the mesh.

```toml
[tunnel.mesh.node_identity]
# Local node identity material (file-backed keys; see below)
private_key_path = "/etc/synvoid/mesh/node.key"
encryption_passphrase_path = "/etc/synvoid/mesh/passphrase"
is_trusted = false
genesis_org_id = "org-1"

# Legacy genesis key — still honored (has_genesis_key()), but not the
# admission path: see the Decentralized Admission Workflow below.
genesis_key_base64 = "base64-encoded-32-byte-genesis-key"

[tunnel.mesh.global_node]
# Invite tokens validated (constant-time) against an inbound JoinRequest.
# This lives under [mesh.global_node], NOT [mesh.node_identity].
invite_tokens = ["secure-one-time-token-1", "secure-one-time-token-2"]

# Optional key exchange material for global nodes
# x25519_private_key_base64 = "..."
# ed25519_private_key_base64 = "..."
key_exchange_enabled = false
```

There is no `authorized_global_pubkeys` config key. Authorized global-node keys are collected from the seeds themselves: `MeshDiscovery::get_authorized_global_pubkeys()` projects `seeds[].public_key`, so authorization is declared per seed via `[[mesh.seeds]] public_key = ...`.

### Decentralized Admission Workflow

1.  **Key Generation**: A candidate node generates a local Ed25519 keypair.
2.  **Join Request**: The node sends a `JoinRequest` to an existing Global node, including its public key and an `invite_token`.
3.  **Consensus**: The receiving Global node proposes the admission to the Raft cluster.
4.  **Authorization**: Once committed, the new node's public key is added to the `AuthorizedGlobalNodes` registry and synced across the mesh.

### Graduated Trust Levels

Admitted nodes carry a `trust_level` recorded in the Raft `authorized_global_nodes` registry. The JoinRequest handler assigns exactly two values today (`handle_join_request` in `crates/synvoid-mesh/src/mesh/transport_peer.rs`):

| Level | Assigned when | Description |
|-------|---------------|-------------|
| **0** | Admission rejected | No trust. Returned in `JoinResponse` for an invalid invite token or a failed Raft proposal. |
| **1** | Admission granted, no `attestation_report` | Software-only admission. This is also the DHT node default (`trust_level: 1`). |
| **2** | Admission granted with an `attestation_report` | The client presented an attestation report. |

Higher levels (hardware-bound TPM/HSM keys, TEE enclaves such as SGX/Nitro/SEV) are **not** assigned by any current code path, and no operation is gated on a minimum `trust_level` — including Organization Tier Key signing. Treat level 2 as "an attestation report was supplied", not as verified hardware binding.

### Key Hierarchy (Updated)

```
Node Public Key (Ed25519)
    │
    ├──► Raft Admission (Authorized via Consensus)
    │        │
    │        └──► Global Node Status (trust_level recorded)
    │
    └──► Discovery trust set (from seeds[].public_key)
```

> **Note:** `genesis_key_base64` is still a live configuration path (`MeshConfig::has_genesis_key()` reports it to `/api/mesh/status`), but it is the legacy identity model — the `JoinRequest` protocol is the admission path. The source does not mark the field deprecated, so no removal timeline is claimed here.


### 0-RTT Configuration

QUIC 0-RTT allows clients to send data before the TLS handshake completes:

```toml
[tunnel.mesh.tls]
quic_enable_0rtt = false  # Default: false (disabled for security)
```

When enabled, `/api/mesh/status` also returns a `quic_0rtt_warning` string alongside `quic_0rtt_enabled`.

**Warning:** 0-RTT has replay attack risks. Only enable when:
- The application handles replay detection
- Early data latency is critical
- Risk of replay attacks is acceptable

## Mesh Node Types

SynVoid mesh supports three node roles:

### Global Nodes

Global nodes maintain a complete view of the entire mesh network and serve as:
- **Seed sources** for new edge nodes joining the network
- **Directory servers** for discovering other peers
- **Route aggregators** for upstream service discovery
- **Certificate Authority** for signing node identities

```toml
[tunnel.mesh]
enabled = true
role = 2       # GLOBAL (EDGE=1, ORIGIN=4, GLOBAL|EDGE=3)
bind_address = "0.0.0.0"
port = 50051

[tunnel.mesh.node_identity]
genesis_key_base64 = "base64-encoded-32-byte-genesis-key"

# Invite tokens this global node will validate on inbound JoinRequests
[tunnel.mesh.global_node]
invite_tokens = ["secure-one-time-token-1"]
```

### Edge Nodes

Edge nodes are typical WAF instances that:
- Connect to global nodes for network discovery
- Share routes and upstream servers
- Participate in traffic routing

```toml
[tunnel.mesh]
enabled = true
role = 1       # EDGE

[[tunnel.mesh.seeds]]
address = "global-1.mesh.example.com:50051"
public_key = "base64-encoded-global-node-public-key"
# Optional per-seed fields: node_id, network_id, quic_port,
# pinned_cert_fingerprint, global_node_key
```

`auth_token` is retired. The `Hello`/`HelloAck` fields are still parsed so an
older peer interoperates, but the value is ignored (one debug log per process)
and no shared secret is sent or checked. Peers are authenticated by mutual TLS
plus the node-id/public-key binding, by the allowlisted role, and — for peers
that are not allowlisted — by proof of work together with an Ed25519 role
signature. A configured `auth_token` therefore neither protects nor blocks a
peering.

### Origin Nodes

Origin nodes are WAFs with direct upstream server connections:
- Announce their upstreams to the mesh
- Preferred routing targets for traffic

```toml
[tunnel.mesh]
enabled = true
role = 4       # ORIGIN

# Announced upstreams are declared explicitly. `peered_wafs` is the
# authorization list: an unlisted peer is not given the route when it queries
# and receives 403 if it forwards a request for the service. An empty list
# keeps the legacy "not restricted" semantics.
[tunnel.mesh.local_upstreams.blog-public]
upstream_url = "http://10.0.1.10:8080"
priority_tier = 0
allowed_protocols = ["http"]

[[tunnel.mesh.local_upstreams.blog-public.peered_wafs]]
node_id = "node-1f2e3d4c5b6a7988"   # realized id, not a label
allowed = true
role = "edge"      # edge | origin | global; absent means edge

[tunnel.mesh.local_upstreams.blog-public.body_policy]
max_request_body_bytes = 8388608
max_response_body_bytes = 268435456
streaming = true
allow_chunked = true
```

`MeshNodeRole` is a bitmask, not an enum, so `GLOBAL | EDGE` (3) and the other combinations in `MeshNodeRole` are also valid values.

## Network Isolation

### Network IDs

Multiple isolated mesh networks can coexist using `network_id` (set on both the node and each seed):

```toml
# Production network
[tunnel.mesh]
network_id = "production"

[[tunnel.mesh.seeds]]
address = "global-1.mycompany.com:50051"
network_id = "production"
```

```toml
# Staging network (separate from production)
[tunnel.mesh]
network_id = "staging"

[[tunnel.mesh.seeds]]
address = "staging-global.mycompany.com:50051"
network_id = "staging"
```

Nodes with different `network_id` values will not connect to each other, even if addresses are reachable.

Isolation is mandatory in both directions once `[tunnel.mesh] network_id` is
set: a peer that omits the field, sends an empty value, or sends a different
value is rejected during the handshake — there is no "peer did not declare a
network, so skip the check" path. Leaving `network_id` unset disables the check
entirely, so set it on every node of an isolated mesh.

---

## Admin API Endpoints

The mesh provides the following admin API endpoints:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/mesh/status` | GET | Get mesh status and node information |
| `/api/mesh/nodes` | GET | List all connected mesh nodes |
| `/api/mesh/nodes/{node_id}` | GET | Get specific node details |
| `/api/mesh/bans` | GET | List active IP bans |
| `/api/mesh/ban/ip` | POST | Ban an IP address |
| `/api/mesh/ban/mesh-id` | POST | Ban a mesh node ID |
| `/api/mesh/ban` | DELETE | Unban an IP or mesh ID |
| `/api/mesh/derive-signing-key` | POST | Derive signing key from genesis key |
| `/api/mesh/audit/report` | POST | Submit client audit report |

The mutating endpoints (`ban/ip`, `ban/mesh-id`, `ban`, `derive-signing-key`) return a typed `AdminMutationResult` — never a generic `{"success": true}`. A block or unblock emits an `AdminAuditEvent`, quorum loss is reported as `PropagationStatus::QuorumUnavailable` rather than a silent success, and mesh propagation is best-effort `QueuedBestEffort`. Raw session tokens are never stored; `AdminActor.session_id_hash` holds a hash. Details: `architecture/admin_control_plane_authority.md`.

### Get Mesh Status

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/mesh/status
```

**Response:**
```json
{
  "is_global_node": true,
  "node_id": "node-abc123",
  "connected_peers": 5,
  "global_nodes": 2,
  "edge_nodes": 3,
  "genesis_key_configured": true,
  "genesis_public_key_fingerprint": "sha256:abc123...",
  "signing_key_derived": true,
  "signing_public_key": "abc123def456...",
  "quic_0rtt_enabled": false,
  "quic_0rtt_warning": null
}
```

### List Mesh Nodes

```bash
curl -H "Authorization: Bearer your-admin-token" \
  http://127.0.0.1:8081/api/mesh/nodes
```

### Ban an IP

`BanIpRequest` fields: `ip` (required), `reason` (required; empty becomes `manual_admin_ban`), `duration_seconds`, `site_scope` (defaults to `global`). The write goes through `block_ip_with_provenance` with `BlockProvenanceKind::AdminManual`.

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "ip": "192.168.1.100",
    "reason": "detected_attack",
    "duration_seconds": 3600,
    "site_scope": "global"
  }' \
  http://127.0.0.1:8081/api/mesh/ban/ip
```

### Derive Signing Key

`genesis_key_base64` is decoded with `URL_SAFE_NO_PAD` (not standard base64 with padding) and must decode to exactly 32 bytes; otherwise the endpoint returns `AdminMutationStatus::InvalidRejected` with `Genesis key must be 32 bytes`.

```bash
curl -X POST \
  -H "Authorization: Bearer your-admin-token" \
  -H "Content-Type: application/json" \
  -d '{
    "genesis_key_base64": "YWJjZDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Ng"
  }' \
  http://127.0.0.1:8081/api/mesh/derive-signing-key
```

---

## Per-Site Mesh Bandwidth

When using mesh proxying to route traffic through other WAF nodes, bandwidth is tracked per-site. Each site shows:

| Metric | Description |
|--------|-------------|
| `mesh_bytes_sent` | Request bytes sent to mesh peers |
| `mesh_bytes_received` | Response bytes received from mesh peers |

This is distinct from direct proxy bandwidth (`proxied_bytes_sent`/`proxied_bytes_received`) where the WAF connects directly to the origin server. Both pairs are `u64` fields on `SiteMetrics` (`crates/synvoid-admin/src/handlers/stats.rs:66`) and are exposed through the admin stats handlers.

---

## When to Use Mesh vs Clustering

Choose the right architecture for your deployment:

| Feature | Supervisor-Worker Clustering | WAF Mesh Network |
|---------|-------------------------|------------------|
| **Complexity** | Low (centralized) | Medium (distributed) |
| **Use Case** | Scale single WAF instance | Distribute across regions |
| **Threat Sharing** | No | Yes (blocklists, patterns) |
| **Origin Lookup** | Per-instance | Operator-configured `local_upstreams`; an explicit service ID, not the client `Host`, selects the service |
| **Setup Effort** | Minutes | Hours |

### Use Supervisor-Worker Clustering When:
- You need to scale a single WAF instance horizontally
- You want simple horizontal scaling within one datacenter
- You don't need threat intelligence sharing between nodes
- You prefer centralized configuration management

### Use WAF Mesh When:
- You have multiple geographic locations
- You want collaborative DDoS defense (shared blocklists)
- You need to hide origin servers behind edge WAFs
- You're building a private CDN or DDoS mitigation network
- You want automatic origin server discovery across nodes
