# SynVoid Architecture

A production-ready WAF and reverse proxy built for high-performance, high-availability deployments with mesh networking capabilities.

## Overview

SynVoid combines a unified-worker data plane (HTTP + WAF + proxy in ONE Tokio
event loop, plus bounded CPU offload workers) with a sophisticated WAF (Web
Application Firewall) system. The default deployment model is **one
latency-sensitive unified worker plus bounded CPU offload workers**.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              SynVoid Architecture                            │
└─────────────────────────────────────────────────────────────────────────────┘

                                     Internet
                                         │
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                            Supervisor Node                                   │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  • gRPC Control Plane (proto/control.proto)                         │   │
│  │  • Mesh Transport & Global State (Raft/DHT)                          │   │
│  │  • Worker Lifecycle & Rotation Management                            │   │
│  │  • Unified Configuration (synvoid-config)                           │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
            │
            ▼
    ┌────────────────────────────┐
    │ UnifiedServerWorker        │
    │ (single async event loop)  │
    │ - HTTP/HTTPS/HTTP3 I/O     │
    │ - TLS + routing + WAF      │
    │ - streaming proxy path     │
    └───────────────┬────────────┘
                    │ bounded IPC task offload
         ┌──────────┴──────────┐
         ▼                     ▼
┌──────────────────┐  ┌──────────────────┐
│ CPU Worker 1     │  │ CPU Worker N     │
│ - minify/encode  │  │ - deep scans      │
│ - image transforms│ │ - plugin/serverless│
└─────────┬────────┘  └─────────┬────────┘
          │                      │
          └──────────┬───────────┘
                     ▼
             ┌─────────────────┐
             │  Upstream Apps  │
             │  • Static Files │
             │  • PHP-FPM      │
             │  • Granian      │
             │  • FastCGI      │
             │  • WASM         │
             └─────────────────┘
```

## Core Components

### 1. Reverse Proxy (Tokio + Hyper + EggServe H1)

The reverse proxy layer is heavily inspired by nginx's event-driven architecture, made possible by:

- **Tokio** - Asynchronous runtime for efficient I/O handling
- **EggServe** - direct HTTP/1.1 server runtime for inbound plaintext and
  TLS-ALPN H1 (exact-pinned to `eggserve-server =0.4.0`;
  `eggserve-primitives =0.2.2`; parser/framing, driver and graceful close).
  See `architecture/eggserve_0_4_0_trailer_head_addendum.md`, which supersedes
  the exact-version identity in `architecture/eggserve_0_3_h1_adoption_closeout.md`.
- **Hyper** - HTTP/1.1 and HTTP/2 protocol implementation (inbound H2,
  egress/upstream client, and test-only H1 comparison lanes)
- **Quinn** - QUIC/HTTP3 support

This combination provides:
- Non-blocking I/O for maximum concurrency
- Connection pooling and keep-alive
- HTTP/2 multiplexing
- HTTP/3 (QUIC) support

Current HTTP/2 scope note:
- HTTP/2 upstream support is available via the typed client path.
- Full erased-client HTTP/2 streaming pooling is not the default request path and remains an advanced/deferred optimization.

HTTP listener model: listeners are process-wide resources declared by
`[[http.listeners]]` in `main.toml`; sites reference them through
`[site].listeners` and remain virtual hosts selected by `[site] domains`.
Multiple HTTP/HTTPS/HTTP3 sockets are supported, including HTTPS/TCP and
HTTP/3/UDP on the same numeric port. When the array is absent, the legacy
`[server]`, `[tls]`, and `[http3]` listeners are synthesized. The retired
`[[site.listen]]` surface is rejected and never opens a socket. SynVoid does
not implement the PROXY protocol.

### Request Flow Through Components

When a request arrives, it passes through these components in sequence within the unified worker:

```
1. Listener (listener plan plus TCP/UDP/QUIC pools)
      │
      ▼
2. Connection Handler (TLS termination, HTTP parsing)
      │
      ▼
3. Router (domain-based routing to site config)
      │
      ▼
4. WAF Pipeline (attack detection, bot detection, rate limiting)
      │
      ▼
5. Request Handler (static files, FastCGI, proxy, app server)
      │
      ▼
6. Upstream Pool (backend selection, connection pooling)
      │
      ▼
7. Response Handler (caching, compression, header modification)
      │
      ▼
8. Client Response
```

### Static-File Representations and Bounded Minification

Static responses derive `Content-Length` and strong ETag from the bytes of the
representation actually selected for the response. Conditional requests are
checked against that representation's validator; compressed and identity
representations therefore have distinct validators. `HEAD` carries the headers
of the corresponding GET without a body. `206` byte ranges use identity bytes
and omit ETag. A site may declare several static locations; the matched
location's index travels with the CPU task, so the worker resolves that exact
root and rejects an unknown index rather than falling back to the first one. The
index also participates in the cache version, so the same relative path under
two locations cannot share an entry. The CPU lane limits source reads to
100 MiB. Its background compression queue is bounded at 1024 tasks,
deduplicates `(site_id, location_identity, path, encoding)` regardless of source
version, and drops the newest task on overflow. Queue degradation is surfaced as
`minifier_compression` on `/api/stats/cache`, not on `/health`.

### 2. WAF Protection Layers

The WAF implements multiple protection layers, executed independently by each worker:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          WAF Protection Pipeline                            │
└─────────────────────────────────────────────────────────────────────────────┘

  Client Request
          │
          ▼
┌─────────────────────────┐
│  1. Connection Layer   │
│  • Connection Limits    │
│  • Rate Limiting       │
│  • Block-store admission (pre-WAF) │
└─────────────────────────┘
          │
          ▼
┌─────────────────────────┐
│  2. Protocol Layer    │
│  • HTTP Parsing        │
│  • Header Validation   │
│  • Method Filtering    │
└─────────────────────────┘
          │
          ▼
┌─────────────────────────┐
│  3. Request Layer      │
│  • SQL Injection       │
│  • XSS Detection       │
│  • Path Traversal      │
│  • RFI/SSRF Blocking   │
│  • Custom Rules        │
└─────────────────────────┘
          │
          ▼
┌─────────────────────────┐
│  4. Bot Detection      │
│  • AI Crawler Blocking │
│  • Scraper Detection   │
│  • Honeypot Endpoints  │
│  • JS Challenge        │
└─────────────────────────┘
          │
          ▼
┌─────────────────────────┐
│  5. Response Layer     │
│  • Header Sanitization │
│  • Response Filtering   │
│  • Information Leakage │
└─────────────────────────┘
          │
          ▼
    Allow / Stall / Block / Tarpit / Challenge
```

### 3. Supervisor -> Data Plane Model

SynVoid uses a hierarchical two-tier model to separate the control plane from the data plane.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        Supervisor-Worker Hierarchy                          │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│                               Supervisor Cluster                             │
│                                                                             │
│    ┌──────────┐      ┌──────────┐      ┌──────────┐                      │
│    │Supervisor│◄────►│Supervisor│◄────►│Supervisor│                      │
│    │  Leader  │      │ Follower │      │ Follower │                      │
│    └──────────┘      └──────────┘      └──────────┘                      │
│         │                                                        (Raft)     │
└─────────┼───────────────────────────────────────────────────────────────────┘
          │
          │ Spawns & Monitors
          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                                 Data Plane                                  │
│                                                                             │
│  ┌────────────────────────┐    ┌────────────────────────┐                 │
│  │ UnifiedServerWorker    │    │ CPU Offload Workers    │                 │
│  │ • listener + HTTP path │    │ • bounded heavy tasks  │                 │
│  │ • cheap WAF decisions  │    │ • transform/scan exec  │                 │
│  └────────────────────────┘    └────────────────────────┘                 │
│                                                                             │
│  Default Contract:                                                          │
│  • One unified worker handles latency-sensitive I/O                         │
│  • CPU-heavy work is isolated in offload workers                            │
│  • Multi-unified-worker mode is advanced, not default scaling               │
└─────────────────────────────────────────────────────────────────────────────┘
```

#### Process Communication

```
┌─────────────────┐    gRPC      ┌─────────────────┐
│      CLI        │◄────────────►│   Supervisor    │
│ (CommandClient) │              │ (Control Plane) │
└─────────────────┘              └────────┬────────┘
                                           │ IPC
                                           ▼
                                  ┌─────────────────┐
                                  │    Workers      │
                                  │  (Data Plane)   │
                                  └─────────────────┘
```

**Communication Mechanisms:**
- **gRPC (TLS)**: Robust, typed API for remote management and CLI control.
- **Local IPC**: High-speed binary protocol for configuration and threat feed distribution.
- **QUIC Streams**: Mesh communication between Supervisors for global state.

### 4. WAF-WAF Mesh Networking

Supervisors communicate via QUIC to maintain a globally distributed protection mesh:

- **Distributed DDoS Mitigation** - Coordinated rate limiting.
- **Threat Intelligence** - P2P attack pattern sharing via DHT.
- **YARA Rules** - Global distribution of security signatures.

### 5. Deployment Modes

#### 1. Standalone / Supervisor Mode

The default execution mode (`synvoid`) runs a Supervisor and its managed workers.

```
Internet ──► [Unified Worker] ──► [CPU Offload Workers] ──► Upstreams
```

#### 2. High Availability Cluster

Multiple Supervisor nodes participating in a Raft consensus cluster.

```
           ┌─────────────────┐
           │   Load Balancer │
           └────────┬────────┘
                    │
       ┌────────────┼────────────┐
       │            │            │
       ▼            ▼            ▼
┌───────────┐ ┌───────────┐ ┌───────────┐
│Supervisor │ │Supervisor │ │Supervisor │
└─────┬─────┘ └─────┬─────┘ └─────┬─────┘
      │             │             │
      ▼             ▼             ▼
   Workers       Workers       Workers
```

## Quick Start

See `README.md` (quick start) and `docs/GETTING_STARTED.md` (full guide) —
the short version:

```bash
# Build, then start the Supervisor + workers from the release binary.
# `--config-path` takes the DIRECTORY holding main.toml + sites/.
cargo build --release
./target/release/synvoid --config-path ./config

# Reload configuration (propagates to workers)
./target/release/synvoid --rehash
```

Mesh participation (peers, seeds, trust) is configured in `main.toml` under the mesh
section, not via CLI flags. See `docs/WAF_MESH.md` and `architecture/mesh.md`.

## Next Steps

- [Getting Started](./GETTING_STARTED.md) - Get started with SynVoid
- [Process Management](./PROCESS_MANAGEMENT.md) - Supervisor & Worker details
- [Configuration Reference](./CONFIGURATION.md) - Full configuration options
- [Attack Detection](./ATTACK_DETECTION.md) - WAF detection rules
- [WAF Mesh](./WAF_MESH.md) - Mesh networking
