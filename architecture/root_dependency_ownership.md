# Root Dependency Ownership Ledger

This file records why each direct dependency in the root `synvoid` package exists. The root crate may depend on a crate only when the dependency is needed by a root-owned composition/runtime module, a temporary compatibility facade, or a documented migration blocker.

Classification values:

- `composition_runtime`: needed by root-owned startup/server/supervisor/worker/process code.
- `compat_facade`: retained for root compatibility paths only.
- `migration_blocker`: should move to a dedicated crate after blocker is resolved.
- `test_or_tooling`: needed only for tests, examples, or developer tooling.
- `remove_candidate`: appears removable after verification.

`Allowed root paths` is the mechanically checked entitlement: top-level `src/`
paths (file stems for root files, directory names otherwise) where root code may
reference the dependency, measured 2026-09-12, re-verified Phase 31 (2026-09-12) and enforced by
`root_dependency_entitlement_guard` in `tools/synvoid-repo-guards/tests/module_ownership.rs`.
`tests/, benches/` means test/tooling use only; `—` means no root consumer is
entitled (any new `use` must reclassify the row first). `test_or_tooling` rows are
exempt from the production-consumer requirement but must have a test/bench consumer.
`migration_blocker` rows with `—` are additionally fail-closed: a new production
reference fails the guard until the row is reclassified with a reason.

## Dependency Ledger

| Dependency | Root owner module(s) | Classification | Feature gate | Reason | Next action | Allowed root paths |
|------------|----------------------|----------------|--------------|--------|-------------|--------------------|
| tokio | server, supervisor, worker, startup, commands | composition_runtime | default | async runtime and task orchestration | keep | admin, bin, commands, honeypot_port, http, http_client, log_controller, process, sandbox, server, serverless, startup, supervisor, tarpit, tcp, test_utils, tls, udp, waf, worker |
| hyper | http, http_client | composition_runtime | default | HTTP/1 and HTTP/2 server and client | keep | http, tls |
| hyper-util | http, http_client | composition_runtime | default | HTTP connection pooling and utilities | keep | http, tls |
| eggserve-server | http, tls | composition_runtime | default | Phase 75–77: exact-pinned (`=0.3.1`) direct H1 runtime for the EggServe adapter (`src/http/eggserve_h1.rs`) and the TLS-H1 convergence (`src/tls/server.rs` ALPN branch); no eggserve-core | keep | http, tls |
| eggserve-primitives | http, tls | composition_runtime | default | Phase 75–77: exact-pinned (`=0.2.1`, `http-interop` cfg gate for trailer accessors) canonical request/response values for the EggServe adapter and TLS `TlsInfo` context | keep | http, tls |
| hyper-rustls | — | remove_candidate | — | Phase 31: removed from root (0 src uses; egress TLS owned by synvoid-http-client) | removed Phase 31 | — |
| tower | tls, tests | composition_runtime | default | Admin HTTPS accept loop (`src/tls/admin_listener.rs`, `tower::Service::call`); `[dev-dependencies]` util still serves admin contract `oneshot` tests | keep | tls |
| tower-http | http, admin | composition_runtime | default | HTTP middleware (filesystem, CORS) | keep | admin |
| axum | admin, http, server, tls | composition_runtime | default | REST API framework for admin endpoints + worker data-plane admin listener; `tls/admin_listener` terminates HTTPS for the admin router | keep | admin, bin, http, server, tls |
| axum-extra | — | remove_candidate | — | Phase 31: removed from root (0 src uses; canonical use in domain crates) | removed Phase 31 | — |
| http-body | http | composition_runtime | default | Phase 75: frame polling/mapping in the EggServe direct-H1 adapter (`src/http/eggserve_h1.rs` only) | keep | http |
| http-body-util | http, http_client | composition_runtime | default | HTTP body adapter utilities | keep | honeypot_port, http, server, tls |
| bytes | utils, buffer | composition_runtime | default | Efficient byte buffer management | keep | honeypot_port, http, http_client, mesh, server, serverless, tarpit, tls, waf, worker |
| serde | config, throughout | composition_runtime | default | Serialization framework | keep | admin, bin, honeypot_port, http, icmp_filter, mesh, platform, process, waf, worker |
| serde_json | config, admin, logging | composition_runtime | default | JSON serialization | keep | admin, bin, commands, honeypot_port, http, icmp_filter, platform, process, sandbox, server, serverless, supervisor, waf, worker |
| postcard | utils, mesh | composition_runtime | default | Compact binary serialization for distributed state | keep | supervisor, worker |
| rkyv | — | remove_candidate | — | Phase 31: removed from root (0 src uses; canonical rkyv 0.8 use in domain crates) | removed Phase 31 | — |
| toml | config | composition_runtime | default | TOML config file parsing | keep | admin, bin, server |
| anyhow | throughout | composition_runtime | default | Error context and chaining | keep | http_client, server |
| bitflags | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| tracing | throughout | composition_runtime | default | Structured logging framework | keep | admin, bin, commands, common, geo, honeypot_port, http, icmp_filter, log_controller, mesh, plugin, process, sandbox, server, serverless, startup, supervisor, tcp, tls, udp, utils, waf, worker |
| tracing-subscriber | startup | composition_runtime | default | Log output formatting and filtering | keep | bin, log_controller |
| tracing-appender | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| stegoeggo | worker | composition_runtime | default | Steganography detection in worker image-rights admission (src/worker/image_rights.rs), not WAF | keep | worker |
| regex | waf, logging, admin | composition_runtime | default | Pattern matching for WAF rules and log parsing | keep | admin, honeypot_port |
| parking_lot | throughout | composition_runtime | default | Fast mutex and RwLock implementations | keep | admin, honeypot_port, http, log_controller, process, sandbox, server, serverless, supervisor, tarpit, tcp, tls, udp, waf, worker |
| dashmap | http_client, mesh | composition_runtime | default | Concurrent hash map for connection pools | keep | mesh, process, udp, waf, worker |
| arc-swap | config, http_client | composition_runtime | default | Atomic Arc pointer swapping for hot config | keep | admin, waf |
| moka | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| memmap2 | — | remove_candidate | — | Phase 42: removed from root (0 src uses; mmap owned by synvoid-upstream) | removed Phase 42 | — |
| metrics | metrics | composition_runtime | default | Metrics facade for observability | keep | admin, honeypot_port, http, icmp_filter, log_controller, process, server, supervisor, tarpit, tcp, tls, udp, waf, worker |
| metrics-024 | metrics | composition_runtime | default | metrics 0.24 facade used only by `src/supervisor/telemetry_bridge.rs` to install / emit into the `metrics-exporter-prometheus` recorder; rest of the workspace continues to use the `metrics` 0.22 facade | keep | supervisor |
| metrics-exporter-prometheus | metrics | composition_runtime | default | Prometheus metrics endpoint | keep | admin, supervisor |
| http | http, http_client | composition_runtime | default | HTTP type definitions | keep | admin, honeypot_port, http, http_client, server, serverless, theme, tls, waf, worker |
| ipnetwork | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| rand | admin, commands, honeypot_port, process, supervisor, tarpit, waf | composition_runtime | default | Random number generation (admin tokens, PoW challenges, request IDs) | keep | admin, commands, honeypot_port, process, supervisor, tarpit, waf |
| base64 | utils, mesh | composition_runtime | default | Base64 encoding/decoding | keep | admin, commands, server, waf |
| sha2 | admin, process, supervisor, waf, worker | composition_runtime | default | SHA-256 hashing | keep | admin, process, supervisor, waf, worker |
| hex | admin, commands, honeypot_port, waf | composition_runtime | default | Hex encoding/decoding | keep | admin, commands, honeypot_port, waf |
| futures | http_client, proxy | composition_runtime | default | Async stream and future utilities | keep | admin, http, tarpit, waf, worker |
| sysinfo | admin, startup | composition_runtime | default | System resource monitoring | keep | admin, process, worker |
| nix | tls, worker | composition_runtime | default | Unix system calls (signals, sockets, process) | keep | tls, worker |
| chrono | config, logging | composition_runtime | default | Date/time handling with serde support | keep | admin, http, sandbox, serverless, waf, worker |
| notify | — | remove_candidate | — | Phase 31: removed from root (0 `notify::` uses; watcher owned by synvoid-tls + synvoid-plugin-runtime) | removed Phase 31 | — |
| aho-corasick | — | remove_candidate | — | Phase 31: removed from root (0 src uses; canonical WAF use in synvoid-waf) | removed Phase 31 | — |
| unicode-normalization | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| libinjectionrs | — | remove_candidate | — | Phase 31: removed from root (0 src uses; canonical WAF use in synvoid-waf) | removed Phase 31 | — |
| serde_bytes | — | remove_candidate | — | Phase 31: removed from root (0 src uses; canonical use in synvoid-ipc) | removed Phase 31 | — |
| synvoid-cli | commands | composition_runtime | default | CLI argument parsing definitions | keep | commands, main |
| synvoid-config | config, honeypot_port, server | composition_runtime | default | Configuration types and ConfigManager; honeypot_port translates the persisted honeypot DTO into runtime-owned honeypot config (Phase 106); `server` owns the canonical persisted-DNS-config → runtime-DTO adapter `server/dns_runtime_config.rs` (Phase 125); `geo` reads `GeoIpConfig`/`SiteGeoipConfig` to build the DNS country-lookup capability (Phase 138) | keep | admin, commands, config, geo, honeypot_port, http, icmp_filter, server, static_files, supervisor, tls, waf, worker |
| synvoid-dns | dns, geo, server, tls, worker | composition_runtime | dns | DNS server with DNSSEC validation; six required SynVoid siblings and optional mesh remain (Phase 109 extraction DEFER); `server` consumes DNS-owned runtime DTOs when composing `DnsServer` (Phase 126); `tls` holds the composition-owned adapters implementing the DNS encrypted-transport capabilities over `synvoid-tls` (Phase 134); `geo` holds the adapter presenting `synvoid-geoip` as the DNS-owned `CountryLookup` capability (Phase 135); `worker` holds the adapter presenting `synvoid-mesh`'s `RecordStoreManager`/`DhtRoutingManager` as the DNS-owned `DhtRecordStore`/`DhtGlobalLocator` capabilities (Phase 139) — it lives beside the mesh handles it wraps, in a `keep_app_root` composition root, not in the request path | keep | dns, geo, server, tls, worker |
| synvoid-icmp-filter | icmp_filter | composition_runtime | icmp-filter | ICMP filtering | keep | icmp_filter |
| synvoid-honeypot | honeypot_port, worker | composition_runtime | default | Honeypot runtime with injected transport and publisher; persisted-config and mesh adapter remain root-owned (Phases 106–107; extraction DEFER) | keep | honeypot_port, worker |
| synvoid-upload | admin, http, server, waf, worker | composition_runtime | default | File upload handling in synvoid_upload; root upload/ removed Phase 03 | keep | admin, http, server, waf, worker |
| synvoid-yara | worker, supervisor, sandbox | composition_runtime | default | Canonical YARA engine for CPU worker + mesh validator injection and the `YaraExecutor` seam adapters (Phase 26 single yara-x owner; Phase 29 jail service lives in synvoid-jail-runtime; residual Phase 03 adds src/sandbox/yara_executor.rs) | keep | sandbox, supervisor, worker |
| synvoid-ipc | process | composition_runtime | default | IPC transport abstractions | keep | http, process, sandbox, supervisor, worker |
| synvoid-http-client | http_client | composition_runtime | default | HTTP client pool and QUIC dispatch | keep | http, http_client, tls |
| synvoid-platform | platform facade + http, server, startup, supervisor, tls, worker | composition_runtime | default | Platform detection and OS abstractions (Phase 32: single owner; root internals import the crate directly) | keep | http, platform, server, startup, supervisor, tls, worker |
| synvoid-upstream | upstream | composition_runtime | default | Upstream server selection; composition-owned per-site health pools and metrics enrichment (`src/server/upstream_site_pools.rs`, worker heartbeat) | keep | lib, server, worker |
| synvoid-tunnel | tunnel | composition_runtime | default | Tunnel backend routing | keep | tunnel |
| hickory-proto | — | remove_candidate | — | Phase 31: removed from root + dns feature (0 src uses; DNS wire owned by synvoid-dns) | removed Phase 31 | — |
| hickory-resolver | — | remove_candidate | — | Phase 31: removed from root + dns feature (0 src uses; resolution owned by synvoid-dns) | removed Phase 31 | — |
| thiserror | throughout | composition_runtime | default | Derive macro for error types | keep | admin, honeypot_port, icmp_filter, mesh, process, server, serverless, tcp, udp |
| getrandom | — | remove_candidate | — | Phase 31: removed from root + dns feature (0 `getrandom::` uses) | removed Phase 31 | — |
| clap | commands | composition_runtime | default | CLI subcommand parsing | keep | bin, main |
| tempfile | tests | remove_candidate | — | Phase 31: moved from [dependencies] to [dev-dependencies] (test fixtures + src unit tests) | moved to dev-deps Phase 31 | — |
| uuid | config, tests | composition_runtime | default | UUID generation for request IDs | keep | admin, serverless |
| pin-project-lite | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| bcrypt | — | remove_candidate | — | Phase 43: removed from root (0 src uses; canonical bcrypt use in synvoid-auth `PasswordCrypto` + synvoid-admin bounded verifier) | removed Phase 43 | — |
| dirs | — | remove_candidate | — | Phase 31: removed from root (0 `dirs::` uses) | removed Phase 31 | — |
| flate2 | tests | remove_candidate | — | Phase 31: moved from [dependencies] to [dev-dependencies] (worker minifier unit-test fixtures) | moved to dev-deps Phase 31 | — |
| tar | — | remove_candidate | — | Phase 31: removed from root (0 `tar::` uses) | removed Phase 31 | — |
| mime_guess | admin | composition_runtime | default | MIME type detection for SPA static file serving | keep | admin |
| pqc | — | remove_candidate | — | Phase 31: removed from root (0 src uses; owned by synvoid-config/synvoid-integrity) | removed Phase 31 | — |
| zeroize | — | remove_candidate | — | Phase 31: removed from root (0 src uses; owned by synvoid-dnssec-keystore) | removed Phase 31 | — |
| walkdir | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| rusqlite | block_store | composition_runtime | default | SQLite for block store persistence | keep | honeypot_port, waf |
| tokio-rustls | http_client, tls | composition_runtime | default | TLS stream integration with Tokio | keep | tls |
| rustls | tls | composition_runtime | default | Phase 31 removed it from root when root had 0 direct `rustls::` uses. Phase 134 re-introduced it for exactly one use: `src/tls/dns_providers.rs` implements the DNS-owned `SecureTransportConfig`, whose signature is `Result<Arc<rustls::ServerConfig>, String>`, and composition must name that type to satisfy the trait. Defaults (aws-lc-rs + prefer-post-quantum + tls12, no `ring`) match the set `synvoid-tls` already pins, so the process keeps a single CryptoProvider and adds no supply-chain surface | keep | tls |
| rustls-pki-types | — | remove_candidate | — | Phase 31: removed from root (0 src uses; owned by synvoid-tls + synvoid-http-client) | removed Phase 31 | — |
| aws-lc-rs | — | remove_candidate | — | Phase 31: removed from root (0 src uses; TLS backend owned by synvoid-tls) | removed Phase 31 | — |
| subtle | admin, bin, process, waf | composition_runtime | default | Constant-time comparisons for security | keep | admin, bin, process, waf |
| cryptoki | — | remove_candidate | — | Phase 30: removed from root (no `dep:cryptoki` edge). PKCS#11/HSM ownership moved to `synvoid-dnssec-keystore` behind its opt-in `pkcs11`/`hsm` features (root `dns-hsm`); normal builds carry no PKCS#11 provider surface | Phase 30 extraction | — |
| quinn | http3, tunnel | composition_runtime | default | QUIC protocol implementation | keep | tcp |
| zip | — | remove_candidate | — | Phase 32: removed from root (0 src uses; Wintun extraction owned by synvoid-platform, server archives by synvoid-serverless) | removed Phase 32 | — |
| libloading | — | remove_candidate | — | Phase 32: removed from root (0 src uses; Windows Wintun loading owned by synvoid-platform, `#[cfg(windows)]`). Must NOT be used for plugin loading: plugin loader authority moved to synvoid-native-extension in Phase 28 | removed Phase 32 | — |
| synvoid-native-extension | plugin | composition_runtime | unsafe-native-extensions (opt-in, off by default) | Explicit unsafe in-process native extension loader (Phase 28): ABI/version checks, path/hash/permission validation, library lifetime, narrow backend trait | keep | plugin |
| aya | worker | composition_runtime | flood-ebpf | eBPF program loading for SYN flood detection | keep | icmp_filter, waf |
| synvoid-utils | throughout | composition_runtime | default | Shared utilities (DrainFlag, buffer, IP utils) | keep | admin, http, lib, utils, waf, worker |
| synvoid-core | waf, proxy, utils | composition_runtime | default | Core WAF and proxy types + canonical URL decoding (`synvoid_core::url` re-exported by `src/utils.rs`, Phase 35 — no second copy) | keep | admin, supervisor, utils, waf, worker |
| synvoid-tarpit | tarpit | composition_runtime | default | Tarpit Markov chain generation | keep | tarpit, waf |
| synvoid-auth | admin, waf | compat_facade | default | Canonical AuthManager/session/CSRF/lockout in synvoid_auth; root auth/ removed Phase 03; consumed from src/waf; optional browser login (`[admin.browser_auth]`) wires `AuthManager` in `src/admin` | keep | admin, waf |
| synvoid-challenge | server, waf | compat_facade | default | Canonical ChallengeManager/ChallengeConfig/mesh-PoW in synvoid_challenge; root challenge/ removed Phase 03; consumed from src/server, src/waf | keep | server, waf |
| synvoid-waf | waf | composition_runtime | default | WAF rule engine and detection | keep | http, server, waf |
| synvoid-rate-limit | waf, utils | composition_runtime | default | Shared lock-free rate-limit mechanism (Phase 33): sliding windows + neutral contracts consumed by root WAF composition (ratelimit core, ASN tracker); `utils/ratelimit` is a compat re-export over it | keep | utils, waf |
| synvoid-plugin-runtime | plugin | composition_runtime | default | WASM plugin runtime and instance pooling | keep | admin, plugin, sandbox, spin, worker |
| synvoid-jail-runtime | sandbox | composition_runtime | default | Child-side jail execution package (Phase 29): WASM/YARA services + sandbox-entry sequencing + dedicated binaries; root sandbox facades/shims delegate to it | keep | sandbox |
| synvoid-tls | tls | composition_runtime | default | TLS termination and ACME; `admin` reads `HYBRID_PQ_KEY_EXCHANGE_COMPILED_IN` for `/system/capabilities`; `server` uses TLS helpers at the HTTPS integration boundary | keep | admin, server, supervisor, tls |
| synvoid-proxy-cache | — | remove_candidate | — | Phase 31: removed from root (0 src uses; root proxy_cache/ removed Phase 03) | removed Phase 31 | — |
| synvoid-admin | admin | composition_runtime | default | Admin API handler types; HTTP file-manager/WebDAV/directory surfaces reuse the bounded admin bearer verifier (`synvoid_admin::auth`) at the composition boundary | keep | admin, http |
| synvoid-proxy | proxy | composition_runtime | default | Reverse proxy routing and location matching; worker-local multi-lane proxy cache purge hub (`local_proxy_cache_purge_hub`) wired from `src/server` startup and HTTP/HTTPS `serve` | keep | http, location_matcher, protocol, proxy, router, router_adapter, server, streaming, tls, waf, worker |
| synvoid-http | http | composition_runtime | default | Canonical HTTP parsing/normalization/body-policy/dispatch; root `http` is application composition over it (Phase 20); root `http_client` shim re-exports the Phase 34 WAF-body owner (Phase 34); root `admin` implements the crate-owned `RequestLogSink` trait for `AdminState` (admin-panel operator-correctness Phase 04: the request path names the trait, never the state) | keep | admin, http, http_client, listener, server, tls, waf, worker |
| synvoid-http3 | http3, waf | composition_runtime | default | HTTP/3 QUIC server; root WAF adapter implements the crate-owned narrow service trait | keep | http3, waf |
| synvoid-serverless | serverless | composition_runtime | default | Serverless WASM function runtime | keep | serverless, worker |
| synvoid-geoip | geoip | composition_runtime | default | GeoIP database lookups; `geo` holds the adapter that presents the provider as the DNS-owned `CountryLookup` capability (Phase 135). **Phase 138: composition builds the `GeoIpManager` from `[geoip]`** via `crate::geo::country_lookup_from_config`, so the capability is wired end-to-end | keep | admin, geo, lib |
| synvoid-integrity | — | migration_blocker | default | No direct root consumer in src/ (measured 2026-09-12); retained for origin_key_exchange feature-surface wiring (synvoid-integrity/origin_key_exchange) | Phase 31 removal audit | — |
| synvoid-mesh | mesh, honeypot_port (control sink) | composition_runtime | mesh | Mesh networking, DHT, transport, Raft; Phase 110 retained internally because no one-way application-service-free seam qualified. Residual Phase 02 adds the late-bound honeypot control sink in `src/honeypot_port/mod.rs` | keep | admin, honeypot_port, http, mesh, supervisor, worker |
| synvoid-mesh-protocol | waf | composition_runtime | mesh | Low-capability wire/identity verification vocabulary (Phase 27); feed signature + threat value types without DHT/Raft/SQLite/YARA | keep | waf |
| synvoid-app-handlers | fastcgi, mime | composition_runtime | default | Application protocol handlers; root cgi/ + php/ removed Phase 03 (canonical synvoid_app_handlers::cgi/php); root facades remain for fastcgi/mime | keep | fastcgi, mime |
| synvoid-metrics | metrics | composition_runtime | default | Metrics collection and export; site metrics payload enrichment for upstream backend health | keep | admin, http, metrics, server, supervisor, tls, worker |
| synvoid-theme | theme | composition_runtime | default | Theme rendering and templates | keep | theme |
| synvoid-block-store | block_store | composition_runtime | default | Block store persistence and export | keep | admin, block_store, process, supervisor, waf, worker |
| synvoid-app-server | app_server | composition_runtime | default | Granian app-server integration | keep | app_server, worker |
| synvoid-vpn-client | vpn_client | composition_runtime | default | VPN client tunnel management | keep | vpn_client |
| synvoid-filter | tcp, udp | composition_runtime | default | Protocol filtering traits and engine; root filter/ removed Phase 03; consumed from src/tcp, src/udp | keep | tcp, udp |
| synvoid-static-files | static_files | composition_runtime | default | Static file serving and directory listing | keep | http, static_files, tls, worker |
| url | config, http | composition_runtime | default | URL parsing and manipulation | keep | admin, http |
| syslog | logging | remove_candidate | default | Syslog transport (dead module - logging removed) | removed with logging module | — |
| log | — | remove_candidate | — | Phase 31: removed from root (0 `log::` uses; tracing is the facade) | removed Phase 31 | — |
| schemars | config | composition_runtime | default | JSON Schema generation for config | keep | admin, commands, mesh |
| utoipa | admin | composition_runtime | default | OpenAPI schema generation | keep | admin |
| utoipa-swagger-ui | admin | composition_runtime | swagger-ui | Swagger UI for API docs | keep | admin |
| prost | supervisor (codegen) | composition_runtime | default | Required for tonic codegen: build.rs tonic-prost-build emits `::prost::Message` derives consumed via supervisor::api::proto (OUT_DIR, not src/ `use`); exempted in ENTITLEMENT_EXCEPTIONS | keep (codegen runtime) | supervisor |
| lru_time_cache | http_client | composition_runtime | default | Time-expiring LRU cache | keep | waf |
| indexmap | — | remove_candidate | — | Phase 31 review: no root `src/` consumer (0 uses); retained manifest edge removed | removed 2026-12 | — |
| ahash | http_client, mesh | composition_runtime | default | Fast hashing for concurrent maps | keep | utils |
| smallvec | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| aes-gcm | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| async-trait | throughout | composition_runtime | default | Async trait support | keep | honeypot_port, http, mesh, sandbox, waf, worker |
| daemonize2 | startup | composition_runtime | default | Process daemonization | keep | startup |
| digest | — | remove_candidate | — | Phase 31: removed from root (0 `digest::` uses) | removed Phase 31 | — |
| ed25519-dalek | supervisor, waf | composition_runtime | default | Ed25519 signatures | keep | supervisor, waf |
| rsa | — | remove_candidate | — | Phase 31: removed from root (0 `rsa::` uses; verification owned by synvoid-dns/keystore) | removed Phase 31 | — |
| rand_core_06 | — | remove_candidate | — | Phase 31: removed from root with pqc (shim owned by pqc crate) | removed Phase 31 | — |
| hkdf | — | remove_candidate | — | Residual corrective Phase 07: removed from root (0 root `hkdf::` uses; canonical HKDF is owned by synvoid-dns, synvoid-mesh and synvoid-tunnel) | removed 2026-11-20 | — |
| hmac | process, waf | composition_runtime | default | HMAC message authentication | keep | process, waf |
| socket2 | tcp, udp | composition_runtime | default | Low-level socket options | keep | tcp, udp |
| sha1 | — | remove_candidate | — | Phase 31: removed from root (0 `sha1::` uses; DS/NSEC3 interop owned by synvoid-dns/keystore) | removed Phase 31 | — |
| sha3 | — | remove_candidate | — | Phase 31: removed from root (0 `sha3::` uses) | removed Phase 31 | — |
| x25519-dalek | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| base32 | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| libc | tcp, honeypot_port, waf | composition_runtime | default | Raw libc bindings for Unix syscalls; `waf/assembly.rs` uses `getnameinfo` for crawler rDNS | keep | honeypot_port, tcp, waf |
| windows-sys | — | remove_candidate | — | Phase 32: removed from root (0 src uses; Windows API bindings owned by synvoid-platform and other domain crates, `#[cfg(windows)]`) | removed Phase 32 | — |
| tonic | admin | composition_runtime | default | gRPC framework for supervisor control | keep | supervisor |
| tonic-reflection | — | remove_candidate | — | Phase 31: removed from root (0 src uses) | removed Phase 31 | — |
| tonic-prost | supervisor (codegen) | composition_runtime | default | Required for tonic gRPC Codec (ProstCodec) backing supervisor control API; no direct `tonic_prost::` in src/ (generated code only); exempted in ENTITLEMENT_EXCEPTIONS | keep (codegen runtime) | supervisor |
| openraft | — | remove_candidate | — | Phase 31: removed from root + mesh feature (0 src uses; Raft owned by synvoid-mesh) | removed Phase 31 | — |
| async-stream | http_client, mesh | composition_runtime | default | Async stream macro | keep | tarpit |

## Build Dependencies

> Phase 138 note: the tripwire guard `geoip_provider_is_still_unwired_by_composition` was deleted and replaced by the positive gate `geoip_capability_is_wired_through_composition` (`tools/synvoid-repo-guards/tests/dns_dependency_edges.rs`). The deleted guard exempted `src/geo/`, so it would never have fired for legitimate wiring.

| Dependency | Root owner module(s) | Classification | Feature gate | Reason | Next action | Allowed root paths |
|------------|----------------------|----------------|--------------|--------|-------------|--------------------|
| tonic-prost-build | admin (protobuf codegen) | composition_runtime | default | Protobuf code generation for gRPC admin/control APIs | keep | build.rs |
| chrono | admin (protobuf codegen) | composition_runtime | default | Timestamp types in protobuf code generation | keep | build.rs |
