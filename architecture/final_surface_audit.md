# Final Public Surface Audit

Phase 10 closure audit (Phase 31 re-verified: module classifications unchanged;
feature matrix gains the hardened/minimal profile verdict, §5; Phase 35
re-verified: `platform` is a pure alias facade with no root-owned
implementations, `utils` URL decoding delegates to `synvoid-core`, counts are
51 workspace members / 43 `synvoid-*` crates under `crates/`). Classifies
every public surface of the SynVoid codebase as stable, internal, transitional, test-only, or deprecated.

## 1. Root Crate Exports (`src/lib.rs`)

### Root-Owned Composition Modules

| Module | Classification | Stability | Owner | Notes |
|--------|---------------|-----------|-------|-------|
| `commands` | `keep_app_root` | internal | root | Typed CLI dispatch; plan/execute/runtime-launch boundary |
| `common` | `keep_app_root` | internal | root | Panic handler setup (53 lines) |
| `drain` | `keep_app_root` | internal | root | Connection drain state for graceful shutdown |
| `log_controller` | `keep_app_root` | internal | root | Runtime log level management |
| `sandbox` | `keep_app_root` | internal | root | Supervised WASM/YARA jail entry points + execution services + policy client (Phase 22 operational; spec: `sandbox_jail_protocol.md`) |
| `server` | `keep_app_root` | internal | root | UnifiedServer composition root (1344 lines) |
| `startup` | `keep_app_root` | internal | root | Process startup and bootstrap |
| `supervisor` | `keep_app_root` | internal | root | Supervisor process lifecycle (re-exports submodules) |
| `platform` | `facade_existing_crate` | transitional | synvoid-platform | Pure alias facade (module aliases + historical top-level re-exports only; no root-owned implementations since Phase 32; guard `platform_canonicalization_guard`) |
| `tcp` | `keep_app_root` | internal | root | TCP proxy with protocol detection |
| `tarpit` | `keep_app_root` | internal | root | Facade re-exports from synvoid-tarpit; root-owned handler/manager |
| `udp` | `keep_app_root` | internal | root | UDP proxy |
| `utils` | `keep_app_root` | internal | root (composition) + synvoid-utils (shared) + synvoid-core (URL) + synvoid-rate-limit (ratelimit compat) | Re-exports from synvoid-utils; URL decoding re-exports synvoid-core (Phase 35, no second copy); `ratelimit/` compat over synvoid-rate-limit; root-only ResultExt/OptionExt/errors/HotHashMap/parse_host_port/hash_ip/format_duration (see `src/utils.rs` disposition) |
| `worker` | `keep_app_root` | internal | root | Worker process runtime and composition |
| `http` | `keep_app_root` | internal | root (composition) + synvoid-http (shared) | 24 thin facades + 11 narrow-trait adapters + 5 app handlers + HttpServer composition root; canonical parsing/normalization/dispatch in crate (Phase 20) |
| `admin` | `keep_app_root` | internal | root (composition) + synvoid-admin (handler logic/DTOs) | Axum transport/router/middleware composition + thin adapters over typed manager ops; reusable handler logic canonical in synvoid-admin (Phase 21) |
| `plugin` | `keep_app_root` | internal | root (composition) + synvoid-plugin-runtime (runtime) | Facade re-exporting crate PluginManager/Lifecycle + root-owned mesh-aware resolution; watcher/epoch owned by PluginRuntimeOwner (Phase 21) |
| `tls` | `keep_app_root` | internal | synvoid-tls (core) + root (server integration) | Re-exports + root-owned `HttpsServer` listener/integration (Phase 20) |
| `http_client` | `facade_existing_crate` | transitional | synvoid-http-client + root | Re-exports crate; root retains only QUIC tunnel dispatch + `streaming_waf_body` shim pointing at `synvoid-http` (Phase 34); transport is policy-free (no config/core/metrics edges) |

### Application Composition Modules (closed `split_required`; see ledger)

| Module | Classification | Stability | Owner | Notes |
|--------|---------------|-----------|-------|-------|
| `waf` | `keep_app_root` | stable | synvoid-waf (engine) + root (composition) | WafCore/AppWaf composition + adapters root-owned; detectors/policy/traits canonical in crate (Phase 19) |

(`auth` and `challenge` pure facades removed in Phase 03; canonical
`synvoid_auth` / `synvoid_challenge` — see `facade_disposition_matrix.md` §4.)

### Compatibility Facades (facade_existing_crate)

| Module | Classification | Stability | Target Crate | Notes |
|--------|---------------|-----------|-------------|-------|
| `app_server` | `facade_existing_crate` | transitional | synvoid-app-server | Pure re-export facade |
| `block_store` | `facade_existing_crate` | transitional | synvoid-block-store | Pure re-export facade |
| `buffer` | `facade_existing_crate` | transitional | synvoid-utils | Inline re-export |
| `config` | `facade_existing_crate` | transitional | synvoid-config | Facade with compat submodules |
| `dns` | `facade_existing_crate` | transitional | synvoid-dns | Feature-gated re-export |
| `fastcgi` | `facade_existing_crate` | transitional | synvoid-app-handlers | Pure re-export facade |
| `geoip` | `facade_existing_crate` | transitional | synvoid-geoip | Root re-export (`pub use`) |
| `honeypot_port` | `facade_existing_crate` | transitional | synvoid-honeypot | Pure re-export facade |
| `http3` | `facade_existing_crate` | transitional | synvoid-http3 | Pure re-export facade |
| `icmp_filter` | `keep_app_root` | internal | root | Feature-gated; network-level filtering |
| `listener` | `facade_existing_crate` | transitional | synvoid-http | Pure re-export facade |
| `location_matcher` | `facade_existing_crate` | transitional | synvoid-proxy | Pure re-export facade |
| `mesh` | `facade_existing_crate` | transitional | synvoid-mesh | Pure re-export facade; feature-gated |
| `metrics` | `facade_existing_crate` | transitional | synvoid-metrics | Facade with local tests |
| `mime` | `facade_existing_crate` | transitional | synvoid-app-handlers | Pure re-export facade |
| `process` | `facade_existing_crate` | transitional | synvoid-ipc | Pure re-export facade |
| `protocol` | `facade_existing_crate` | transitional | synvoid-proxy | Pure re-export facade |
| `proxy` | `facade_existing_crate` | transitional | synvoid-proxy | Facade with local adapter |
| `router` | `facade_existing_crate` | transitional | synvoid-proxy | Pure re-export facade |
| `router_adapter` | `facade_existing_crate` | transitional | synvoid-proxy | Pure re-export facade |
| `serialization` | `facade_existing_crate` | transitional | synvoid-utils | Root re-export (`pub use`) |
| `serverless` | `facade_existing_crate` | transitional | synvoid-serverless | Pure re-export facade |
| `spin` | `facade_existing_crate` | transitional | synvoid-plugin-runtime | Pure re-export facade |
| `static_files` | `facade_existing_crate` | transitional | synvoid-static-files | Facade with local adapter |
| `streaming` | `facade_existing_crate` | transitional | synvoid-proxy | Pure re-export facade |
| `theme` | `facade_existing_crate` | transitional | synvoid-theme | Pure re-export facade |
| `tunnel` | `facade_existing_crate` | transitional | synvoid-tunnel | Pure re-export facade |
| `upstream` | `facade_existing_crate` | transitional | synvoid-upstream | Root re-export (`pub use`) |
| `vpn_client` | `facade_existing_crate` | transitional | synvoid-vpn-client | Pure re-export facade |

### Legacy/Stale Modules

| Module | Classification | Stability | Notes |
|--------|---------------|-----------|-------|
| `auth`, `cgi`, `challenge`, `filter`, `integrity`, `php`, `proxy_cache`, `upload` | `legacy_or_stale` | removed | Removed in Phase 03 (zero-value facades; canonical crates in `facade_disposition_matrix.md` §4). Former `serder` row removed earlier (canonical `synvoid_utils::serialization`). |

### Top-Level Re-exports

| Re-export | Source | Classification | Stability | Notes |
|-----------|--------|---------------|-----------|-------|
| `ConfigManager` | `config::ConfigManager` | `compat_facade` | transitional | Compatibility path |
| `errors` | `utils::errors` | `internal_public_for_crate_boundary` | stable_within_workspace | Shared error types |
| `urlencoding_decode` | `utils::urlencoding_decode` | `internal_public_for_crate_boundary` | stable_within_workspace | Utility function |
| `DrainFlag` | `utils::DrainFlag` | `internal_public_for_crate_boundary` | stable_within_workspace | Shared drain flag |
| `OptionExt` | `utils::OptionExt` | `internal_public_for_crate_boundary` | stable_within_workspace | Extension trait |
| `ResultExt` | `utils::ResultExt` | `internal_public_for_crate_boundary` | stable_within_workspace | Extension trait |
| `RunningFlag` | `utils::RunningFlag` | `internal_public_for_crate_boundary` | stable_within_workspace | Shared running flag |
| `WafCore` | `waf::WafCore` | `internal_public_for_crate_boundary` | stable_within_workspace | Root-owned WAF application composition (`AppWaf` alias) |
| `WafCoreConfig` | `waf::WafCoreConfig` | `internal_public_for_crate_boundary` | stable_within_workspace | Root-owned composition constructor (`AppWafConfig` alias) |

## 2. Binary Targets

| Binary | Path | Classification | Stability | Notes |
|--------|------|---------------|-----------|-------|
| `synvoid` | `src/main.rs` | `stable_public` | stable | Main CLI entrypoint |
| `synvoid-vpn` | `src/bin/synvoid-vpn.rs` | `stable_internal` | stable | VPN client binary |
| `server` | `src/bin/server.rs` | `stable_internal` | stable | Server binary |

## 3. CLI Commands

| Command | Classification | Side Effects | Auth | Runtime Dependency | Tests |
|---------|---------------|-------------|------|-------------------|-------|
| Default (no flags) | runtime launch | starts supervisor | none | supervisor process | plan tests |
| `--configtest` | one-shot local | reads config files | none | filesystem only | plan tests |
| `--export-openapi` | one-shot local | stdout JSON | none | none | plan tests |
| `--export-api-spec` | one-shot local | stdout JSON | none | none | plan tests |
| `--genesis` | one-shot local | generates key | none | mesh feature | plan tests |
| `--show-node-info` | one-shot local | reads config | none | mesh feature | plan tests |
| `--generatetoken` | one-shot local | stdout token | none | none | plan tests |
| `--generatenewtoken` | one-shot local | writes config | none | filesystem | plan tests |
| `--hash-token` | one-shot local | stdout hash | none | none | plan tests |
| `--check-regex` | one-shot local | stdout result | none | none | plan tests |
| `--status` | supervisor control | IPC query | IPC auth | running supervisor | plan tests |
| `--stop` | supervisor control | IPC stop | IPC auth | running supervisor | plan tests |
| `--rehash` | supervisor control | IPC reload | IPC auth | running supervisor | plan tests |
| `--export-threat-feed` | supervisor control | IPC export | IPC auth | mesh feature | plan tests |
| `--restart` | pre-action + runtime | IPC stop + launch | IPC auth | running supervisor | plan tests |
| `--cpu-worker` | runtime launch | starts CPU worker | none | IPC to supervisor | plan tests |
| `--unified-server-worker` | runtime launch | starts unified worker | none | IPC to supervisor | plan tests |
| `--mesh-agent` | runtime launch | starts mesh agent | none | mesh feature | plan tests |
| `--wasm-jail` | runtime launch | starts WASM jail (framed stdio IPC, stderr logs) | none | none | plan tests + jail_isolation_guard |
| `--yara-jail` | runtime launch | starts YARA jail (framed stdio IPC, stderr logs) | none | none | plan tests + jail_isolation_guard |

## 4. Admin Endpoints Summary

248 method registrations across 187 distinct paths, declared in `src/admin/routes.rs` and served under the `/api` nest by `build_router_from_state()`. Handlers live in `src/admin/handlers/` — 24 local modules plus 4 re-exported from `synvoid-admin` (`logs`, `probes`, `stats`, `system`). Counts below are method registrations per category prefix.

### By Category

| Category | Endpoints | Method Mix | Feature Gate |
|----------|-----------|------------|-------------|
| Config (main + sub-sections) | 100 | GET/PUT | none (2 DNS/mesh-gated) |
| Sites | 11 | GET/POST/PUT/DELETE | none |
| Upstreams | 3 | GET/POST | none |
| Stats | 7 | GET | none |
| Logs | 5 | GET/PUT | none |
| System | 11 | GET/POST | none |
| Probes | 11 | GET/POST/DELETE | none |
| Threat Level | 11 | GET/POST/DELETE | none |
| Rule Feed | 4 | GET/POST | none |
| Observability | 6 | GET | none |
| Auth | 3 | POST/GET/DELETE | none |
| Theme | 4 | GET/PUT | none |
| TCP/UDP | 4 | GET/POST/DELETE | none |
| Alerting | 3 | GET/PUT/POST | none |
| API Discovery | 1 | GET | none |
| Plugins | 4 | GET/POST | mesh |
| Mesh Admin | 19 | GET/POST/DELETE | mesh |
| Mesh Topology | 2 | GET | mesh |
| Mesh Threat-Intel Policy | 2 | GET | mesh |
| Behavioral Intel | 2 | GET | mesh |
| YARA Rules | 10 | GET/POST/DELETE | mesh |
| ICMP Filter | 6 | GET/PUT/POST | icmp-filter |
| Serverless | 5 | GET/PUT | mesh |
| Spin | 5 | GET/POST/DELETE | mesh |
| Tier Keys | 4 | GET/POST | mesh |
| Honeypot | 4 | GET/POST/PUT | none |
| WebSocket | 2 | WS | none |

Notes on the less obvious rows: `Mesh Admin` counts `/api/mesh/*` handlers owned by
`mesh_admin.rs` plus the two `/api/v1/mesh/*` read aliases (19), excluding the
topology, threat-intel-policy, behavioral-intel, and `/api/mesh/wasm-modules`
rows, which are counted in their own categories. `Plugins` counts the four
`/api/plugins/*` routes; the plugin-owned `/api/mesh/wasm-modules` route sits
under the Mesh prefix. `ICMP Filter` is gated by `icmp-filter`, **not** `mesh`
(`icmp_routes()`), and `Honeypot` is **not** mesh-gated (`honeypot_routes()` is
merged unconditionally; controller availability is a runtime concern).

### Authority Classification

Authority variants are the `AdminMutationAuthority` enum in
`synvoid_core::admin_mutation` — note the variant is `AdminManual`, not `Admin`.

| Endpoint Type | Authority | Mutation Result | Audit | Propagation |
|--------------|-----------|----------------|-------|-------------|
| Config read | read-only diagnostic | N/A | no | N/A |
| Config write | AdminMutationAuthority::AdminManual | AdminMutationResult | AdminAuditEvent | NotApplicable (local-only) |
| Site CRUD | AdminMutationAuthority::AdminManual | **deferred** — typed DTOs (`Json<SiteDetail>`), not yet AdminMutationResult | no (deferred) | N/A |
| Block/Unblock | AdminMutationAuthority::AdminManual | AdminMutationResult | AdminAuditEvent | QueuedBestEffort |
| Mesh ban | AdminMutationAuthority::AdminManual | AdminMutationResult | AdminAuditEvent | QueuedBestEffort |
| Worker restart | AdminMutationAuthority::AdminManual | AdminMutationResult | AdminAuditEvent | local only |
| Threat level | AdminMutationAuthority::AdminManual | AdminMutationResult | AdminAuditEvent | NotApplicable (local-only) |
| YARA approve | AdminMutationAuthority::AdminManual | AdminMutationResult | AdminAuditEvent | QueuedBestEffort |
| Auth session | AdminMutationAuthority::AdminManual (Phase 12 conversion) | AdminMutationResult | AdminAuditEvent | AppliedLocalOnly |
| Stats/logs | read-only diagnostic | N/A | no | N/A |

`QueuedBestEffort` is best-effort placement in the propagation queue, never a
delivery acknowledgement and never canonical commit success. See
`architecture/admin_control_plane_authority.md`.

## 5. Feature Profile Support Matrix

| Profile | Command | Supported | CI Gated | Runtime Behavior |
|---------|---------|-----------|----------|-----------------|
| default | `cargo build` | Yes | Yes | socket-handoff + mesh + dns + erased_pool + swagger-ui + flood-ebpf (stays full-featured for compatibility; Phase 31) |
| no-default-features (hardened/minimal) | `--no-default-features` | Yes | Yes | Core only; no mesh, DNS, socket-handoff (supported hardened profile; Phase 31) |
| mesh | `--features mesh` | Yes | Yes | Mesh networking enabled |
| dns | `--features dns` | Yes | Yes | DNS server with DNSSEC |
| mesh,dns | `--features mesh,dns` | Yes | Yes | Full feature set |
| post-quantum | `--features post-quantum` | Yes | No | PQ TLS key exchange |
| wireguard | `--features wireguard` | Yes | No | WireGuard VPN tunnel |
| icmp-filter | `--features icmp-filter` | Yes | No | ICMP flood filtering |
| flood-ebpf | default / `--features flood-ebpf` | Yes | Default | eBPF SYN flood attempt (Linux); userspace fallback |
| buffer | `--features buffer` | Yes | No | Buffer pool in synvoid-utils |
| erased_pool | `--features erased_pool` | Yes | Default | Type-erased HTTP client pool |
| swagger-ui | `--features swagger-ui` | Yes | Default | OpenAPI docs UI |
| socket-handoff | `--features socket-handoff` | Yes | Default | Socket transfer between processes |

## 6. Guardrail Completeness

| Guard | Invariant | Strength | Known Gaps | Required for Release |
|-------|-----------|----------|------------|---------------------|
| `root_facade_boundary_guard` | Domain crates don't import root `synvoid::` | Strong (fail-closed) | None | Yes |
| `root_module_ledger_guard` | Root modules in lib.rs are in ledger | Strong (fail-closed) | None | Yes |
| `root_dependency_ownership_guard` | Root deps have ledger entries | Strong (fail-closed) | None | Yes |
| `unified_server_lifecycle_ownership_guard` | No mem::forget, registered spawns | Strong (fail-closed) | None | Yes |
| `supervisor_task_ownership_guard` | Spawns only in allowlisted locations | Strong (fail-closed) | None | Yes |
| `request_path_capability_boundary_guard` | Request path uses narrow traits | Strong (fail-closed) | None | Yes |
| `data_plane_composition_boundary_guard` | Request path doesn't import concrete infra | Strong (fail-closed) | None | Yes |
| `http_request_pipeline_boundary_guard` | HTTP dispatch doesn't import lifecycle | Strong (fail-closed) | None | Yes |
| `http_normalization_ownership_guard` | No second HTTP parser; shims delegate; no duplicate WAF-decision tables; facades resolve | Strong (fail-closed) | None | Yes |
| `http3_waf_boundary_guard` | HTTP/3 uses narrow traits only | Strong (fail-closed) | None | Yes |
| `mesh_id_boundary_guard` | Mesh-ID blocks admin-only | Strong (fail-closed) | None | Yes |
| `threat_intel_boundary_guard` | No raw lookups in enforcement | Strong (fail-closed) | None | Yes |
| `threat_intel_consumer_actionability_guard` | 7 enforcement rules | Strong (fail-closed) | None | Yes |
| `admin_mutation_response_guard` | Typed AdminMutationResult | Moderate (pattern scan) | None | Yes |
| `plugin_capability_boundary_guard` | 4 sandbox invariants | Strong (fail-closed) | None | Yes |
| `docs_path_reference_guard` | Markdown links valid | Strong (fail-closed) | None | Yes |
| `security_guard` (`security_observability_guard`) | Metric labels, registry signals; also asserts this doc covers every `synvoid_*` metric prefix | Strong (fail-closed) | None | Yes |
| `background_task_ownership_guard` | Background tasks registered | Strong (fail-closed) | None | Yes |
| `cli_command_dispatch_guard` | main.rs thin, dispatch in commands/ | Strong (fail-closed) | None | Yes |
| `manual_enforcement_provenance_guard` | block_ip_with_provenance used | Strong (fail-closed) | None | Yes |
| `unified_worker_composition_root_guard` | Composition root ≤80 lines | Strong (fail-closed) | None | Yes |
| `worker_mesh_supervision_boundary_guard` | Mesh supervision structural invariants | Strong (fail-closed) | None | Yes |
| `mesh_task_ownership_guard` | Mesh tasks registered/cancelled | Strong (fail-closed) | None | Yes |
| `admin_mutation_blocklist` | Blocklist mutation consistency | Strong (fail-closed) | None | Yes |
| `admin_auth_boundary` | Auth authority boundary | Strong (fail-closed) | None | Yes |
| `mesh_admin_edge_cases` | Mesh admin edge cases | Strong (fail-closed) | None | Yes |
| `plugin_failure_does_not_poison_manager` | Plugin failure isolation | Strong (fail-closed) | None | Yes |
| `plugin_signature_policy_guard` | Plugin signature policy enforcement | Strong (fail-closed) | None | Yes |
| `platform_canonicalization_guard` | No canonical platform redefinitions under `src/platform`; facade is re-exports only | Strong (fail-closed) | None | Yes |
| `dnssec_keystore_boundary` | Keystore custody-only deps/imports; no raw `private_key`/`cryptoki` in DNS path; HSM fail-closed (Phase 35 also forbids `synvoid-core`) | Strong (fail-closed) | None | Yes |
| `mesh_protocol_boundary` | Protocol leaf stays low-capability; mesh depends downward | Strong (fail-closed) | None | Yes |
| `crate_boundary_reuse_closeout` | Rate-limit std-only + multi-consumer; http-client policy-free (no WAF/config); leaf crates avoid root facade; `utils/ratelimit` thin; no second URL copy | Strong (fail-closed) | None | Yes |

## 7. Plugin API Surface

### Manifest Schema (declared in `synvoid-plugin.toml`)

| Item | File | Classification | Stability | Notes |
|------|------|---------------|-----------|-------|
| `PluginManifest` | `crates/synvoid-plugin-runtime/src/sandbox/types.rs:318` | stable_within_workspace | stable | Top-level manifest: name, version, entry, trust_tier, capabilities, limits, signature |
| `PluginTrustTier` | `crates/synvoid-plugin-runtime/src/sandbox/types.rs:16` | stable_within_workspace | stable | 5 variants: Disabled, LocalTrusted, LocalSandboxed (default), SignedSandboxed, DevelopmentHotReload |
| `PluginCapabilities` | `crates/synvoid-plugin-runtime/src/sandbox/types.rs:79` | stable_within_workspace | stable | Default-deny capability set; 11 fields |
| `PluginCapability` | `crates/synvoid-plugin-runtime/src/sandbox/types.rs:52` | stable_within_workspace | stable | 11 fine-grained capability tokens |
| `PluginLimits` | `crates/synvoid-plugin-runtime/src/sandbox/types.rs:220` | stable_within_workspace | stable | Per-plugin resource limits: timeout_ms, max_input/output_bytes, max_concurrency, memory_pages, fuel |
| `SigningPolicy` | `crates/synvoid-plugin-runtime/src/sandbox/types.rs:636` | stable_within_workspace | stable | RequireSigned (default), AllowUnsignedWithWarning, Disabled; full Ed25519 verification in Phase 13 |

### Runtime Types (host-side, used by composition roots)

| Item | File | Classification | Stability | Notes |
|------|------|---------------|-----------|-------|
| `WasmRuntime` | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:86` | internal_public_for_crate_boundary | stable | Core WASM runtime wrapping wasmtime Engine/Module/Linker |
| `WasmPluginManager` | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:102` | internal_public_for_crate_boundary | stable | Multi-plugin manager: load, unload, reload, filter, transform |
| `WasmResourceLimits` | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:50` | internal_public_for_crate_boundary | stable | Resource limits: max_memory_mb, max_cpu_fuel, timeout_seconds |
| `WasmFilterResult` | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:1925` | internal_public_for_crate_boundary | stable | Filter decision: Pass, Block, Challenge |
| `PluginInvocationGuard` | `crates/synvoid-plugin-runtime/src/sandbox/types.rs:741` | internal_public_for_crate_boundary | stable | Per-plugin invocation guard: capability checks, input size, concurrency, timeout |
| `GlobalPluginManager` | `crates/synvoid-plugin-runtime/src/global.rs:117` | internal_public_for_crate_boundary | stable | Singleton wrapping WasmPluginManager + GlobalWasmMemoryBudget |
| `PluginManager` | `crates/synvoid-plugin-runtime/src/plugin_manager.rs:16` | internal_public_for_crate_boundary | stable | Unified manager for WASM + Axum plugins |
| `PluginManagerLifecycle` | `crates/synvoid-plugin-runtime/src/plugin_manager.rs:255` | internal_public_for_crate_boundary | stable | Lifecycle manager with file watching and hot reload |

### WASM Guest ABI (provided to WASM plugins)

| Item | File | Classification | Stability | Notes |
|------|------|---------------|-----------|-------|
| `filter_request` (export) | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:31` | stable_within_workspace | stable | filter_request(method, uri, headers, body) -> i32 |
| `transform_response` (export) | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:35` | stable_within_workspace | stable | transform_response(status, body, out, max) -> i32 |
| `handle_request` (export) | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:41` | stable_within_workspace | stable | Serverless handler |
| Host functions | `crates/synvoid-plugin-runtime/src/wasm_runtime.rs:726+` | stable_within_workspace | stable | abort, check_timeout, get_env, mesh_query_dht, mesh_check_threat, mesh_emit_event, synvoid_read_body_chunk |

### Unsafe Native Extension ABI (Phase 28: canonical in `synvoid-native-extension`)

| Item | File | Classification | Stability | Notes |
|------|------|---------------|-----------|-------|
| `synvoid_abi_version` | `crates/synvoid-native-extension/src/loader.rs` | stable_within_workspace | stable | ABI version check; plugin .so must export matching CARGO_PKG_VERSION |
| `create_router` | `crates/synvoid-native-extension/src/loader.rs` | stable_within_workspace | stable | Factory function returning *mut Router<()> |

### Spin Compatibility Layer

| Item | File | Classification | Stability | Notes |
|------|------|---------------|-----------|-------|
| `SpinManifest` | `crates/synvoid-plugin-runtime/src/spin/manifest.rs:7` | internal_public_for_crate_boundary | stable | Spin v2 manifest parser |
| `SpinAppsManager` | `crates/synvoid-plugin-runtime/src/spin/handler.rs:177` | internal_public_for_crate_boundary | stable | Registry for Spin app runtimes |

## 8. Config Keys (Top-Level TOML Sections)

### Core Server

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `[server]` | `ServerConfig` | `crates/synvoid-config/src/server.rs:8` | None | host, port, host_v6, trusted_proxies. Default: 0.0.0.0:8080 |
| `[fallback]` | `FallbackConfig` | `crates/synvoid-config/src/server.rs:63` | None | mode ("return_404" or "proxy"), upstream |
| `[http]` | `HttpConfig` | `crates/synvoid-config/src/http.rs:8` | None | header_read_timeout, keep_alive, max_headers, max_request_size, pipeline_limit, waf_stall_timeout, max_connections |
| `[http3]` | `Http3Config` | `crates/synvoid-config/src/http.rs:133` | None | enabled, port, host_v6, alt_svc_max_age |
| `tokio` | `TokioConfig` | `crates/synvoid-config/src/http.rs:158` | None | Worker thread count; integer or "auto" |
| `[tls]` | `TlsConfig` | `crates/synvoid-config/src/tls.rs:12` | None | cert/key paths, ACME, post-quantum, OCSP, client_auth |

### Admin & Auth

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `[admin]` | `AdminConfig` | `crates/synvoid-config/src/admin.rs:36` | None | enabled, port, bind_address, token, bcrypt_cost, trusted_proxies |
| `[admin.cors]` | `AdminCorsConfig` | `crates/synvoid-config/src/admin.rs:26` | None | allow_origin, allow_methods, allow_headers |
| `[admin.rate_limit]` | `AdminRateLimitConfig` | `crates/synvoid-config/src/admin.rs:57` | None | requests_per_minute (60), burst (10) |

### Security & Defaults

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `[security]` | `MainSecurityConfig` | `crates/synvoid-config/src/security.rs:14` | None | sanitize_forwarded_headers, ipc_enforce_signing, strict_tls_passthrough_policy |
| `[defaults]` | `DefaultsConfig` | `crates/synvoid-config/src/defaults.rs:15` | None | Nested: ratelimit, blocked, honeypot, bot, challenge, auth, worker_pool, persistence, proxy_limits, blocklist_limits, tcp, udp, tarpit, upload, theme, traffic_shaping |
| `[threat_level]` | `ThreatLevelConfig` | `crates/synvoid-config/src/protection.rs:8` | None | initial, auto_scale, ban_durations, escalation |
| `[ip_feeds]` | `IpFeedConfig` | `crates/synvoid-config/src/protection.rs:230` | None | enabled, update_interval_hours, url |
| `[rule_feed]` | `RuleFeedConfig` | `crates/synvoid-config/src/protection.rs` | None | Rule feed configuration |
| `[yara_feed]` | `YaraRuleFeedConfig` | `crates/synvoid-config/src/protection.rs` | None | YARA rule feed configuration |

### Limits

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `[rate_limit_memory]` | `RateLimitMemoryConfig` | `crates/synvoid-config/src/limits.rs:6` | None | max_ip_entries (100K), num_shards (256) |
| `[proxy_limits]` | `ProxyLimitsConfig` | `crates/synvoid-config/src/limits.rs:36` | None | max_response_size (10MB), connection_pool_size (100) |
| `[blocklist_limits]` | `BlocklistLimitsConfig` | `crates/synvoid-config/src/limits.rs:60` | None | max_entries (500K), persist_interval, target_state_ttl |

### Network

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `[tcp]` | `TcpDefaults` | `crates/synvoid-config/src/network.rs:7` | None | enabled, worker_pool_size, protocols, syn_rate, connection_rate |
| `[udp]` | `UdpDefaults` | `crates/synvoid-config/src/network.rs` | None | UDP protocol configuration |
| `[tarpit]` | `TarpitDefaults` | `crates/synvoid-config/src/network.rs` | None | Tarpit configuration |
| `[traffic_shaping]` | `TrafficShapingConfig` | `crates/synvoid-config/src/traffic.rs` | None | Connection limits, bandwidth config |
| `[icmp_filter]` | `IcmpFilterConfig` | `crates/synvoid-config/src/icmp_filter.rs` | `icmp-filter` | ICMP filter configuration |
| `[honeypot_port]` | `HoneypotPortConfig` | `crates/synvoid-config/src/honeypot_port.rs:7` | None | enabled, ports, protocols, site_scope |

### Plugins & Serverless

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `[plugins]` | `PluginConfig` | `crates/synvoid-config/src/plugins.rs:6` | None | wasm section: max_memory_mb, max_cpu_fuel, timeout_seconds, per-plugin instances |
| `[serverless]` | `ServerlessConfig` | `crates/synvoid-config/src/serverless.rs:6` | None | enabled, functions, default_memory_mb, default_cpu_fuel, waf_mode |

### Mesh & Tunnel (feature-gated)

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `mesh` | `MeshConfig` | `crates/synvoid-config/src/mesh.rs:663` | `mesh` | node_id, role, seeds, peers, tls, threat_intel, yara_rules, supervision |
| `[tunnel]` | `TunnelConfig` | `crates/synvoid-config/src/tunnel.rs:8` | None | enabled, vpn (WireGuard), quic, mesh |
| `[dns]` | `DnsConfig` | `crates/synvoid-config/src/dns/mod.rs` | `dns` | enabled, mode, listen, zones, dnssec, rate_limit |

### Process & Logging

| Key/Section | Type | File | Feature Gate | Notes |
|-------------|------|------|-------------|-------|
| `[process_manager]` | `ProcessManagerConfig` | `crates/synvoid-config/src/process.rs:161` | None | min/max_workers, unified_server_workers, restart_cooldown, control_api_addr |
| `[logging]` | `LoggingConfig` | `crates/synvoid-config/src/logging.rs:10` | None | level, access_log, retention_days, exporter |
| `[metrics]` | `MetricsConfig` | `crates/synvoid-config/src/admin.rs:212` | None | enabled, port. Default: true:9090 |
| `persistence` | `PersistenceConfig` | `crates/synvoid-config/src/defaults.rs:1011` | None | enabled, data_dir, persist_interval_secs |

## 9. Protocol and Serialization Surface

### IPC Protocol

| Component | Format | Trust Boundary | Fuzz Coverage | Panic Risk |
|-----------|--------|---------------|---------------|------------|
| IPC framing (4-byte BE + payload) | postcard | IPC channel (Unix socket/named pipe) | `fuzz_ipc` | Low (validated) |
| IPC message validation | struct fields | IPC channel | `fuzz_ipc` | Low (explicit validation) |
| Signed IPC | HMAC-SHA3-256 | IPC channel + file-based keys | `fuzz_ipc` | Low (constant-time) |

### Mesh Protocol

| Component | Format | Trust Boundary | Fuzz Coverage | Panic Risk |
|-----------|--------|---------------|---------------|------------|
| MeshMessage protobuf | prost | Mesh transport (TLS) | `fuzz_raft_response`, `fuzz_raft_commit_notification` | Low (prost decode) |
| Proto decode (130+ variants) | Rust enum | Mesh transport | `fuzz_protocol_proto_decode` | Low (TryFrom) |
| Mesh signing | Ed25519 + ML-DSA-44 | Mesh transport | none | Low |

### Config Parsing

| Component | Format | Trust Boundary | Fuzz Coverage | Panic Risk |
|-----------|--------|---------------|---------------|------------|
| MainConfig | TOML | Filesystem | none | Low (serde) |
| SiteConfig | TOML | Filesystem | none | Low (serde) |
| PluginManifest | TOML | Filesystem | `plugin_manifest` | Low (explicit error) |

### DNS

| Component | Format | Trust Boundary | Fuzz Coverage | Panic Risk |
|-----------|--------|---------------|---------------|------------|
| DNS wire format | hickory-proto | Network (UDP/TCP/QUIC) | `dns_message_decode` | Low |

### HTTP

| Component | Format | Trust Boundary | Fuzz Coverage | Panic Risk |
|-----------|--------|---------------|---------------|------------|
| Early HTTP parse | bytes | Network | `fuzz_early_parse` | Low |
| Path normalization | URL-encoded | Network | `http_path_normalization` | Low |
| WAF attack detection | synthetic HTTP | Network | `fuzz_attack_detection` | Low |

## 10. Stability Posture

### Semver Status

SynVoid is pre-1.0. Semver is not yet meaningful for external consumers. All crates are internal workspace implementation details unless explicitly documented otherwise. Phase 35 records the reuse/publication decision separately (see `architecture/crate_boundary_reuse_closeout.md` §reuse policy): no crate is published in this phase, and no `publish = false` was added — all `synvoid-*` crates remain technically publishable (description/license/repository present, publish order in `docs/releasing.md`) but carry no external support promise.

### Public API Intent

| Crate | Public Intent | Stability |
|-------|--------------|-----------|
| `synvoid` (root) | Internal application crate | transitional (facades) |
| `synvoid-config` | Internal | stable within workspace |
| `synvoid-core` | Internal (admin types) | stable within workspace |
| `synvoid-waf` | Internal | stable within workspace |
| `synvoid-proxy` | Internal | stable within workspace |
| `synvoid-http` | Internal | stable within workspace |
| `synvoid-mesh` | Internal | stable within workspace |
| All other `synvoid-*` | Internal | stable within workspace |

Phase 35 reuse classification (1 = application-internal, 2 = reusable workspace
library without external support promise, 3 = reasonable public-library
candidate, 4 = compatibility facade/transitional; no crate meets (3) yet —
every candidate lacks an explicit MSRV/`rust-version` policy and a semver-support
statement, so all stay (1)/(2) with no registry churn):

| Crate | Class | Rationale |
|-------|-------|-----------|
| `synvoid-platform` | 2 | App-neutral `for_app` + validated IDs, no root/config/metrics edges, target-gated OS deps only; crate docs + `platform.md` disposition; missing MSRV/semver statement so not (3) |
| `synvoid-rate-limit` | 2 | Std-only leaf, neutral contracts, 2 real consumers, deterministic tests, ~86ns hot path; missing MSRV/semver statement so not (3) |
| `synvoid-dnssec-keystore` | 2 | One-way custody leaf, opaque handles, atomic/0600, fail-closed HSM, crate docs + runnable examples + doctests; DNS-scoped, missing MSRV/semver statement so not (3) |
| `synvoid-filter` | 2 | Zero-dep narrow admission traits, stable path; thin but stable — future merge candidate only with stability review, not (3) alone |
| `synvoid-yara` | 2 | Single `yara-x` owner, bounded compile/scan, digest binding; leaf engine for upload/jail; missing MSRV/semver statement so not (3) |
| `synvoid-mesh-protocol` | 2 | Leaf wire/identity vocabulary, golden-vector compat, no DHT/Raft/SQLite/YARA; verification-only reuse; missing MSRV/semver statement so not (3) |
| `synvoid-http-client` | 2 | Policy-free leaf transport (no config/core/metrics), parity suite, retained single owner per `egress_client_decision_phase34.md` with future-consolidation condition; missing MSRV/semver statement so not (3) |
| Root `src/*` facades (`platform`, `utils/ratelimit`, `http_client/streaming_waf_body`, etc.) | 4 | Compatibility/transitional surfaces pinned thin by `facade_disposition_guard` + new `crate_boundary_reuse_closeout` guards |
| All other `synvoid-*` | 1 | Application-internal implementation detail (domain composition, feature/build isolation, or security boundary without standalone reuse promise) |

### Deprecation Process

1. Root facade modules are transitional; new code should import dedicated crates directly.
2. Compatibility re-exports (`ConfigManager`, etc.) remain for transitional API compatibility.
4. No compatibility promises for root facades until 1.0.

### Residual Risks

| Risk | Severity | Mitigation | Status |
|------|----------|-----------|--------|
| Pre-1.0 semver | Medium | Documented; no external API promises | Accepted |
| `split_required` modules still in root | None | Closed (Phase 21: zero remaining; re-verified Phase 24 across ledger, burn-down, dependency ownership, and this audit) | Closed |
| Mesh protocol has ~130 message types | Low | Fuzz coverage exists for decode paths (+ `jail_ipc_frame_decode`, `http_chunked_framing`, `http_routing_matcher` in Phase 24) | Accepted |
| Config fuzzing not implemented | None | Implemented as `config_parse_validation` (corrective pass) | Closed |
| `serder` module removed | None | Removed (corrective pass); canonical path is `synvoid_utils::serialization` | Closed |
| Duplicate admin route registrations | Low | Investigate in Phase 11 | Known |
| No domain crate root imports | None | Guard passes | Clean |
| No request-path control-plane imports | None | Guard passes | Clean |
| No raw threat-intel enforcement | None | Guard passes | Clean |
| No mem::forget lifecycle leaks | None | Guard passes | Clean |
| Partition quorum loss | Low | Fail-closed `QuorumUnavailable` + freshness-classified reads per binding `architecture/distributed_state_contract.md` (MESH-15 closed) | Accepted |

## Phase 123 standalone campaign status — 2026-10-02

The registered Phases 115–123 campaign is closed. Only honeypot, DNSSEC
keystore and mesh-protocol gained/finished standalone-capable class-2 evidence;
none gained external support. DNS and mesh application dependency reachability
did not change, sandbox was retained in `synvoid-platform`, and the gate-only
ICMP, YARA, proxy-cache, tarpit, filter, jail-protocol and native-extension
candidates did not meet a new promotion trigger. See
`standalone_crate_phase123_closeout.md` for measured graph, package and
qualification evidence.
