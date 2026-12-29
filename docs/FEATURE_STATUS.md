# Feature Status

This document tracks the status of all SynVoid features for the 1.1.0 release. Features are classified as **Supported** (production-ready, tested in CI) or **Beta** (functional, limited real-world validation).

## Supported Features

These features are included in the default build profile and are production-ready.

| Feature | Flag | Description | CI Tested |
|---------|------|-------------|-----------|
| Socket Handoff | `socket-handoff` | Graceful connection migration via FD passing | Yes |
| Mesh Networking | `mesh` | DHT-based service discovery, transport lifecycle, Raft consensus | Yes |
| DNS Server | `dns` | Authoritative and recursive DNS with FQDN-signed DNSSEC, zone-derived NSEC/NSEC3 proofs, RFC 8945 TSIG, cookie enforcement, and encrypted transports. Transfer/update/NOTIFY activation remains a closed config gate. Serving-correctness campaign closed 2026-11-19: `architecture/dns_serving_correctness_closeout.md` | Yes |
| Erased Pool | `erased_pool` | Type-erased HTTP/2 connection pooling | Yes |
| Swagger UI | `swagger-ui` | API documentation UI (disable in production) | Yes |
| Flood eBPF | `flood-ebpf` | Linux: loads a **bundled** SYN-flood object (`assets/ebpf/synvoid-flood.bpf` embedded at build via `build.rs`) and tries XDP attach at listener startup; **never fails startup** — falls back to userspace when attach/privileges/kernel are unavailable | Linux (userspace fallback all platforms) |

### Additional Supported Features

These features are supported but not in the default profile. Enable them via feature flags.

| Feature | Flag | Description | Platform |
|---------|------|-------------|----------|
| WireGuard | `wireguard` | WireGuard VPN tunnel for mesh transport | Linux, macOS, FreeBSD |
| ICMP Filter | `icmp-filter` | ICMP flood filtering (nftables baseline on Linux; PF/WFP lanes per-crate). **Two gates:** compile with `--features icmp-filter`, then set `[icmp_filter] enabled = true`. Does not enable kernel `icmp-ebpf` (see Beta). | Linux, macOS, FreeBSD, OpenBSD, Windows (NetBSD explicitly unsupported: native filter is NPF, a future backend) |
| Origin Key Exchange | `origin_key_exchange` | Signed HTTP integrity verification | All |
| Audit Logging | `audit` | Audit logging for admin mutations | All |
| Admin HTTP API | — | **Shipped.** `[admin] enabled=true` serves `create_admin_router` on `bind_address:port` in every worker (`src/server/listener_tasks.rs::spawn_admin_service`, drained via `shutdown_and_join`). See `architecture/admin_control_plane_authority.md` | Yes — plus CI lanes drive the router directly |
| TUN Device | `tun-rs` | TUN device support | Linux, macOS |
| Buffer Pool | `buffer` | Sharded buffer pool with ABA-safe design | All |
| rkyv Serialization | `rkyv` | Zero-copy serialization for DNS/DHT types | All |
| FastCGI Streaming | `fastcgi_streaming` | Streaming FastCGI response handling | All |
| Hybrid PQ TLS (inbound) | — | TLS 1.3 with rustls hybrid PQ KEX (e.g. `X25519MLKEM768`) on every build; classical groups when the client does not offer PQ | Yes — `prefer_post_quantum_does_not_gate_the_hybrid_key_exchange`, `classical_kx_fallback_completes_when_client_offers_only_x25519` |
| Outbound PQ TLS | — | `synvoid-http-client` / admin egress use the same rustls `prefer-post-quantum` build; root `post-quantum` is a compatibility marker only | Yes — `synvoid-http-client` CI qualification |
| HTTP/3 (QUIC) | — | On by default (`[http3].enabled = true`); H2/H1 on the TLS TCP listener when QUIC is unavailable | Yes |
| TCP/UDP protocol proxy | — | Global `[tcp.protocols.*]` / `[udp.protocols.*]` pools on one unified worker, multiple ports per pool | Yes — `tcp_udp_service_test` |
| DNS HSM | `dns-hsm` | Opt-in PKCS#11/HSM backing for DNSSEC via the keystore custody boundary (off by default: no `cryptoki` in graph) | All (with HSM) |
| GeoIP | none (config-gated) | `[geoip]` section in `main.toml`, default-disabled. Composition builds the provider, threads it into the DNS construction path (Phase 138) and into the WAF ASN tracker (reload-truthfulness Phase 05), so `[geoip]` can make `waf.asn` active. **No DNS firewall rule can be declared yet** — `DnsFirewallConfig` has no `rules` field — so the capability is present but not yet consumed by any rule. Enabled with no usable database logs a warning rather than refusing to start | All |
| Unsafe Native Extensions | `unsafe-native-extensions` | Opt-in in-process native extensions (compile gate PLUS runtime gates: disabled by default, risk acknowledgement + path allowlist; NOT sandboxed) | All |

### DNS Firewall: Internal-Client Blocking

`[dns.firewall] block_internal_ips = true` installs **8** `Subnet`/`Block` rules:

| id | target |
|----|--------|
| `block_internal_ips` | `10.0.0.0/8` |
| `block_private_172` | `172.16.0.0/12` |
| `block_private_192` | `192.168.0.0/16` |
| `block_loopback` | `127.0.0.0/8` |
| `block_linklocal` | `169.254.0.0/16` |
| `block_ipv6_loopback` | `::1/128` |
| `block_ipv6_ula` | `fc00::/7` |
| `block_ipv6_linklocal` | `fe80::/10` |

This is correct for the shipped public authoritative profile
(`examples/dns/authoritative_public.toml`), but three things are worth knowing:

- **Loopback rules stay installed, but loopback clients are exempt.** `127.0.0.0/8`
  and `::1/128` remain in the built-in set for rebinding posture; a client whose
  source address is already loopback (typical local admin and mesh tooling) is not
  blocked by those two rules. Private ranges (`10/8`, `172.16/12`, `192.168/16`,
  link-local, ULA) still match any client in those subnets.
- **Blocked clients receive REFUSED, not silence.** Firewall admission answers
  with DNS `REFUSED` on every transport (UDP, TCP, DoT, DoH, DoQ). A blocked
  private-range client should not hang until timeout.
- **Operators can observe blocks.** Admission logs a warning with the matched rule
  id and increments `dns_firewall_queries_blocked_total{rule="…"}`.

`[dns.firewall] block_zone_transfers = true` is separate and installs a ninth
rule, `block_axfr` (opcode `0x2`). These nine rules are defined in exactly one
place, `DnsServer::new`; there is no separate "default rules" list.

## Beta Features

These features compile cleanly but have limited real-world validation or hard runtime constraints. They are **not** in the default build profile.

| Feature | Flag | Platform Requirement | Runtime Constraints | Known Gaps |
|---------|------|---------------------|---------------------|------------|
| eBPF ICMP Filter | `icmp-ebpf` | Linux only | Requires kernel BTF, CAP_NET_ADMIN or root, precompiled eBPF object | Falls back to nftables when unavailable; integration tests require BTF-capable kernel |
| Post-Quantum Verify (`verify-pq`) | `verify-pq` | Any | Optional compile marker; mesh ML-DSA-44 message signatures and broader PQ signature interop remain limited real-world validation | Not CI-gated as production |
| macOS Sandbox | `macos-sandbox` | macOS only | Seatbelt via deprecated `sandbox_init` (opt-in experimental; not App Sandbox; Linux is production strict-isolation target) | Native child-process tests on macOS host only; cross-compile is not enforcement evidence |

### Beta Feature Build Commands

```bash
# eBPF ICMP filter (Beta)
cargo build --release -p synvoid-icmp-filter --features icmp-ebpf

# Compatibility marker (PQ TLS is already in default builds)
cargo build --release --features post-quantum

# Mesh PQ signature / verify-pq marker (Beta)
cargo build --release --features verify-pq

# NOTE: never treat --all-features as a build profile —
# `cargo check --all-features` is a tracked exception (see docs/RELEASE.md §9:
# synvoid-icmp-filter eBPF resolution). Enable Beta features individually.
```

### Beta Feature Runtime Requirements

#### eBPF ICMP Filter (`icmp-ebpf`)

- **Platform**: Linux only
- **Kernel**: 5.8+ with BTF support (`CONFIG_DEBUG_INFO_BTF=y`)
- **Privileges**: Root or `CAP_NET_ADMIN` + `CAP_BPF`
- **Fallback**: When eBPF is unavailable, falls back to nftables-based ICMP filtering
- **Build**: Requires `synvoid-icmp-filter` crate with `icmp-ebpf` feature

#### Post-Quantum (production vs residual Beta)

- **Inbound TLS (Supported)**: hybrid PQ key exchange is compiled into every
  build (`synvoid-tls` → rustls `prefer-post-quantum`). Clients without PQ groups
  negotiate classical TLS 1.3 (see `classical_kx_fallback_completes_when_client_offers_only_x25519`).
  `tls.prefer_post_quantum` is telemetry only — not a disable switch.
- **Outbound TLS (Supported)**: `synvoid-http-client` enables the same rustls PQ
  groups; the root `post-quantum` feature is a backward-compatible marker.
- **PQ signatures (Beta)**: ML-DSA-44 mesh signing and the `verify-pq` feature
  flag are not promoted; operators should treat mesh PQ signatures as functional
  but not fully field-validated.

## Promotion Criteria

A Beta feature may be promoted to Supported when:

1. **Integration tests pass** in a representative environment (e.g., Linux with BTF for eBPF)
2. **Runtime constraints are documented** and validated
3. **Fallback behavior is tested** and verified
4. **Metrics and error reporting** are validated under real conditions
5. **Operational runbook** exists for operators
6. **No known blocking issues** remain in the issue tracker

### eBPF Promotion Checklist

- [ ] Integration test on Linux with BTF + root-capable environment
- [ ] Verified XDP/TC attach/detach lifecycle
- [ ] Verified fallback path to nftables
- [ ] Metrics and error reporting validated under real kernel constraints
- [ ] Operational runbook documented
- [ ] No blocking issues in tracker

### Post-Quantum Promotion Checklist

- [ ] Interoperability testing with major TLS libraries
- [ ] Performance benchmarking under realistic workloads
- [ ] Security review of hybrid key exchange implementation
- [ ] Documentation of deployment requirements and limitations

## Unsupported/Experimental Features

These features are not included in any build profile and are not recommended for production use.

| Feature | Status | Notes |
|---------|--------|-------|
| `test-utils` | Test only | Test utilities, not for production |

## Port honeypot operator notes

`[honeypot_port].enabled = true` runs the port honeypot in the **same UnifiedServerWorker process** as the WAF (logical separation only; no network namespace or jail by default).

| Topic | Operator guidance |
|--------|-------------------|
| Bind address | Set `bind_address` to a loopback or dedicated management interface unless you intend to expose decoy services on all interfaces (runtime default is `0.0.0.0` when enabled). |
| Port collisions | Default enabled ports are **8080, 8443, and 9090** — override before sharing a host with real sites or admin listeners. |
| SQLite store | Interactions land in `honeypot.db` (under the instance data directory); treat the database as **sensitive** (credentials and malware samples may be stored). |
| Mesh adjuncts | Mesh threat publish and signed remote control require `mesh` plus a live QUIC transport; they are off when mesh is unavailable. |
| WAF honeypot | CSS/URL probe honeypot is a **separate** inline WAF feature and feeds threat-level `record_attack`; port honeypot hits do **not** today. |
| AI responders | `AiProviderTransport` is **not** embedded in production composition; AI honeypot mode stays inert until explicitly wired. |

See `architecture/honeypot_application_neutral_boundary.md`.

## See Also

- [`architecture/release_profile_matrix.md`](../architecture/release_profile_matrix.md) — Full compilation profile and feature gate matrix
- [`CHANGELOG.md`](../CHANGELOG.md) — Release history and feature additions
- [`docs/RELEASE.md`](RELEASE.md) — Release process and versioning policy
