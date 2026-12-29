# Flood Protection

SynVoid provides multi-layer flood protection against various types of volumetric attacks. This document explains how each protection mechanism works and when to use different configurations.

## Understanding Flood Attacks

Before configuring protection, it's helpful to understand the types of floods:

| Attack Type | What It Targets | How It Works |
|-------------|-----------------|--------------|
| **SYN Flood** | TCP handshake | Sends SYN packets without completing handshake, exhausting connection slots |
| **Connection Flood** | Open connections | Opens many connections without sending requests |
| **UDP Flood** | Bandwidth | Sends high-volume UDP packets (common: DNS amplification) |
| **Request Flood** | Application layer | Sends legitimate-looking requests faster than server can handle |

## SYN Flood Protection

Flood limits live in the top-level `[tcp]` / `[udp]` sections. Enabling
`[tcp]` also enables raw TCP proxying (Beta), so a real configuration must
declare at least one `[tcp.protocols.<name>]` port/upstream entry; the
snippets below show the flood keys only.

Tracks half-open connections to detect and mitigate SYN floods:

```toml
[tcp]
enabled = true
syn_rate_per_ip = 50         # SYN packets per second per IP
syn_rate_global = 10000     # Global SYN rate limit
half_open_max = 1000        # Max half-open connections
half_open_per_ip_max = 10   # Max half-open per IP
```

### How It Works

When a client initiates a TCP connection, it sends a SYN packet. The server responds with SYN-ACK and waits for the final ACK. A SYN flood attacks this three-way handshake:

1. **Per-IP Rate Limiting**: Each IP can only send a limited number of SYN packets per second
2. **Global Rate Limiting**: Protects against distributed attacks from many IPs
3. **Half-Open Tracking**: Monitors connections that haven't completed the handshake
4. **Automatic Cleanup**: Removes stale half-open entries to free resources

### When to Tune These Settings

- **Low traffic sites**: Reduce `syn_rate_per_ip` to 10-20, `half_open_max` to 100-500
- **High traffic sites**: Increase to 100+ SYN/sec per IP, `half_open_max` to 5000+
- **Under attack**: Use blackhole mode (see below) to drop traffic early

### Configuration Options

| Parameter | Default | Description |
|-----------|---------|-------------|
| `syn_rate_per_ip` | 50 | SYN packets/second per IP |
| `syn_rate_global` | 10000 | Global SYN packets/second |
| `half_open_max` | 1000 | Max half-open connections |
| `half_open_per_ip_max` | 10 | Max half-open per IP |

### Kernel XDP path (default Linux builds)

Default release binaries include the `flood-ebpf` feature. On Linux, the
unified server builds one shared listener flood protector at startup
(`src/waf/flood/compose.rs`) and **attempts** to attach the XDP SYN filter.
Default binaries embed the object produced from `ebpf-flood/` (see
`assets/ebpf/synvoid-flood.bpf` and `scripts/build-ebpf-flood.sh`). Operators
may override disk paths under `/usr/lib/synvoid/ebpf/`. Accept-path checks still
run in userspace when the kernel program is not active.

| Outcome | Behavior |
|---------|----------|
| XDP attach succeeds | SYN drops can occur in the driver; accept loops keep userspace checks as a safety net |
| Missing privileges, unsupported kernel, or attach error | Logged at `info`/`warn`; **userspace** SYN/half-open limits unchanged |
| Non-Linux build | eBPF code is not compiled; userspace protection only |

Startup **never** aborts solely because XDP could not attach. To omit eBPF
compile-time support, build with `--no-default-features` (plus needed features)
or disable the `flood-ebpf` feature explicitly.

## Connection Rate Limiting

Prevents connection exhaustion:

```toml
[tcp]
enabled = true
connection_rate_per_ip = 100    # Connections per second per IP
connection_rate_global = 20000  # Global connection rate
```

### Features

- Per-IP connection rate tracking
- Global connection limits
- Active connection monitoring
- Automatic window rotation

### Practical Guidance

Connection rate limiting is most effective against:
- Single IP opening too many connections
- Slowloris-style attacks holding connections open
- Botnets attempting connection exhaustion

Start with defaults and adjust based on your legitimate traffic patterns.

## UDP Flood Protection

Rate limits UDP traffic with per-port granularity:

```toml
[udp]
enabled = true
rate_per_ip = 1000      # UDP packets per second per IP
rate_global = 100000    # Global UDP rate
```

The keys are `rate_per_ip` / `rate_global` (not `udp_rate_per_ip` / `udp_rate_global`), and
they live under `[udp]`.

### When to Use UDP Protection

UDP flood protection is essential if you:
- Run a DNS server behind the WAF
- Use UDP-based services
- Are target of UDP amplification attacks

**Common scenario**: DNS servers are frequent targets because attackers can spoof the source IP and use your DNS server to amplify traffic toward victims.

### Features

- Per-IP packet rate limiting
- Per-port rate limiting (prevents DNS amplification)
- Global packet rate limiting
- Slotted counter design for O(1) lookups

## Blackhole Mode

Automatic traffic filtering during sustained attacks.

Blackhole mode is **not operator-configurable**. There is no `blackhole_threshold` or
`blackhole_duration_secs` key in `main.toml`; both are internal fields of
`GlobalRateLimitConfig` (`src/waf/ratelimit/core.rs`) that are never populated from config.
It is triggered automatically by the global rate limiter:

```toml
# The only knob that affects blackholing is the global per-second limit:
[defaults.ratelimit.global]
per_second = 500
```

| Internal field | Default | Meaning |
|----------------|---------|---------|
| `blackhole_entry_threshold` | `1.0` | Enter blackhole when `second_count > per_second * threshold` |
| `blackhole_exit_threshold` | `0.7` | Exit when the estimated rate falls below `per_second * threshold` |
| `blackhole_exit_samples` | `3` | Consecutive low samples required to exit |
| `blackhole_sample_rate` | `1000` | Probe interval while blackholed |
| `blackhole_max_backoff_secs` | `30` | Ceiling on the probe backoff |

### When to Use Blackhole Mode

Blackhole mode is a **last resort** when under heavy attack:
- Use when capacity is consistently above 80-90%
- Accepts that some legitimate traffic will be dropped
- Buys time for upstream defenses to activate

To make SynVoid enter blackhole sooner, lower `[defaults.ratelimit.global] per_second`.

### Behavior

When the global per-second limit is exceeded:
1. The limiter enters blackhole and subsequent requests are silently dropped
2. Only `1 / blackhole_sample_rate` of requests are probed, so the limiter measures the
   real inbound rate without amplifying load
3. The probe interval backs off exponentially (1s → `blackhole_max_backoff_secs`)
4. After `blackhole_exit_samples` consecutive low-rate probes, blackhole mode exits
5. Automatic re-entry if the attack resumes

There is no time-based exit — the limiter leaves blackhole on sampled evidence of recovery,
not after a fixed `blackhole_duration_secs`.

## Global rate limit on reverse-proxy listeners

Plain HTTP, HTTPS, and HTTP/3 QUIC accept loops apply the same **global
sliding-window** check as the optional raw TCP listener: each accepted
connection calls `accept_global_rate_action()` on the worker
`RateLimiterManager` (via the HTTP/3 `WafAccess` hook) before per-connection
handshake work starts. When the global limiter is in **blackhole** mode,
accepts are dropped without spawning a handler.

Operator knobs are unchanged — tune `[defaults.ratelimit.global]` /
`blackhole_entry_threshold` semantics documented above. This does **not**
replace network-edge volumetric defense; pair SynVoid with upstream/CDN
capacity for L3–L4 floods.

## Rate Limiting

Per-IP and global rate limiting with sliding windows:

```toml
[defaults.ratelimit]
mode = "shared"  # "shared" or "isolated" per site

[defaults.ratelimit.ip]
per_second = 10
per_minute = 60
per_5min = 200
per_hour = 500
per_day = 1000
burst = 20

[defaults.ratelimit.global]
per_second = 500
per_minute = 5000
max_connections = 10000
```

### Configuration Options

| Parameter | Default | Description |
|-----------|---------|-------------|
| `mode` | "shared" | "shared" or "isolated" per site |
| `per_second` | 10 | Requests per second per IP |
| `per_minute` | 60 | Requests per minute per IP |
| `per_5min` | 200 | Requests per 5 minutes per IP |
| `per_hour` | 500 | Requests per hour per IP |
| `per_day` | 1000 | Requests per day per IP |
| `burst` | 20 | Burst allowance |

### Memory Configuration

```toml
[defaults.rate_limit_memory]
max_ips = 1000000
cleanup_interval_secs = 60
```

## Metrics

All flood protection is tracked via Prometheus metrics:

```
synvoid.flood.syn_limited                    # SYN flood limited
synvoid.flood.connection_limited             # Connection rate limited
synvoid.flood.udp_limited                   # UDP flood limited
synvoid.syn_flood.half_open_count           # Current half-open connections
synvoid.syn_flood.global_limited            # Global SYN rate exceeded
synvoid.syn_flood.ip_limited                # Per-IP SYN rate exceeded
synvoid.syn_flood.half_open_exceeded        # Half-open cap exceeded
synvoid.syn_flood.half_open_map_full        # Half-open table full
synvoid.connection_limiter.active          # Active connections
synvoid.connection_limiter.global_limited  # Global connection limit
synvoid.connection_limiter.ip_limited       # Per-IP connection limit
synvoid.connection_limiter.max_reached     # Connection cap reached
synvoid.ratelimit.blackholed                # Blackholed requests
synvoid.ratelimit.global_limited            # Global rate limited
synvoid.tcp.blackhole_drop                  # TCP connections dropped in blackhole
synvoid.http.flood_blackhole                # HTTP requests dropped in flood blackhole
synvoid.http.flood_limited                  # HTTP requests flood limited
synvoid.http.global_blackhole_drop          # HTTP accept dropped in global blackhole
synvoid.http.global_rate_limited            # HTTP accept dropped by global window
synvoid.tls.global_blackhole_drop           # HTTPS accept dropped in global blackhole
synvoid.tls.global_rate_limited             # HTTPS accept dropped by global window
synvoid.http3.global_blackhole_drop         # HTTP/3 accept dropped in global blackhole
synvoid.http3.global_rate_limited           # HTTP/3 accept dropped by global window
```

## Tuning Guidelines

### High Traffic Sites

```toml
[tcp]
enabled = true
syn_rate_global = 50000
connection_rate_global = 100000
half_open_max = 5000

[defaults.ratelimit.global]
per_second = 5000
max_connections = 50000
```

### Low Traffic Sites

```toml
[tcp]
enabled = true
syn_rate_global = 5000
connection_rate_global = 5000
half_open_max = 500

[defaults.ratelimit.global]
per_second = 100
max_connections = 1000
```

### DDoS Protection

For sites requiring DDoS protection:

```toml
[tcp]
enabled = true
syn_rate_per_ip = 10
syn_rate_global = 5000
connection_rate_per_ip = 10
connection_rate_global = 5000
half_open_max = 100
half_open_per_ip_max = 2

# Blackhole mode follows the global per-second limit automatically
[defaults.ratelimit.global]
per_second = 200
```


## Optional ICMP volumetric control (`icmp-filter` feature)

ICMP volumetric filtering is **not** in the default Cargo profile. Enable it in
two steps:

1. Build with `--features icmp-filter` (fails closed on `[icmp_filter]` config if
   the feature is absent).
2. Set `[icmp_filter] enabled = true` in `main.toml`.

Linux uses nftables as the primary backend. The separate **Beta**
`synvoid-icmp-filter` crate feature `icmp-ebpf` can add an eBPF TC/XDP ICMP path;
it is **not** enabled by default and falls back to nftables when load/attach fails.
Qualification evidence should note which backend ran (`cargo test -p
synvoid-icmp-filter --test nft_native_qualification` for nftables).

## See Also

- [ATTACK_DETECTION.md](./ATTACK_DETECTION.md) - Payload-based attack detection (SQLi, XSS, etc.)
- [THREAT_LEVEL.md](./THREAT_LEVEL.md) - Adaptive threat level system for automatic escalation
- [CONFIGURATION.md](./CONFIGURATION.md) - Flood protection configuration options
- [WAF_MESH.md](./WAF_MESH.md) - Distributed mesh network for DDoS mitigation

