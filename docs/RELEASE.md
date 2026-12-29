# Release Process

This document defines the release lifecycle, versioning policy, build profiles, and operator-facing procedures for SynVoid releases.

## 1. Version Numbering Policy

SynVoid follows [Semantic Versioning](https://semver.org/) (SemVer): `MAJOR.MINOR.PATCH`.

| Component | Bump When | Examples |
|-----------|-----------|----------|
| **MAJOR** | Breaking changes to the public API, config format, wire protocol, or plugin ABI | `1.0.0` to `2.0.0` |
| **MINOR** | New functionality added in a backward-compatible manner | `1.0.0` to `1.1.0` |
| **PATCH** | Backward-compatible bug fixes, security patches, documentation corrections | `1.0.0` to `1.0.1` |

### Static-file validator note

Static-file ETags now validate the selected representation bytes rather than
using one source-level validator for identity and compressed responses. Clients
may perform one revalidation when transitioning from an older cached validator;
a `HEAD` response retains GET-equivalent headers, while `206` identity ranges
omit ETag.

### Pre-release identifiers

Pre-release versions use a hyphen suffix:

| Identifier | Meaning |
|------------|---------|
| `-alpha.N` | Early development; APIs and config format are unstable |
| `-beta.N` | Feature-complete; APIs may change based on feedback |
| `-rc.N` | Release candidate; no new features, only stabilization fixes |

Examples: `1.1.0-alpha.1`, `1.1.0-beta.2`, `1.1.0-rc.1`.

### The `1.0.0` baseline

SynVoid's `1.0.0` release establishes the stable public API. After `1.0.0`:

- Breaking changes require a MAJOR bump.
- Deprecated features must provide a migration path for at least one MINOR release cycle.
- Config file format changes are treated as breaking changes.

## 2. Release Lifecycle

```
Development --> Release Candidate --> Stabilization --> Release
     |                |                    |               |
  feature work    gates pass         only fixes      tag + publish
```

### Development

Active feature work on `main`. All commits must pass CI (fmt, clippy, tests).

### Release Candidate

A release candidate (RC) is cut when all release gates pass:

```bash
# Required gates — all must pass
cargo xtask verify-release
```

The `verify-release` command runs the full verification suite plus package metadata validation, content inspection, and per-crate package qualification. Each publishable crate receives an explicit state (Assembled, PackagedSourceVerified, DeferredOnInternalPredecessors, NotPrepublishable, or Failed). Deferred crates name their exact predecessors and required follow-up commands. It fails on dirty trees by default.

The RC tag follows the pattern `vMAJOR.MINOR.PATCH-rc.N` (e.g., `v1.1.0-rc.1`).

### Stabilization

The stabilization period begins after the RC tag is cut:

- **Minimum duration**: 3 calendar days.
- **Allowed changes**: Bug fixes, documentation updates, CI fixes, dependency patches.
- **Not allowed**: New features, config schema changes, refactoring that changes public behavior.
- **Gate**: All release gates must re-pass after every stabilization commit.

### Release

When the stabilization period ends with no outstanding issues:

1. Final CHANGELOG entry is committed.
2. All crates are published to crates.io in dependency order (see [`docs/releasing.md`](releasing.md)).
3. Crates.io availability is verified.
4. The release tag is created and pushed.
5. Optionally, a GitHub Release is created manually with release notes.

## 3. Build Profiles

SynVoid defines five compilation profiles. All five must compile and pass tests for every release. See [`architecture/release_profile_matrix.md`](../architecture/release_profile_matrix.md) for the full matrix.

### Profile summary

| Profile | Command | Use Case |
|---------|---------|----------|
| **Default** | `cargo build --release` | General-purpose deployment with all standard features |
| **Core** | `cargo build --release --no-default-features` | Minimal footprint: no `dns`, no `mesh`, no `socket-handoff`, no `swagger-ui` |
| **Mesh** | `cargo build --release --no-default-features --features mesh` | Mesh networking without DNS |
| **DNS** | `cargo build --release --no-default-features --features dns` | DNS server without mesh |
| **Full** | `cargo build --release --no-default-features --features mesh,dns` | All supported features |

The `icmp-filter` lane is compiled as a separate check
(`--features icmp-filter`, `--features mesh,dns,icmp-filter`) rather than as a
sixth release profile.

> **Fail-closed configuration:** a reduced-feature binary **rejects**
> capability-bearing sections it was not built with — `[dns]`, `[mesh]`,
> `[tunnel.mesh]`, `[icmp_filter]` — even when `enabled = false`. Do not ship a
> `Core` binary against a full `main.toml`.

### Default features

The default profile enables: `socket-handoff`, `mesh`, `dns`, `erased_pool`, `swagger-ui`, `flood-ebpf`.

### Beta features

Beta features are functional and compile cleanly but have limited real-world validation or hard runtime constraints. They are **not** included in default builds.

| Feature | Platform Requirement | Runtime Constraints |
|---------|---------------------|---------------------|
| `icmp-ebpf` | Linux only | Requires kernel BTF, CAP_NET_ADMIN or root, precompiled eBPF object. Falls back to nftables when unavailable |
| `post-quantum` | Any | **Marker feature only** — wires `synvoid-http-client/post-quantum` and `synvoid-admin/post-quantum` for *outbound* egress. It is not an inbound TLS switch: `synvoid-tls` unconditionally enables rustls `prefer-post-quantum`, so inbound hybrid PQ key exchange is always available regardless of this flag. |
| `verify-pq` | Any | Post-quantum verification |

Default builds include `flood-ebpf` on Linux: listener startup attempts XDP SYN
filtering and **falls back to userspace flood limits** when the kernel program
cannot load or attach (missing privileges, unsupported kernel, non-Linux host).
Startup does not fail closed on XDP attach errors. The `ebpf-flood/` kernel crate
is built out-of-tree (`cd ebpf-flood && cargo build`), not as a workspace member.

To build with a Beta feature:

```bash
cargo build --release -p synvoid-icmp-filter --features icmp-ebpf
```

Beta features are listed in release notes and do not block the release gate for supported profiles.

## 4. Supported Platforms

Full details in [`docs/PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md).

| Platform | Support Level | Notes |
|----------|--------------|-------|
| Linux x86_64 (glibc) | Primary | CPU pinning, Landlock + seccomp sandboxing. Routinely verified in CI. |
| Linux x86_64 (musl/Alpine) | Primary | Full feature support. CI runs ubuntu-latest only — musl coverage is aspirational; verify locally before claiming. |
| macOS x86_64/aarch64 | Best effort | Full socket support, SO_REUSEPORT. Sandboxing is the experimental deprecated `sandbox_init` SBPL path — not Apple App Sandbox. Manually verified. |
| Windows x86_64 (10+) | Best effort | Named pipe IPC, Windows Service support, process-limits-only sandboxing (no AppContainer). Manually verified. |
| FreeBSD x86_64 | Best effort | `SO_REUSEPORT` via the shared socket-bind helpers (no separate `SO_REUSEPORT_LB` path). Manually verified. |

### Feature availability by platform

| Feature | Linux | macOS | FreeBSD | Windows |
|---------|-------|-------|---------|---------|
| `SO_REUSEPORT` | Yes | Yes | Yes | Yes |
| CPU Core Pinning (`sched_setaffinity`) | Yes | No | No | No |
| Landlock/Seccomp sandboxing | Yes | No | No | No |
| eBPF ICMP filter (`icmp-ebpf`) | Yes (Beta) | No | No | No |
| WireGuard tunnel | Yes | Yes | Yes | Yes |

## 5. Release Artifacts

### What gets published

| Artifact | Description |
|----------|-------------|
| **crates.io packages** | Library and binary crates published to crates.io |
| **Source tarball** | Tagged source from GitHub (`Source code (tar.gz)` / `Source code (zip)`) |

### What is not automated

Binary artifacts, checksums, and signatures are not produced by CI. CI does
build the container image (`.github/workflows/ci.yml`, `docker-build`) and runs
a `--configtest` smoke test, but it never publishes the image; publishing is a
release-only maintainer action. If binary distribution is desired, it must be
built and published separately by the maintainer.

### Where artifacts are published

Library and binary crates are published on [crates.io](https://crates.io/crates/synvoid). Source archives are available on the [GitHub repository](https://github.com/dbowm91/synvoid) for each tag.

## 6. Release Process Checklist

### Pre-release (all gates defer to `docs/testing/verification-contract.md`)

- [ ] All five compilation profiles compile cleanly
- [ ] `cargo xtask verify` passes (fmt → clippy `--profile ci --all-targets -D warnings` → deny → guards → security regression → admin contract → failure injection)
- [ ] `cargo xtask verify-release` passes (release qualification + package inspection; fails on dirty tree; NEVER publishes)
- [ ] `cargo deny check` passes (license and dependency audit; pinned cargo-deny 0.20.2, also a routine `verify` step)
- [ ] `cargo audit` passes (security advisory check; pinned cargo-audit 0.22.2, mirrored ignores in `.cargo/audit.toml`)
- [ ] Guard suite passes (all architecture invariant tests)
- [ ] CHANGELOG.md is updated with all changes since the last release
- [ ] Version is bumped in `Cargo.toml`
- [ ] Internal path dependencies use compatible semver (not `*`)
- [ ] Known limitations and Beta features are documented in release notes
- [ ] No `[ignore]` annotations remain in tests (or exceptions are documented)

### Release

- [ ] Working tree is clean (dirty trees block release verification)
- [ ] Stabilization period complete (minimum 3 days after RC tag)
- [ ] All gates re-pass after stabilization fixes
- [ ] `cargo xtask verify-release` passes (dependency policy + advisory audit + per-crate qualification + package inspection; pinned toolchain 1.98.1 via `rust-toolchain.toml`)
- [ ] All crates published to crates.io in dependency order
- [ ] Crates.io availability verified for each published crate
- [ ] Git tag created: `vMAJOR.MINOR.PATCH` (after publication succeeds)
- [ ] Tag pushed to origin
- [ ] CHANGELOG.md entry finalized and committed
- [ ] GitHub Release created manually (optional)
- [ ] Release notes announced

### Post-release

- [ ] Release announcement published
- [ ] Operator channels notified (if applicable)
- [ ] Monitoring dashboards updated for new version
- [ ] Hotfix branch created if needed (see section 7)

## 7. Hotfix Process

Hotfixes address critical security vulnerabilities or data-corruption bugs that cannot wait for the next scheduled release.

### When to use a hotfix

- Active exploitation of a security vulnerability
- Data corruption or loss in production
- Complete service failure under common configurations

### Version numbering

Hotfixes bump the PATCH version on the current MAJOR.MINOR line:

```
v1.1.0 --> v1.1.1 (hotfix)
```

If the current version is `v1.1.0`, the hotfix is `v1.1.1`. Never skip a version number.

### Cherry-pick vs full release

| Scenario | Approach |
|----------|----------|
| Fix applies cleanly to the last release tag | Cherry-pick the fix onto a `hotfix/vX.Y.Z` branch |
| Fix depends on unreleased changes | Create a point release from `main` with the fix included |
| Fix affects multiple MAJOR versions | Create separate hotfix branches per MAJOR version |

### Hotfix checklist

- [ ] Fix is isolated to the minimum necessary scope
- [ ] Fix passes all release gates
- [ ] Regression test added for the specific bug
- [ ] CHANGELOG.md updated with `[PATCH]` entry
- [ ] Hotfix tag created and GitHub Release published
- [ ] Previous release users notified

## 8. Deprecation Policy

SynVoid provides advance notice before removing or changing existing functionality.

### Deprecation process

1. **Announcement**: The feature is marked as deprecated in the CHANGELOG and documentation with the version it was deprecated in.
2. **Warning period**: A minimum of **one MINOR release cycle** (e.g., deprecated in `1.1.0`, removed no earlier than `1.3.0`).
3. **Migration guide**: A migration path is documented in the CHANGELOG and/or a dedicated upgrade guide.
4. **Removal**: The feature is removed in the announced version with a clear changelog entry.

### What triggers a deprecation

- A feature is replaced by a strictly better alternative
- A feature cannot be made secure or reliable
- A feature conflicts with a new architectural invariant

### Deprecation indicators

Deprecated features emit a `WARN`-level log message at startup or first use, naming the replacement feature and the removal version.

## 9. Known Limitations and Tracked Exceptions

The following items are known limitations or tracked exceptions that operators should be aware of.

| Item | Classification | Impact | Notes |
|------|---------------|--------|-------|
| `icmp-ebpf` eBPF ICMP filter | **Beta** | Not in default profile (`icmp-filter` is also opt-in) | Crate feature on `synvoid-icmp-filter`, separate from root defaults. Requires Linux with kernel BTF, CAP_NET_ADMIN or root. Falls back to nftables when unavailable; startup does not require eBPF |
| `--all-features` workspace check | **Tracked exception** | Does not pass `cargo check --all-features` | `synvoid-icmp-filter` eBPF dependency resolution fails in `--all-features` mode. Individual crate checks pass. Not in default profile |
| wasmtime 48.0.9 (via official yara-x 1.23.0); direct 36.0.21 LTS | **Tracked** | Named exceptions in `deny.toml` (mirrored in `.cargo/audit.toml`) | YARA compilation only for the transitive line; both lines version-patched (direct 36.0.21 LTS and transitive 48.0.9, including RUSTSEC-2026-0573 / -0566 / -0569 / -0571 plus the October 2026 Wasmtime batch). The temporary yara-x compat fork was retired in Phase 01. Remaining exceptions: `rsa` 0071 (direct 0.9 paths; Marvin decrypt unreachable — yara-x now uses patched rsa 0.10), `rkyv` 0235 (minifier-internal sourcemaps only), build-only `zip 3.0.0` via utoipa-swagger-ui, and seven unmaintained notices (`chrono` 0543 added 2026-11-20, no patched release). Reviewed: 2026-11-20; Re-audit: 2027-02-10 (unmaintained: 2027-04-10). See `architecture/dependency_security_baseline_phase25.md` §16 |
| Email alerting | **Not implemented** | No such channel exists | `src/admin/alerting/mod.rs` implements **webhook delivery only** (`send_webhook_internal`, `pending_webhooks`). There is no SMTP/email transport and no email config key — the previously cited "stub at mod.rs:349" no longer matches the file. Use a webhook receiver. |
| `spin` idle instance eviction | **Closed** | Idle instances are evicted | `SpinRuntime` performs lazy eviction of idle instances from both the instance and cache maps before each insert (`crates/synvoid-plugin-runtime/src/spin/runtime.rs`, `is_idle` + `retain`). The old "old UUID entries are never cleaned up" gap no longer applies. |
| Archive inspection | **Limitation** | ZIP-only, non-recursive | `inspect_zip_archive` scans entries of a single ZIP; a nested archive is *detected and reported*, not descended into |
| AI responder (honeypot) | **Disabled by default** | Requires explicit opt-in | External providers require configuration; no accidental activation |
| Mesh propagation | **Disabled by default** | Requires threshold configuration | Threat-intel sharing requires action class, confidence, and event count thresholds |

## Related Documents

| Document | Description |
|----------|-------------|
| [`architecture/release_profile_matrix.md`](../architecture/release_profile_matrix.md) | Full compilation profile and feature gate matrix |
| [`docs/PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md) | Platform support and feature availability |
| [`docs/CONFIGURATION.md`](CONFIGURATION.md) | Configuration reference |
| [`docs/DEPLOYMENT.md`](DEPLOYMENT.md) | Deployment patterns and Docker |
| [`docs/SECURITY.md`](SECURITY.md) | Security model and advisory policy |
| [`CHANGELOG.md`](../CHANGELOG.md) | Release history and migration notes |
