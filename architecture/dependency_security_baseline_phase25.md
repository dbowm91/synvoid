# Dependency Security Baseline — Phase 25 Evidence (current through Phase 01)

Status: binding evidence for Track 4 Phase 25 (`plans/phase_25_dependency_security_baseline_and_entitlement.md`).
Owner: security / release. Reviewed: 2026-11-20 (YARA/honeypot residual
corrective Phase 07: wasmtime 48.0.8 → 48.0.9 clears RUSTSEC-2026-0573; the
direct 36 LTS line 36.0.20 → 36.0.21 clears RUSTSEC-2026-0566 / -0569 / -0571;
`chrono` became unmaintained (RUSTSEC-2026-0543) with no patched release and is
recorded as a metadata-bearing ignore — see §16).
Reviewed: 2026-11-10 (Phase 01 production-readiness
dependency refresh: rustls 0.23.46, rustls-webpki 0.103.16, webpki-roots /
webpki-root-certs 1.0.11, quinn-proto 0.11.19, rusqlite 0.41.1 /
libsqlite3-sys 0.39.1, Wasmtime 36.0.20 + 48.0.8, zip 9.5.0, zstd 0.13.4 /
zstd-safe 7.4.0 / zstd-sys 2.1.2, tokio 1.54.1, crypto-bigint 0.7.11,
ctutils 0.4.8, yara-x 1.23.0; the temporary YARA-X compat fork was retired
because the official release satisfied its removal condition).
Re-audit: 2027-02-10 (machine-enforced via `effective_review_date()` +
`SYNVOID_SECURITY_REVIEW_AS_OF`; the unmaintained-only exceptions carry
2027-04-10).

This file records version, features, and reachable capability **separately** for every
security-relevant dependency decision. It is the authority the repo guards check
against; `deny.toml` comments summarize, this file proves.

Tool versions frozen by this phase (see `docs/testing/verification-contract.md`):

| Tool | Pinned version | Pinned how |
|------|---------------|------------|
| Rust compiler | 1.98.1 | `rust-toolchain.toml` (`channel = "1.98.1"`) |
| cargo-nextest | 0.9.140 | CI `taiki-e/install-action` `tool: nextest@0.9.140` |
| cargo-deny | 0.20.2 | CI `taiki-e/install-action` `tool: cargo-deny@0.20.2` |
| cargo-audit | 0.22.2 | CI `taiki-e/install-action` `tool: cargo-audit@0.22.2` |
| GitHub Actions | SHAs in `.github/workflows/ci.yml` | immutable commit + tag comment |

Evidence commands (run 2026-11-20 for corrective Phase 07; advisory DB current at run time):

```bash
cargo tree -i wasmtime@36.0.21 --workspace
cargo tree -e features -i wasmtime@36.0.21 --workspace
cargo tree -i wasmtime@48.0.9 --workspace
cargo tree -e features -i wasmtime@48.0.9 --workspace
cargo tree -i yara-x --workspace
cargo tree -i wasmtime-wasi --workspace        # expect: no match
cargo tree -i wasi-filesystem --workspace      # expect: no match
cargo audit
cargo deny check
```

## 1. Direct Wasmtime path (plugin runtime)

<!-- guard-anchor: wasmtime-direct-version = "36.0.25" -->
<!-- guard-anchor: wasmtime-transitive-version = "48.0.12" -->
<!-- guard-anchor: wasmtime-wasi-absent-from-lock = true -->

- Version: **36.0.25** (Wasmtime 36 LTS line, supported through 2027-08-20),
  from crates.io. Phase 103 moved 36.0.15 to 36.0.16; Phase 01 moved to
  36.0.20 for RUSTSEC-2026-0380 / -0379 / -0363 / -0424 (advisory minimum
  36.0.20); corrective Phase 07 moves to 36.0.21 for RUSTSEC-2026-0566 /
  -0569 / -0571 (advisory minimum 36.0.21). Versions 36.0.24–36.0.25 are
  successive December 2026 lock refreshes on the 36 LTS line with no feature
  change. No `[patch.crates-io]` entry, no
  git source (Phase 37 removed the
  42.0.2 git patch; `Cargo.lock` contains no `git+` source).
- Requested features (`crates/synvoid-plugin-runtime/Cargo.toml`): `component-model` only
  (default features still enabled; minimization evaluated and deferred — see §8).
- Consumers: exactly
  `synvoid-plugin-runtime` (plus the root dev-dependency used by
  `benches/bench_wasm.rs`, using the same 36.0.25 minimum).
- Reachable capability: core WASM compilation/execution + component model.
  **WASI filesystem is absent**: `synvoid-plugin-runtime` does not depend on
  `wasmtime-wasi`, no `wasmtime_wasi::` import exists in `crates/synvoid-plugin-runtime/src/`
  or `src/plugin/`, and `Cargo.lock` contains no `wasmtime-wasi`, `wasi-filesystem`,
  `wasi-common`, or `cap-std` filesystem package (only the inert `wasi`/`wasip2`/`wasip3`
  WIT type crates). The `wasi_enabled` flag in `wasm_runtime.rs` is config plumbing
  that emits a debug log only; it cannot construct a WASI filesystem context because
  the implementation crate is not linked.

## 2. Transitive Wasmtime path (YARA compilation)

- Version: **48.0.12** from crates.io, via **official yara-x 1.23.0**
  (released 2026-11-05). Phase 01 deleted the temporary
  `third-party/yara-x-compat/` fork after the official release resolved
  Wasmtime `^48.0.8` and zip `^9.0.5`, which satisfies the fork's documented
  removal condition. Corrective Phase 07 pinned the lock to 48.0.9 for
  RUSTSEC-2026-0573. December lock refreshes advanced 48.0.11 → 48.0.12 without
  changing yara-x or its Wasmtime requirement.
  Wasmtime 40.x and 47.x are absent from the graph. No
  source divergence remains because no vendored source is used.
- Consumers: `synvoid-yara`
  (single owner since Phase 26) → `synvoid-upload`, `synvoid-jail-runtime`, root.
  `synvoid-mesh` no longer links `yara-x`.
- Enabled features (via yara-x `default-modules`; the upstream-removed `linkme`
  feature is no longer requested): `cranelift`, `runtime` (+ `std`,
  `once_cell`, unwinder/jit-icache-coherence via defaults); **no `wasi`
  feature** anywhere in the resolved feature graph (`cargo tree -e features`
  shows zero `wasi` nodes).
- Reachable capability: YARA rule bytecode compilation/execution only.
  yara-x never constructs a WASI filesystem context; rule sources are compiled from
  memory/operator-provided files through yara-x's own loader, not through
  `wasmtime-wasi` preopens. Same lockfile evidence as §1 (no `wasmtime-wasi` package).

For [RUSTSEC-2026-0634](https://rustsec.org/advisories/RUSTSEC-2026-0634.html),
the direct 36.0.25 LTS line is patched and the transitive 48.0.12 line is patched.
Neither update changes Wasmtime features or introduces WASI.

## 3. RUSTSEC-2026-0269 assessment (GHSA-vqjp-4c8c-hfgg)

- Affected range: Wasmtime 37.0.0 through 46.0.2 except backported LTS lines.
  Patched (advisory DB `patched` array): >=24.0.13,<25.0.0; **>=36.0.14,<37.0.0**;
  >=46.0.3,<47.0.0; >=47.0.4; >=48.0.3,<49.0.0; >=49.0.1.
- **The direct 36.0.16 LTS line is patched** (36.0.16 >= 36.0.14; proven by
  a clean `cargo audit` on an isolated wasmtime-36.0.16 resolve with no
  ignores, 2026-10-01 — zero findings). **The transitive 48.0.3 line is
  patched** (48.0.3 >= 48.0.3; proven by a clean `cargo audit` on the
  2026-10-01 workspace graph — zero wasmtime findings, and `cargo deny
  check` emits `advisory-not-detected` if a stale 0269 ignore is re-added).
  Neither line needs a 0269 ignore; the per-advisory ignores for the
  retired 40.0.4 / 47.0.4 instances were removed in Phase 40 / Phase 103
  (see §11 / §12).
  Earlier comments calling 42.0.2 "patched" referred to the 2026-04
  Winch/Cranelift advisories (0085–0096, 0114, 0222), for which 42.0.2 was a
  fixed version; 42.0.2 is gone from the graph (no direct 42.x path remains)
  and that language has been removed wherever it implied 0269 coverage.
- Vulnerable code: `wasmtime-wasi` filesystem sandboxing (trailing-slash path/symlink
  handling). Per §1–§2 the vulnerable crate is **not resolved, not linked, and not
  reachable** from either Wasmtime consumer: no filesystem preopen API is linked, so
  there is no trailing-slash path handling to trigger. This is a capability-absence
  finding from the resolved feature/reachability graph, not from package presence alone
  and not from absence of a PoC.
- Residual risk: a future feature unification could resolve `wasmtime-wasi`
  (e.g. a new dependency enabling WASI filesystem). The `wasmtime_baseline_guard`
  fails if `wasmtime-wasi` (or `wasi-filesystem`) appears in `Cargo.lock` without an
  accompanying exposure update here.

## 4. Why the direct runtime is 36 LTS (Phase 37 resolution)

Upgrade attempted 2026-09-12: `wasmtime 42.0.2 → 46.0.3` (smallest 0269-fixed
normal line at the time), `[patch.crates-io]` removal. Resolution fails
deterministically, including from a clean lockfile and in an isolated scratch crate:

- wasmtime 46.0.3 requires `bumpalo ^3.20.2`.
- `minify-html 0.18.1` (latest) → `oxc_allocator 0.95.0` (only 0.95.x) pins
  `bumpalo =3.19.0` exactly.
- Both requirements are major-version 3: Cargo unifies same-major selections and
  cannot split them, so no lockfile satisfies both. Error reproduced with
  `cargo generate-lockfile` on 2026-09-12.
- No newer minify-html exists upstream to relax the pin; dropping HTML minification
  to force the upgrade would be a product behavior change, explicitly out of scope.

Phase 37 resolution (2026-09-17, `plans/phase_37_wasmtime_lts_runtime_migration.md`):
instead of a newer unsupported normal line, the direct runtime moved to the older
*supported* 36 LTS line (36.0.15; LTS through 2027-08-20; 36.0.14+ patched for
0269). Resolver proof before touching runtime code, in an isolated scratch crate
depending on `wasmtime =36.0.15` + `bumpalo =3.19.0` + `oxc_allocator =0.95.0`:
single `bumpalo 3.19.0` in the lock (wasmtime 36's `cranelift-codegen 0.123.15`
accepts the 3.19 range), `wasmtime-wasi` absent, no git source. The workspace
lock reproduces this exactly: `wasmtime 36.0.15` + `wasmtime 40.0.4` (yara-x
transitive, unchanged), one `bumpalo 3.19.0`, no `wasmtime-wasi`, no `git+`
source. The `deny.toml` 0269 ignore is retained solely for the transitive 40.0.4
instance (per-advisory ignores cannot be split per package); Re-audit: 2026-10-01;
remove condition is now yara-x moving off wasmtime 40.x. The >=46.0.3 normal-line
upgrade (or 48 LTS) is re-attempted only after the `bumpalo` conflict clears via
an upstream minify-html/oxc release.

## 5. Guards (all in `tools/synvoid-repo-guards/tests/`)

- `wasmtime_baseline_guard` (`dependency_security.rs`): direct Wasmtime version must
  equal the version recorded here; no wasmtime git patch may exist in the root
  manifest; `wasmtime-wasi`/`wasi-filesystem` must stay absent
  from `Cargo.lock` unless this file gains a new exposure section; no stale
  0269 ignore may remain in deny+audit while no affected wasmtime resolves,
  and this file must record the direct 36 LTS line AND the transitive 47.0.4
  line as patched.
- `wasmtime_transitive_matches_baseline` (`dependency_security.rs`, Phase 40):
  the non-direct resolved wasmtime version must equal the transitive anchor
  recorded here, and no 40.x instance may resolve.
- `yara_fork_is_retired_after_official_upgrade` (`dependency_security.rs`,
  Phase 01; was `yara_fork_is_temporary_guard`): the retired fork must stay
  absent (no `[patch]` path, no git source), `synvoid-yara` must require the
  official 1.23 line, and `Cargo.lock` must resolve yara-x from crates.io.
- `deny_ignore_metadata_guard` (`dependency_security.rs`): every `RUSTSEC-*`/`GHSA-*`
  ignore in `deny.toml` must carry `Owner:`, `Reviewed:`, a single future
  `Re-audit: YYYY-MM-DD`, and a `Remove condition:`; `Re-audit` dates on or before
  the effective current UTC date fail closed (see corrective report for the
  time-aware design; `SYNVOID_SECURITY_REVIEW_AS_OF` overrides for deterministic tests).
- Root dependency entitlement, pure-facade orphan, self-dev feature-leak, and
  verify-contract dry-run guards: see `module_ownership.rs` and
  `docs/testing/verification-contract.md`.

## 6. Dependency hygiene inventory (Phase 25 §H)

Generated 2026-09-12 from `Cargo.lock` + manifests (method: `cargo tree`, `cargo deny`,
`cargo audit`, manifest grep). Re-verified 2026-09-13 (corrective pass: `bincode` confirmed
transitive-only; `rsa` confirmed no direct root edge). Re-verified 2026-09-18 (Phase 40:
wasmtime row updated to 47.0.4/36.0.15, single `bumpalo 3.20.3`; `rsa 0.9.10`
still via yara-x `crypto`; rest unchanged). Classifications: justified (keep), migrate (stable line
exists), follow-up (owner + Re-audit date).

| Item | Detail | Classification |
|------|--------|----------------|
| `dashmap 7.0.0-rc2` (prerelease, direct root) | No stable 7.x line published; concurrent map for connection pools | justified — keep; reassess when stable 7.x ships (owner: platform) |
| `notify 9.0.0-rc.3` (prerelease, direct root + plugin-runtime) | No stable 9.x line published; config hot-reload watcher | justified — keep; reassess when stable 9.x ships (owner: config) |
| `openraft 0.10.0-alpha.18` (prerelease, optional root + mesh) | 0.x line is inherently pre-1.0; mesh Raft control plane | justified — keep; track upstream stable (owner: mesh; Re-audit: 2026-10-01) |
| Duplicated `ahash` 0.7.8 / 0.8.12 | 0.7 via `parcel_sourcemap` (lightningcss chain); 0.8 direct | justified — minor build cost only, no security impact; collapses if lightningcss drops `parcel_sourcemap` |
| Duplicated `wasmtime` 48.0.8 / 36.0.20 | 48.0.8 via official yara-x 1.23.0 (single `synvoid-yara` owner); 36.0.20 direct LTS runtime (crates.io, no patch) | justified — two supported LTS lines with distinct owners; neither line needs a wasmtime advisory ignore (Re-audit: 2027-02-10) |
| Duplicated `rkyv` 0.7.46 / 0.8.x | 0.7 via `parcel_sourcemap`; direct code on 0.8 | follow-up — collapses with the same lightningcss change; 0.7 covered by RUSTSEC-2026-0235 ignore with review date |
| Native/FFI (`aws-lc-rs`, `ring` transitive, `libloading`, `bumpalo`-linked compiles) | TLS PQC backend, DNS/QUIC crypto, native-extension loading (compiled out by default + disabled by default + allowlisted) | justified — each has an owning security invariant (see `AGENTS.md`); `libloading` plugin-loader isolation complete in Phase 28 (`synvoid-native-extension` + `unsafe-native-extensions` feature, off by default) |
| Git sources | none (Phase 37 removed the wasmtime 42.0.2 patch) | justified — `deny.toml` sets `unknown-git = "deny"` with no `allow-git`; re-adding one requires baseline evidence |
| Build dependencies executing code at build time | `tonic-prost-build` (protobuf codegen, mesh admin/control APIs), `chrono` (codegen timestamps) | justified — pinned via lockfile; codegen inputs are checked-in protos |

No `cargo machete` run is recorded as authoritative: feature-gated and generated-code
cases in this workspace require project-specific interpretation (see Part E), so the
in-repo entitlement guard (`root_dependency_ownership.md` + `module_ownership.rs`)
is authoritative and machete remains optional supporting evidence.

## 7. Phase 36 addendum (2026-09-17): YARA deserialization exposure closure

Closeout evidence for `plans/phase_36_yara_x_deserialization_exposure_closure.md`
(trust-model Parts A–C complete; engine upgrade Part D blocked, documented below).

- Final `synvoid-yara` resolution: **yara-x 1.15.0** (unchanged), transitive
  **wasmtime 40.0.4** (unchanged). Direct runtime at this point in Phase 36
  was still **wasmtime 42.0.2** via `[patch.crates-io]` (removed later by
  Phase 37; see §8). Feature graph unchanged
  (`default-modules` + `linkme` on the 1.15 line; no `pulley`, no module
  removals). No parser/strictness delta: same engine line, source-only reload
  path re-validated (`cargo test -p synvoid-yara`, `-p synvoid-upload
  --all-features`, `-p synvoid-jail-runtime --all-features`, mesh
  `yara_approval_boundary`).
- Removed ignores: **none** (no ignore ever covered GHSA-2jx3-ff3v-j7jj — it
  has no RUSTSEC ID in the advisory DB, so `cargo audit`/`cargo deny` do not
  fire on it; the 16 existing ignores are unrelated and retained with their
  2026-10-01 Re-audit dates). Deliberately no new ignore was added: the 1.15
  line is NOT patched and must never be described as such.
- Trust closure (the remotely-exploitable path is gone even on 1.15):
  `YaraScanner::reload_with_compiled_rules`,
  `CompiledArtifact::{deserialize_verified, from_bytes_with_binding}`, mesh
  `local_compiled_rules` / `apply_compiled_rules` /
  `get_current_compiled_rules`, and `YaraRuleSourceType::CompiledBundle`
  removed. Upload (`reload_yara_rules_if_needed`), mesh receive paths, and the
  jail service recompile approved source text locally; a version bump with no
  acceptable source retains the previous generation. `COMPILED_FORMAT_VERSION`
  stays 1 (envelope layout unchanged; engine-only incompatibility will be
  covered by the `YARA_ENGINE_VERSION` bump when the upgrade lands).
- Upgrade block (concrete, reproduced): yara-x >=1.19 needs wasmtime >=43
  (1.19.0 → `wasmtime ^43.0.2`; 1.20.0 → `wasmtime ^45.0.3`), and wasmtime
  >=43 needs `bumpalo ^3.20.0`, while `minify-html` 0.18.1 (latest) →
  `oxc_allocator` 0.95.0 (only 0.95.x) pins `bumpalo =3.19.0` exactly. Cargo
  cannot split same-major selections (reproduced 2026-09-17 in an isolated
  scratch crate depending only on `oxc_allocator =0.95.0` + `wasmtime =45.0.3`,
  and again with two local crates pinning `bumpalo =3.19.0` vs `^3.20.0`).
   `YARA_ENGINE_VERSION` therefore stays `yara-x/1.15`; bump it (and pin a
   1.15-artifact rejection test, replacing the current foreign-line probe) when
   the upstream pin relaxes. Re-audit with the 2026-10-01 dependency review.

## 8. Phase 37 addendum (2026-09-17): direct runtime on Wasmtime 36 LTS

Closeout evidence: `plans/phase_37_closeout_results.md` (plan:
`plans/phase_37_wasmtime_lts_runtime_migration.md`).

- Landed direct version: **36.0.15** (36 LTS through 2027-08-20), crates.io, no
  patch, no git source. Requested features unchanged: `component-model` on top
  of defaults (minimization evaluated, deferred to a follow-up with rationale
  in the closeout). Consumers unchanged in shape: `synvoid-plugin-runtime` +
  root dev-dep (`benches/bench_wasm.rs`).
- Resolver proof: isolated scratch crate (`wasmtime 36.0.15` + `bumpalo
  =3.19.0` + `oxc_allocator =0.95.0`) → single `bumpalo 3.19.0`,
  `wasmtime-wasi` absent. Workspace lock matches: 36.0.15 + 40.0.4, one
  bumpalo 3.19.0, no wasi, no git.
- API parity: zero runtime-code changes (all used APIs source-compatible in
  36); 359 plugin-runtime + 20 serverless + 4 jail-runtime tests pass;
  bench compiles. Bench deltas (same host): fresh instantiate 6.88→6.54 µs,
  pooled call 305→279 ns — no regression.
- Advisory proof: DB patched range includes >=36.0.14,<37.0.0; isolated
  no-ignore `cargo audit` on 36.0.15 is clean, so the direct 36.0.15 LTS line
  is patched and needs no 0269 ignore. The retained per-advisory ignore covers
  the transitive 40.0.4 instance only (Phase 38 normalizes the record).
- Process note: use targeted `cargo update -p <pkg> --precise <v>` for version
  moves, not full `cargo generate-lockfile` (the latter floated
  `yara-x-macros`/`-parser` to 1.20.0 against `yara-x` 1.15.0 and broke the
  jail build; restored + targeted update fixed it).

## 9. Phase 38 addendum (2026-09-17): runtime-security closeout

Closeout evidence: `plans/phase_38_closeout_results.md` (plan:
`plans/phase_38_runtime_dependency_security_closeout.md`).

The Phase 38 plan expected YARA-X 1.20.x with a transitive Wasmtime 45.x line.
That upgrade did NOT land: Phase 36 closed the deserialization exposure on
yara-x 1.15 (source-only trust) while the >=1.19 engine upgrade stays blocked
by the same-major `bumpalo` conflict (§4/§7). This addendum records the actual
landed graph, not the planned one.

- Landed graph: **yara-x 1.15.0**, transitive **wasmtime 40.0.4** (via
  `synvoid-yara` only), direct **wasmtime 36.0.15 LTS** (via
  `synvoid-plugin-runtime` + root bench dev-dep), single **bumpalo 3.19.0**,
  **no `wasmtime-wasi`/`wasi-filesystem`**, **no git source**, **cryptoki
  0.12.1** (bumped 0.12.0 → 0.12.1 for RUSTSEC-2026-0286; targeted
  `cargo update -p cryptoki --precise 0.12.1`, 2-line lock diff).
- Direct vs transitive, stated separately: the direct 36.0.15 LTS line is
  PATCHED for RUSTSEC-2026-0269 (>=36.0.14) and needs no ignore (proven by a
  clean isolated no-ignore `cargo audit`); the transitive 40.0.4 line IS
  affected and capability-gated (`wasmtime-wasi` absent, no preopen API
  reachable). The per-advisory 0269 ignore covers the transitive instance
  only. Never read it as direct coverage; never call 40.0.4 patched.
- YARA-X version and GHSA-2jx3-ff3v-j7jj disposition: engine stays 1.15
  (<=1.18 affected range; NOT patched; no ignore added — the advisory has no
  RUSTSEC ID so audit/deny do not fire). The remotely-exploitable path is
  closed by construction: `reload_with_compiled_rules`,
  `CompiledArtifact::{deserialize_verified, from_bytes_with_binding}`, mesh
  `local_compiled_rules`/`apply_compiled_rules`/`get_current_compiled_rules`,
  and `YaraRuleSourceType::CompiledBundle` are removed; upload/mesh/jail
  recompile approved source locally. `YARA_ENGINE_VERSION` stays `yara-x/1.15`
  with a guard pinning it to the manifest major.minor.
- `wasmtime-wasi` reachability: absent from `Cargo.lock` (no `wasmtime-wasi`,
  `wasi-filesystem`, `wasi-common` filesystem, or `cap-std` filesystem
  packages); neither consumer links a preopen API. The
  `wasmtime_wasi_stays_absent_without_exposure_update` guard fails closed on
  appearance. Direct features remain defaults + `component-model` (minimization
  deferred with rationale in §8).
- Remaining advisory exceptions: 16 ignores, verified exact 2026-09-17 by
  removing `.cargo/audit.toml` and confirming every one fires
  (0071 rsa; 0085–0096/0114/0222/0269 wasmtime 40.0.4; 0235 rkyv 0.7.46).
  No stale 40.x/42.x entries beyond the live 40.0.4 line; no direct-42
  exception remains. Re-audit: 2026-10-01; remove condition for the wasmtime
  group is yara-x moving off wasmtime 40.x.
- `minify-html`/Oxc `bumpalo` constraint: unchanged — `minify-html` 0.18.1 →
  `oxc_allocator` 0.95.0 pins `bumpalo =3.19.0`; wasmtime >=43 needs
  `bumpalo ^3.20.0`. Blocks both the yara-x >=1.19 upgrade and any >=46/48
  direct-line move until an upstream minify-html/oxc release relaxes the pin.
- Source policy: crates.io only. `deny.toml` sets `unknown-git = "deny"` with
  no `allow-git`; `Cargo.lock` contains no `git+` source. Re-adding any git
  source requires an allow entry plus baseline evidence. The
  `wasmtime_has_no_git_source` guard scopes the check to wasmtime lock blocks.
- Next re-audit triggers (event-based): yara-x moves to a supported Wasmtime
  line clearing the transitive 0269 advisory; Wasmtime 48 LTS becomes
  resolver-compatible (bumpalo blocker clears); SynVoid intentionally adds WASI
  filesystem capabilities; a new YARA serialized-artifact consumer appears;
  the 36 LTS line approaches end of support (2027-08-20); any new advisory
  affecting a resolved package (cf. cryptoki 0286, fixed here by upgrade, not
  ignore).

## 10. Phase 39 addendum (2026-09-18): minifier/Oxc blocker remediation

Closeout evidence: `plans/phase_39_closeout_results.md` (plan:
`plans/phase_39_minify_html_oxc_blocker_remediation.md`; roadmap:
`plans/runtime_dependency_blocker_followup_roadmap.md`).

Supersedes the §9 status line "`minify-html`/Oxc `bumpalo` constraint:
unchanged": the minifier side of the conflict is now removed. YARA engine,
Wasmtime versions, advisory ignores, and source policy below are otherwise
unchanged from §9.

- Landed graph: **yara-x 1.15.0**, transitive **wasmtime 40.0.4** (via
  `synvoid-yara` only), direct **wasmtime 36.0.15 LTS** (via
  `synvoid-plugin-runtime` + root bench dev-dep), **no `wasmtime-wasi` /
  `wasi-filesystem`**, **no git source**, 16 advisory ignores unchanged
  (Re-audit: 2026-10-01). `YARA_ENGINE_VERSION` stays `yara-x/1.15`;
  Phase 40 owns the engine upgrade.
- Compatibility fork (temporary): `third-party/minify-html-compat/` vendors
  the exact released `minify-html 0.18.1` crate `src/` byte-for-byte
  (verified by recursive diff against the registry source) with a
  manifest-only delta: the five Oxc dependencies `0.95 -> 0.111`
  (`oxc_allocator`, `oxc_codegen`, `oxc_minifier`, `oxc_parser`, `oxc_span`).
  No `src/` change was needed: the sole Oxc consumer (`src/minify/js.rs`:
  `Allocator::default`, `Parser::new(..).parse()`,
  `Minifier::new(..).minify`, `Codegen::new().with_options(..).build(..)`,
  `SourceType::mjs()/default()`, `CompressOptions::safest()`,
  `MangleOptions::default()`) compiles unchanged against Oxc 0.111 (proven
  in an isolated scratch crate before vendoring). Consumed via root
  `[patch.crates-io]` path override (single-source; `synvoid-static-files`
  is the only `minify-html` consumer). Upstream public API used by SynVoid
  (`Cfg`, `minify(&[u8], &Cfg)`) is preserved and pinned by
  `crates/synvoid-static-files/tests/minify_parity.rs::upstream_minify_api_shape_is_preserved`.
- Why 0.111: first researched Oxc line whose `oxc_allocator` carries no
  external `bumpalo` edge (proven from the crates.io dependency API:
  0.111.0 deps are `allocator-api2`, `hashbrown`, `oxc_data_structures`,
  `rustc-hash` + optionals; no `bumpalo`); upstream minify-html PR #270
  independently selected the same 0.111 target (closed unmerged);
  minimizes API distance (0.150+ adds risk with no resolver benefit);
  `rust-version = 1.91.0` is below SynVoid's pinned 1.98.1. Latest release
  and master remain `minify-html` 0.18.1 / Oxc 0.95 as of 2026-09-18, so no
  official release could satisfy the removal condition yet.
- Resolver proof (workspace, 2026-09-18):
  `cargo tree -i minify-html` resolves to the vendored path;
  `oxc_allocator` resolves to **0.111.0** (no 0.95 instance remains);
  `cargo tree -i bumpalo` shows **no** `oxc_allocator`/`minify-html` edge —
  the remaining `bumpalo 3.19.0` instance is consumed only by
  `cranelift-codegen` (wasmtime 36/40), classified by consumer, not assumed.
  `cargo tree -e features -i minify-html` confirms the fork's Oxc family.
- YARA-X 1.20 probe (disposable copy, main lockfile untouched): stock
  `cargo update -p yara-x --precise 1.20.0` on the pre-fork graph fails on
  the `linkme` feature removal first (`synvoid-yara` requests `linkme`;
  yara-x >=1.19 dropped that feature — Phase 40 manifest work), masking the
  bumpalo diagnostic; the isolated scratch-crate reproduction
  (`oxc_allocator =0.95.0` + `wasmtime =45.0.3` → `bumpalo =3.19.0` vs
  `^3.20.0` unresolvable; with `oxc_allocator =0.111.0` → single
  `bumpalo 3.20.3`) is the clean bumpalo evidence. Post-fork, with `linkme`
  dropped in the disposable copy only, resolution gets past the old bumpalo
  conflict (next failure is the unrelated `wasm-bindgen` float owned by the
  admin-ui chain); after a full `cargo update` in that copy, yara-x 1.20.0
  resolves with wasmtime 36.0.15 + 45.0.3, single `bumpalo 3.20.3`, and
  `oxc_allocator` 0.111.0. Phase 40 therefore needs: `linkme` removal,
  lock float (including the wasm-bindgen chain), and engine re-validation —
  not another minifier change.
- Behavior proof: `crates/synvoid-static-files/tests/minify_parity.rs`
  (16 tests: whitespace/comments, `<pre>`/`<textarea>`, attributes/entities,
  classic + module JS, modern JS features, inline CSS + style attrs,
  JSON/LD+JSON/template data scripts, malformed/empty/fragment/UTF-8,
  never-grows invariant) passes byte-identically before and after the fork
  (all exact goldens unchanged; zero output differences to classify).
  Throughput probe (same host, 2000 iters mixed HTML/JS/CSS page, release):
  registry 0.18.1 ≈20,300 iters/s vs fork ≈23,300 iters/s (no regression;
  total output bytes identical). Dep-shape delta is one added `oxc_str`
  0.111.0 crate and the removed `oxc_allocator -> bumpalo` edge; no
  material build/binary footprint change.
- Source policy: still crates.io + workspace paths only. `deny.toml` keeps
  `unknown-git = "deny"` with **zero** `allow-git` entries; `Cargo.lock`
  contains no `git+` source. The temporary fork adds no source exception —
  it avoids one by design (path patch, not git). Temporariness is enforced
  by `minify_fork_is_temporary_guard` (`dependency_security.rs`): exactly
  one `[patch.crates-io]`, only `minify-html`, path-only, with
  owner + `Re-audit: 2026-10-01` + removal condition in both manifests.
- Removal condition: delete the root `[patch.crates-io]` section and
  `third-party/minify-html-compat/` as soon as an official minify-html
  release eliminates the Oxc 0.95 / external bumpalo 3.19 path and passes
  the parity corpus. Re-audit with the 2026-10-01 dependency review.

## 11. Phase 40 addendum (2026-09-18): YARA-X 1.20 upgrade via compat fork

Closeout evidence: `plans/phase_40_closeout_results.md` (plan:
`plans/phase_40_yara_x_upgrade_reopen.md`; roadmap:
`plans/runtime_dependency_blocker_followup_roadmap.md`).

Supersedes the §9/§10 status lines "yara-x 1.15.0 / wasmtime 40.0.4 /
`YARA_ENGINE_VERSION` stays `yara-x/1.15`": the engine upgrade lands here.
Phase 39's resolver unblock is what makes it possible (single `bumpalo
3.20.3` after the upgrade; no minifier change needed).

- Upstream refresh (2026-09-18, plan Part A): latest yara-x release is
  **1.20.0** (2026-08-24; requires `wasmtime ^45.0.3`); upstream PR #769
  ("fix(deps): Bump wasmtime and msrv version", branch
  `wasmtime-47.0.4-msrv-1.94`) is **open, unmerged** (updated 2026-09-12).
  No official yara-x release resolves a 0222/0269-patched Wasmtime line, so
  plan Branch 1 does not apply and stock 1.20.0 is rejected as a final
  state (plan rejection criterion: 45.0.3 is affected by RUSTSEC-2026-0222,
  patched `>=46.0.2,<47.0.0` / `>=47.0.3`, and RUSTSEC-2026-0269, patched
  `>=46.0.3,<47.0.0` / `>=47.0.4`).
- Branch decision (plan Branch 2, upgrade-required): land a
  **project-controlled minimal fork** of official 1.20.0 applying only the
  PR #769 change, instead of keeping mitigated 1.15. Justification: the
  GHSA-2jx3-ff3v-j7jj version-remediation is the point of the Phase 36→40
  chain (mitigation was always temporary); the 14 wasmtime-40.0.4 ignores
  expire at Re-audit 2026-10-01 and the April-2026 batch + 0114 are
  genuinely version-affected on 40.0.4 (not merely capability-gated); the
  fork delta is two manifest lines with removal metadata. The fork does NOT
  track the contributor's PR branch: it re-applies the change to the
  official release as an immutable in-tree vendor.
- Compatibility fork (temporary): `third-party/yara-x-compat/` vendors the
  exact released `yara-x 1.20.0` crate (upstream git sha1
  `60ad06971467029e77967e59d580cbbe85a1474d` for `lib/`, `.crate` sha256
  `015b06cc...3d5b391`; verified by recursive diff — only `Cargo.toml`
  differs, by two lines) with a manifest-only delta: `wasmtime
  "45.0.3" -> "47.0.4"`, `rust-version "1.93.0" -> "1.94.0"` (required by
  wasmtime 47.0.4). Consumed via root `[patch.crates-io]` path override
  (shared single section with the minify-html entry; `synvoid-yara` is the
  only `yara-x` consumer). Wasmtime 47.0.4 (crates.io, 2026-08-20) is the
  minimum line patched for both 0222 and 0269 and satisfies the April-2026
  batch (`>=43.0.1`) and 0114 (`>=44.0.1`); SynVoid's pinned Rust 1.98.1
  satisfies its `rust-version = "1.94.0"`.
- Landed graph: **yara-x 1.20.0** (fork), transitive **wasmtime 47.0.4**
  (`synvoid-yara` only; features `cranelift`+`runtime`, no `wasi`), direct
  **wasmtime 36.0.15 LTS** (unchanged owner/features), single **bumpalo
  3.20.3**, **no `wasmtime-wasi`/`wasi-filesystem`**, **no git source**.
  `YARA_ENGINE_VERSION` is `yara-x/1.20`; `COMPILED_FORMAT_VERSION` stays 1
  (engine change only, envelope unchanged); 1.15-tagged artifacts reject
  deterministically (new pinned tests in `artifact.rs` + `yara_boundary.rs`).
  Consumer manifest drops the upstream-removed `linkme` feature
  (yara-x >=1.19 has no such feature; requesting it fails the build).
- Advisory proof: `cargo audit` on the landed graph reports zero
  vulnerabilities (only pre-existing unmaintained warnings); `cargo deny
  check` is green with no `advisory-not-detected` warnings after removing
  the 14 retired 40.x-only ignores (0085–0096, 0114, 0222, 0269) from
  `deny.toml` + `.cargo/audit.toml`. Retained: 0071 (`rsa` 0.9.10 still via
  yara-x `crypto`; no fixed upgrade upstream) and 0235 (`rkyv` 0.7.46 via
  the retained minify chain). The Phase 36 trust model is unchanged
  (source-only execution; no remote deserialize restored).
- Behavior proof: `cargo test -p synvoid-yara` (54 unit + 8 boundary),
  `-p synvoid-upload`, `-p synvoid-static-files`, repo guards, and the
  mesh/jail/upload YARA suites re-run green (see closeout). Upstream-test
  note: the published 1.20.0 crate ships no `tests/` dir and excludes
  module fixtures (`exclude = ["src/modules/**/*.zip", ...]`), and a
  non-member patch crate cannot run under `cargo test -p`; the fork `src/`
  inline unit tests were therefore run from an out-of-workspace copy with
  the shipped feature set (`--no-default-features --features
  default-modules`): **298 passed / 26 failed, with a byte-identical
  failure set to a pristine stock-1.20.0 control** (25 missing-fixture
  module tests + 1 lock-drift goldenfile; none wasmtime-related, none
  introduced by the fork delta).
- Performance/footprint (same host, release, temp in-tree harness
  `examples/zz_yara_perf_tmp.rs`, removed before commit; single-run
  numbers): bundled 14-rule compile 9.8 → **8.0 ms**; clean 64 KiB scan
  0.241 → **0.216 ms** (259.8 → 288.7 MiB/s); match-heavy scan 0.229 →
  **0.203 ms** (273.3 → 307.5 MiB/s); reload 5.0 → **3.6 ms**. No
  regression. Footprint: `synvoid-yara` subtree 321 → 331 unique crates
  (+10); dual-runtime cost (36 LTS + 47 line) is explicit and accepted —
  no convergence without a containment/performance reason (a future
  plugin-runtime 36 → 48 move needs its own validation).
- Minify-html re-check (plan Part I): upstream latest is still **0.18.1**
  (2025-10-25) on the Oxc 0.95 path → the Phase 39 fork stays pinned with
  its removal trigger; no official release satisfies it yet.
- Source policy: still crates.io + workspace paths only. `deny.toml` keeps
  `unknown-git = "deny"` with **zero** `allow-git` entries; `Cargo.lock`
  contains no `git+` source. Temporariness of the new fork is enforced by
  `yara_fork_is_temporary_guard` plus the `wasmtime_transitive_matches_baseline`
  anchor pin.
- Removal condition: delete the `yara-x` entry and
  `third-party/yara-x-compat/` as soon as an official crates.io yara-x
  release >=1.19 resolves a Wasmtime line patched for all advisories
  relevant to the enabled feature set (currently >=47.0.4 for
  RUSTSEC-2026-0222/-0269, or a supported LTS successor), with `cargo tree
  -i wasmtime` + `cargo audit` + `cargo deny check` green without it.
  Re-audit with the 2026-10-01 dependency review.

## 12. Phase 103 addendum (2026-10-01): Wasmtime RUSTSEC-2026-0315 / -0316 remediation

Closeout evidence: `architecture/dependency_security_reaudit_phase103_closeout.md`
(plan: `plans/phase_103_dependency_security_reaudit_and_wasmtime_remediation.md`).

- New findings remediated:
  - **RUSTSEC-2026-0315** (`call_ref` / exception `catch` exponential fuel
    amplification). Affected: 47.0.4 only (fixed in >=48.0.3, <49.0.0 / >=49.0.1;
    versions below 47 are explicitly unaffected). Disposition: none of the
    two resolved Wasmtime lines need this ignore; the transitive YARA
    line is bumped to 48.0.3; direct 36.0.15 is unaffected.
  - **RUSTSEC-2026-0316** (dynamic component-record lifting fuel-limit
    bypass). Affected: 36.0.15 and 47.0.4 (fixed in >=36.0.16, <37.0.0 /
    >=48.0.3, <49.0.0 / >=49.0.1). Disposition: direct line bumped in-line
    to 36.0.16 LTS patch; transitive line bumped to 48.0.3.
- Landed graph: **yara-x 1.20.0** (Phase 40 manifest-only fork, refreshed),
  transitive **wasmtime 48.0.3** (`synvoid-yara` only; features `cranelift`
  + `runtime`, no `wasi`), direct **wasmtime 36.0.16 LTS**
  (`synvoid-plugin-runtime` + root bench dev-dep), **no
  `wasmtime-wasi`/`wasi-filesystem`**, **no git source**. Two advisory
  ignores retained (re-triaged): 0071 rsa 0.9.10 (Marvin Attack decrypt
  unreachable — only signing/verification/key-parsing paths resolve rsa),
  0235 rkyv 0.7.46 (still confined to minifier-internal sourcemaps).
  `YARA_ENGINE_VERSION` stays `yara-x/1.20`; `COMPILED_FORMAT_VERSION`
  stays 1 (engine change only, envelope unchanged).
- Direct Wasmtime update: targeted
  `cargo update -p wasmtime@36.0.15 --precise 36.0.16`. Wasmtime major is
  unchanged (36 LTS); only patch and Cranelift family version changes
  (cranelift-* 0.123.15 → 0.123.16, pulley-* 36.0.15 → 36.0.16). The direct
  runtime remains on 36 LTS (no convergence to 48 LTS — that requires a
  separate capability-driven validation).
- YARA-X compat fork (manifest-only): the Phase 40
  `third-party/yara-x-compat/` fork's vendored 1.20.0 `src/`/`build.rs`
  is unchanged; the manifest delta advances from `wasmtime 47.0.4 /
  rust-version 1.94.0` to `wasmtime 48.0.3 / rust-version 1.95.0`. The
  fork does NOT track upstream PR #769 (which was closed unmerged on
  2026-09-22). Upstream yara-x 1.21.0 (released 2026-09-29) still resolves
  `wasmtime ^45.0.3` (verified via the crates.io dependency API for
  1.21.0) and therefore does NOT satisfy the removal condition; the
  fork stays in place with removal re-audit 2026-11-01.
- Wasmtime/Cranelift lock delta (47 → 48 LTS family): wasmtime 47.0.4 →
  48.0.3; wasmtime-environ 47.0.4 → 48.0.3; wasm-encoder/parser/printer
  0.252.0 → 0.254.0; cranelift-* family 0.134.4 → 0.135.3;
  pulley-interpreter/macros 47.0.4 → 48.0.3; and the
  wasmtime-internal-{component-util,core,*-jit-debug,*-unwinder}
  transition to 48.0.3. No unrelated package movement.
- Re-audited advisory exceptions (deny.toml + .cargo/audit.toml mirror):
  - `RUSTSEC-2023-0071` (rsa 0.9.10). Re-triaged paths:
    `crates/synvoid-dns/src/mesh_dnssec.rs` (RSA signature VERIFY only),
    `crates/synvoid-dnssec-keystore/src/{key,keystore}.rs` (RSA private
    key parsing + PKCS#1 v1.5 SIGN generation only),
    `crates/synvoid-tls/src/cert_resolver.rs` (RSA private-key DER parsing
    only), plus yara-x `crypto` feature RSA signature VERIFY in
    `third-party/yara-x-compat/src/modules/utils/crypto.rs`. Zero decrypt
    invocations. Marvin Attack (PKCS#1 v1.5 decrypt timing) remains
    unreachable. Reviewed: 2026-10-01. Re-audit: 2026-11-01.
  - `RUSTSEC-2026-0235` (rkyv 0.7.46). Re-triaged path:
    `parcel_sourcemap` → `lightningcss` → `minify-html` →
    `synvoid-static-files`. The 0.7 instance handles only minifier-internal
    sourcemaps, never untrusted SynVoid archives/state. Reviewed:
    2026-10-01. Re-audit: 2026-11-01.
- Fork-review policy hardened (Phase 103 Workstream E): the two fork
  guards (`minify_fork_is_temporary_guard` and
  `yara_fork_is_temporary_guard`) now reuse a shared
  `evaluate_fork_block` helper that semantically validates `Owner:`,
  `Reviewed:`, `Re-audit:`, and `Removal condition:` per fork metadata
  block — the previous literal-date assertions (`Re-audit: 2026-10-01`)
  are replaced with strict calendar format parsing plus an
  `effective_review_date()` future-deadline check (overridable for
  deterministic tests via `SYNVOID_SECURITY_REVIEW_AS_OF`). Unit tests
  cover valid, expired, malformed, and conflicting dates. Hard-coding
  future review dates into the Rust guard is explicitly forbidden.
- Source policy: still crates.io + workspace paths only. `deny.toml`
  keeps `unknown-git = "deny"` with **zero** `allow-git` entries;
  `Cargo.lock` contains no `git+` source. Temporariness of both forks is
  enforced by the time-aware fork guards plus the
  `wasmtime_transitive_matches_baseline` anchor pin (which moved from
  47.0.4 to 48.0.3).
- Direct-vs-transitive, stated separately (Phase 103 truth, replaces the
  Phase 40 line "direct 36.0.15 LTS line is patched for RUSTSEC-2026-0269
  and the transitive 47.0.4 line is patched"): the direct 36.0.16 LTS
  line is patched for RUSTSEC-2026-0269 (>=36.0.14) AND
  RUSTSEC-2026-0316 (>=36.0.16); the transitive 48.0.3 line is patched
  for RUSTSEC-2026-0269 (>=47.0.4 path / >=48.0.3 path),
  RUSTSEC-2026-0315 (>=48.0.3), and RUSTSEC-2026-0316 (>=48.0.3). No
  ignore is added for 0315 or 0316 — both are version-remediated, not
  capability-gated.

  Naming note: "the transitive 48.0.3 line" names the version that cleared
  0315/0316. The resolved transitive line has since advanced to **48.0.5**
  for RUSTSEC-2026-0326/-0327 (§12), which still satisfies every patched
  range listed above. 48.0.5 is the current anchor
  (`guard-anchor: wasmtime-transitive-version = "48.0.5"` at that time;
  Phase 01 moved the anchor to `48.0.8` — see §15 — and
  `wasmtime_transitive_matches_baseline` enforces the current anchor). The 48.0.3 wording above is
  retained deliberately because the guard asserts that literal substring; do
  not "correct" it without updating the guard assertion in the same change.
  See also `architecture/dependency_advisory_remediation.md`.

## 13. Phase 112 YARA upstream gate refresh (2026-10-02)

Official YARA-X `1.21.0` (latest release, 2026-09-29) still declares Wasmtime
`45.0.3`; it does not satisfy the fork-removal gate. The workspace continues to
use the manifest-only `1.20.0` source snapshot with Wasmtime `48.0.3` for the
YARA feature set, with no source divergence. `synvoid-yara` remains the only
production `yara-x` consumer; Eggsec does not consume this API. Keep the fork
and DEFER external extraction. Source manifest was checked from the published
crate; release record: <https://github.com/VirusTotal/yara-x/releases/tag/v1.21.0>.
The trigger evidence and full campaign disposition are in
`architecture/subsystem_boundary_extraction_closeout.md` §“YARA”.

## 14. Phase 123 Wasmtime advisory response (2026-10-02)

The exact-head hosted CI run for the standalone campaign found newly
published `RUSTSEC-2026-0326` and `RUSTSEC-2026-0327` affecting the YARA
consumer's Wasmtime 48.0.3. The advisories identify 48.0.4 as fixed; the
manifest-only compatibility fork now pins 48.0.5, the available resolved
release, and retains its Rust 1.95 MSRV. No advisory ignore was added. The
workspace lock resolves the transitive Wasmtime family at 48.0.5; direct
plugin-runtime Wasmtime remains 36.0.16. `cargo deny check`, `cargo audit`,
and the transitive-version repository guard pass on the updated graph.
This is a dependency-only YARA security update: source remains byte-identical
to official yara-x 1.20.0. Re-audit remains 2026-11-01.

## 15. Phase 01 addendum (2026-11-10): production-readiness dependency refresh

Closeout evidence for `plans/production_readiness_phase_01_dependency_security.md`.
This is the present-state section; earlier sections are retained as historical
evidence of how the graph reached this point.

- Landed security-relevant versions (verified from `Cargo.lock`, 2026-11-10):
  `rustls 0.23.46`, `rustls-webpki 0.103.16`, `webpki-roots 1.0.11` (+ the
  `0.26.11` compatibility shim), `webpki-root-certs 1.0.11`,
  `quinn 0.11.12` / `quinn-proto 0.11.19` (with `h3-quinn 0.0.10`),
  `rusqlite 0.41.1` / `libsqlite3-sys 0.39.1`,
  `wasmtime 36.0.20` (direct) + `wasmtime 48.0.8` (YARA transitive),
  `yara-x 1.23.0` (official crates.io release), `zip 9.5.0` (runtime paths),
  `utoipa 6.0.0` + `utoipa-swagger-ui 10.0.2` (2026-11-12 follow-up),
  `zstd 0.13.4` + `0.14.3`, `zstd-safe 7.4.0` + `8.2.0`,
  `zstd-sys 2.1.2+zstd.1.5.7`, `tokio 1.54.1`, `prost-build 0.14.4`,
  `tonic-prost-build 0.14.9`, `pulldown-cmark 0.13.6`,
  `crypto-bigint 0.7.11`, `ctutils 0.4.8`.
- Advisory remediation (all version-remediated, no ignore):
  RUSTSEC-2026-0346/-0347/-0348/-0349 (rustls), -0382 (rustls-webpki),
  -0381/-0383 (webpki-roots/-root-certs), -0338/-0339/-0340/-0341/-0342
  (quinn-proto), -0459 (libsqlite3-sys), -0363/-0379/-0380/-0424 (direct
  wasmtime), -0353…-0364/-0378/-0379/-0422/-0423/-0424 (transitive wasmtime),
  -0367/-0368/-0369/-0429 (runtime zip 9.x), -0391/-0395…-0410 (zstd family),
  -0385 (ctutils), -0387 (crypto-bigint), -0414/-0433 (pulldown-cmark),
  -0386 (tokio). The direct 36.0.20 LTS line is patched for the 2026 Wasmtime advisories,
  and the transitive 48.0.8 line is patched for the same set; `wasmtime-wasi` remains absent from `Cargo.lock`, so the
  filesystem-preopen class remains capability-absent as well.
- YARA fork retirement: official `yara-x 1.23.0` (2026-11-05) declares
  `wasmtime ^48.0.8` and `zip ^9.0.5`, satisfying the removal condition
  recorded in §11/§12. `third-party/yara-x-compat/` was deleted; the root
  `[patch.crates-io]` section now holds only `minify-html`. `YARA_ENGINE_VERSION`
  is `yara-x/1.23`. `synvoid-yara` declares a direct `rsa 0.10` edge with the
  `pkcs1v15` feature because yara-x 1.23.0's `rsa ^0.10.0-rc.19` requirement
  resolves final rsa 0.10.0, which gates `Pkcs1v15Sign`; the feature edge keeps
  the patched final release instead of the vulnerable release candidate.
- `crypto-bigint`/`ctutils`: the only `crypto-bigint 0.5.x` path was the
  yara-x 1.20 → `p256 0.13`/`ecdsa 0.16` → `elliptic-curve 0.13` chain.
  yara-x 1.23 resolves `p256 0.14`/`ecdsa 0.17` → `elliptic-curve 0.14` →
  `crypto-bigint 0.7.11`; `ctutils` is now 0.4.8. Both are patched.
- `pulldown-cmark` 0.13.6 is build-time only (prost/tonic protobuf codegen).
  `prost-build 0.14.4` keeps `^0.13`, so the patched release resolves without
  a source change.
- Remaining documented exceptions:
  1. `RUSTSEC-2023-0071` (`rsa 0.9.10`, direct in `synvoid-dns`,
     `synvoid-dnssec-keystore`, `synvoid-tls`). The yara-x path now uses
     patched `rsa 0.10.0`. Direct RSA use remains verify/sign/key-parse only;
     zero decrypt call sites. Reviewed: 2026-11-10; Re-audit: 2027-02-10.
  2. `RUSTSEC-2026-0235` (`rkyv 0.7.46` via the retained minify-html chain).
     Minifier-internal sourcemaps only; official minify-html is still 0.18.1.
     Reviewed: 2026-11-10; Re-audit: 2027-02-10.
  3. Unmaintained-only notices with no patched release:
     `RUSTSEC-2023-0089` (atomic-polyfill via cranelift/postcard/heapless 0.7),
     `RUSTSEC-2026-0374` (basic-toml via uniffi/askama build codegen),
     `RUSTSEC-2025-0141` (bincode 1.3.3 in admin-ui wasm glue + bincode 2.0.1
     in yara-x), `RUSTSEC-2025-0057` (fxhash via wasmtime's profiling feature),
     `RUSTSEC-2024-0370` (proc-macro-error via yew-macro 0.23),
     `RUSTSEC-2026-0173` (proc-macro-error2 via libcrux/hax). Each has a
     `deny.toml` metadata block with path, capability, exposure, owner and
     removal condition. Reviewed: 2026-11-10; Re-audit: 2027-04-10.
- Dependabot follow-up (2026-11-12): adopted utoipa 6.0.0 and
  utoipa-swagger-ui 10.0.2, removing the build-only `zip 3.0.0` edge that the
  2026-11-10 pass had excepted. `zip 9.5.0` remains the only resolved zip.
  The standalone `benchmarks/http_transport/Cargo.lock` was advanced to
  `rustls 0.23.46` / `rustls-webpki 0.103.16`. This clears all 23 open
  Dependabot alerts once the fix reaches the default branch.
- Evidence (2026-11-10): `cargo audit --file Cargo.lock` exits 0 with no
  vulnerability or warning output; `cargo deny check` exits 0
  (`advisories ok, bans ok, licenses ok, sources ok`) with six
  `advisory-not-detected` warnings caused by the intentionally
  `unmaintained = "workspace"` scope, not by a failing advisory.
  `cargo check --workspace --profile ci` is clean.
- Targeted suites re-run green: `synvoid-upload` (124), `synvoid-platform`
  (11), `synvoid-honeypot` (220), `synvoid-mesh` (912 + 14 + 18 + 77 + 55 +
  6 + 11), `synvoid-dns`, `synvoid-yara` (54 unit + 8 boundary),
  `synvoid-plugin-runtime` (351 + 7 + 6).

## 16. YARA/honeypot residual corrective Phase 07 (2026-11-20): advisory refresh

Present state; earlier sections are retained as history. Closeout evidence for
`plans/residual_phase_07_dependency_policy.md`.

- Lock movement (verified from `Cargo.lock`, 2026-11-20):
  - transitive YARA line: `wasmtime 48.0.8 → 48.0.9` via official
    `yara-x 1.23.0` (its `^48.0.8` requirement is unchanged), with
    `pulley 48.0.8 → 48.0.9`, `wasmtime-environ`/`wasmtime-internal-*`
    `48.0.8 → 48.0.9`, and cranelift `0.135.8 → 0.135.9/0.135.10` in
    lockstep;
  - direct LTS line: `wasmtime 36.0.20 → 36.0.21`, with
    `pulley 36.0.20 → 36.0.21`, the `wasmtime-internal-*` 36.x family, and
    cranelift `0.123.20 → 0.123.21/0.123.23` (`cranelift-entity`
    `0.123.20 → 0.123.23`).
  - No package was added or removed, no `git+` source exists, and the
    two-line direct/transitive ownership split is unchanged
    (`synvoid-plugin-runtime` owns 36.0.21; `synvoid-yara` owns 48.0.9).
- Version-remediated, **no ignore added**:
  `RUSTSEC-2026-0573` (48.0.8 → 48.0.9) and
  `RUSTSEC-2026-0566` / `-0569` / `-0571` (36.0.20 → 36.0.21).
- Why the LTS line moved: `plans/residual_phase_07_dependency_policy.md`
  forbids touching 36.x "unless `cargo deny` flags it". The advisory database
  snapshot in use on 2026-11-20 flags 36.0.20 for three advisories whose
  solution range starts at 36.0.21, so the same minimal-patch rule applies.
- New documented exception — `RUSTSEC-2026-0543` (`chrono 0.4.45`
  unmaintained, all versions affected; no patched release, so
  `cargo update -p chrono` cannot clear it). Dependency paths: direct in 15
  workspace crates (`synvoid-config`, `-auth`, `-admin`, `-dns`, `-tls`,
  `-geoip`, `-http`, `-integrity`, `-mesh`, `-serverless`, `-yara`,
  `-metrics`, `-upload`, `-theme`, plus the repo guards' security-review
  clock) and transitive via `synvoid-mesh -> openraft 0.10.0-alpha.21 ->
  display-more 0.2.6 -> chrono-tz 0.8.6`. Affected capability: none
  (civil-date/time types and serde support; no cryptographic or
  authorization decision). `wasmtime-wasi` is not involved and remains absent
  from `Cargo.lock`. Exposure: LOW — timestamps, durations and date
  formatting; the unmaintained status adds no parser surface. Owner:
  security / release. Reviewed: 2026-11-20. Re-audit: 2027-04-10. Remove
  condition: migration to `time`/`jiff` (dependency modernization, out of
  scope here) or a maintained chrono release outside the advisory. This is an
  unmaintained notice with no fixed version — not a version-patched
  vulnerability; every patched advisory in this batch is fixed by upgrade.
- Stated separately, as required: the direct 36.0.21 LTS line is patched for
  the current Wasmtime advisory set, and the transitive 48.0.9 line is patched
  for the same set. `wasmtime-wasi` remains absent from
  `Cargo.lock`, so the filesystem-preopen class remains capability-absent.
- Evidence (2026-11-20): `cargo deny check` exits 0 —
  `advisories ok, bans ok, licenses ok, sources ok` — with six
  `advisory-not-detected` warnings (the expected consequence of the narrower
  `unmaintained = "workspace"` scope plus one stale-ignore warning per
  retired path, not a failing advisory). `cargo audit` exits 0 with twelve
  allowed warnings (chrono-tz/-build unmaintained, heapless and rustix
  unsound; all transitive, none a vulnerability).
- Files kept in lockstep by this change: `Cargo.lock`, `deny.toml`
  (review line, YARA/LTS prose, `RUSTSEC-2026-0543` block, `[[bans.skip]]`
  `=36.0.21`), `.cargo/audit.toml` (mirrored ignore),
  `crates/synvoid-plugin-runtime/Cargo.toml`, the root
  `[dev-dependencies]` pin, this baseline (§1/§2 anchors, evidence
  commands, §16), and
  `tools/synvoid-repo-guards/tests/dependency_security.rs` (patched-line
  assertions moved to 36.0.21 / 48.0.9).
