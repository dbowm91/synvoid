# Phase 08: Standalone and Mesh Parity

Status: **PROPOSED** — not started.
Audit: resolved decision "either can work independently, or in a mesh"; no new
finding, but this phase proves the matrix.
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_operational_truthfulness_roadmap.md`.
Predecessor: Phase 03 (executor modes) and Phase 07 (controller + mesh
facade).
Depends on: Phases 03, 07.

## Why this phase exists

Both features must work in a standalone deployment and in a mesh deployment.
The baseline mixes the two:

- the root `mesh` feature enables `synvoid-honeypot/mesh`
  (`Cargo.toml:40`), which gates the honeypot's mesh publishing loop
  (`crates/synvoid-honeypot/src/runner.rs:422`);
- the YARA rule snapshot provider is mesh-only
  (`src/waf/yara_snapshot.rs`), while the upload validator's reload path is
  generic (`reload_yara_rules_if_needed`);
- the honeypot threat publisher lives in the mesh-only initializer
  (`src/worker/unified_server/init_mesh.rs:814`);
- the mesh feature also gates much of the worker startup
  (`init_mesh`, canonical snapshots, mesh policy), so a standalone build
  exercises a different composition than the default build.

Wiring the lanes and the controller without a parity proof can produce code
that only compiles with one feature set, tests that silently skip the other,
or a mesh failure that disables a local feature.

## Required matrix

| Dimension | Standalone | Mesh |
|---|---|---|
| YARA executor | `in_process` (default), `jail`, `cpu_offload` | same three; mesh rule snapshot reloads the selected executor |
| YARA rules source | configured dir / bundled | mesh snapshot when present; configured/bundled when absent |
| Honeypot control | admin controller | admin + mesh facade over the same `PortManager` |
| Honeypot ports/admission | `PortManager`, rate limiter, responders | same |
| Honeypot intel | local storage only | threat publisher (`announce_honeypot_indicator`) |
| Health | `upload.capabilities`, `honeypot.capabilities` | same, plus mesh fields where they exist |

## Required tests and gate steps

### Package-level feature matrix

Run the affected packages with and without the feature:

```bash
cargo test -p synvoid-honeypot --profile ci
cargo test -p synvoid-honeypot --features mesh --profile ci
cargo test -p synvoid-upload --profile ci
cargo test -p synvoid-upload --features mesh --profile ci
cargo test -p synvoid-http --profile ci
cargo test -p synvoid-http --features mesh --profile ci
cargo test -p synvoid-yara --profile ci
```

The root feature profiles already exist in the extended verification path
(`tools/xtask/src/verify.rs:390-406`): `--no-default-features` and
`--no-default-features --features mesh` (plus dns/icmp-filter combinations).
Extend the routine `verify_steps()` with the two honeypot/upload matrix steps
and count guards so a feature-gated test that compiles to zero cases fails the
gate.

### Behavioral parity tests

1. **Standalone YARA**: start the upload validator with `in_process`, no mesh
   snapshot; scan a PE header; assert a match; reload from the configured
   directory; assert the version changes.
2. **Mesh YARA**: with a fake `YaraRuleSnapshotProvider`, change the version
   and assert exactly one `load` reaches the selected executor; a `None`
   source retains the previous generation.
3. **Executor metadata parity**: for `in_process` and each available backend,
   scan the same fixture and assert equal `YaraMatchMetadata`
   (name/namespace/category/severity/description). Backends unavailable in the
   test environment are skipped explicitly, not silently.
4. **Standalone honeypot**: admin controller starts on exact ports; pause,
   resume, disable, enable; rate limiter rejects; responder bytes are sent;
   no mesh symbol is required.
5. **Mesh honeypot**: the mesh facade shares the `PortManager`; a pause via the
   facade is visible in the admin status; the threat publisher still runs; a
   mesh init failure does not prevent the local controller from starting.
6. **Health parity**: `/health` includes both capability blocks in both
   profiles; `realized` is false when the backend is absent, not omitted.

### Compile-only guards

- `cargo check -p synvoid-honeypot --no-default-features`
- `cargo check -p synvoid-honeypot --features mesh`
- `cargo check -p synvoid-upload --no-default-features`
- `cargo check -p synvoid-upload --features mesh`
- root `--no-default-features --features mesh` (already in the extended path)

If a test target is `#[cfg(feature = "mesh")]`, add a non-mesh counterpart or
an explicit `#[ignore = "mesh-only"]` with a reason and a count-guard
exception; do not let a suite silently run zero cases.

## Acceptance criteria

- Both profiles compile and the new suites pass in each.
- The YARA executor mode is independent of mesh; mesh only supplies the rule
  source.
- The honeypot controller starts, pauses, resumes, and stops in a standalone
  build; the mesh facade shares its `PortManager` in a mesh build.
- A mesh initialization failure does not disable the local honeypot or the
  local YARA scan path.
- No test target silently runs zero cases in either profile; guards enforce
  the counts.
- The closeout records the exact commands and results for both profiles.

## Out of scope

- A peer-to-peer honeypot control message (Phase 07 is local + intel).
- A multi-node mesh integration test beyond the existing mesh harness; the
  facade test is local. If a two-node control test is required, it needs a new
  mesh message and belongs to a separate campaign.
- Cross-compilation or Windows parity; Linux is the primary target.

## Risks

- Cargo feature unification can enable `mesh` transitively in a workspace test
  run even when the package is invoked without it. Use `-p` with explicit
  `--no-default-features`/`--features` and check the resolved features if a
  standalone test behaves unexpectedly.
- Duplicating every test across profiles increases runtime. Prefer one
  parameterized test target with a feature-gated branch over copy-paste.
- Mesh init failure paths are broad; the parity test must isolate the local
  controller from mesh startup so a mesh error cannot mask a local failure.
