# Residual Phase 07: Dependency-Policy Unblock (wasmtime advisory)

Status: **IMPLEMENTED** (2026-11-20). `cargo deny check` and `cargo audit` are
green; the routine gate's `dependency-policy` step now passes. Two lock patches
(48.0.8 → 48.0.9 and 36.0.20 → 36.0.21) cleared four vulnerability advisories;
one new unmaintained notice (`chrono`, no patched release) is recorded with
metadata. See "Outcome" at the end of this plan.
Audit: residual **R7** (High, gate blocker).
Registered in: `plans/roadmap.md`.
Campaign: `plans/yara_honeypot_residual_corrective_roadmap.md`.
Predecessor: none; this can run first.
Depends on: nothing.

## The finding

`cargo xtask verify` stops at `dependency-policy` before any feature step:

```text
wasmtime 48.0.8
  └── yara-x 1.23.0
      └── synvoid-yara 0.1.0
          ├── synvoid 1.1.0
          ├── synvoid-jail-runtime 0.1.0
          └── ...
ID: RUSTSEC-2026-0573
Solution: Upgrade to >=48.0.9, <49.0.0 OR >=49.0.6, <50.0.0 OR >=50.0.2
```

The workspace also resolves wasmtime 36.0.20 for a different path; the
advisory targets 48.0.8. `deny.toml` has no ignore for this advisory, and the
correct fix is an update, not an exception.

A dry run confirms the minimal patch resolves:

```bash
cargo update -p wasmtime@48.0.8 --precise 48.0.9 --dry-run
# wasmtime 48.0.8 -> 48.0.9, pulley 48.0.8 -> 48.0.9,
# wasmtime-environ/internal-* 48.0.8 -> 48.0.9, cranelift 0.135.x -> 0.135.x
```

No package is added or removed. yara-x 1.24.0 (published) depends on wasmtime
**48.0.10**, so it is the fallback if the minimal patch is insufficient.

## Design

### A. Recommended: minimal lock update

1. Apply the lock update:

   ```bash
   cargo update -p wasmtime@48.0.8 --precise 48.0.9
   ```

   This updates only the 48.0.x wasmtime/cranelift/pulley family. Do not touch
   the 36.0.x LTS path unless `cargo deny` flags it.
2. Run `cargo deny check` and confirm RUSTSEC-2026-0573 is gone.
3. Run the consumers:
   - `cargo test -p synvoid-yara --profile ci`
   - `cargo test -p synvoid-jail-runtime --profile ci`
   - `cargo test -p synvoid-plugin-runtime --profile ci`
   - the root jail/plugin guards and `cargo build --profile ci --bin synvoid`
   - `cargo xtask verify` (now the dependency step should pass and the feature
     steps run).
4. Update `architecture/dependency_advisory_remediation.md` (and the baseline
   phase notes if they record the pin) with the new lock version, the advisory
   ID, and the evidence date. Do not add a `deny.toml` ignore.

### B. Fallback: bump yara-x

If 48.0.9 fails a wasmtime API/test (unlikely for a patch release), evaluate
yara-x `1.24.0`:

- it depends on wasmtime `48.0.10` (patched) and Rust 1.95 (toolchain is
  1.98.1);
- it may pull other dependency updates; run the same consumer suites plus the
  YARA engine/boundary tests;
- review the yara-x changelog for API/behavior changes before bumping; do not
  bump blindly to fix an advisory.

### C. Last resort: documented exception

Only if upstream has no usable patched release in the workspace's support
window:

- add a `deny.toml` ignore with the metadata required by
  `deny_ignore_metadata_guard` (dependency path, affected capability, whether
  wasmtime-wasi is resolved, exposure, Owner, Reviewed, Re-audit, Remove
  condition);
- do not use an ignore while a patch is available.

## Test plan

- `cargo update ... --dry-run` first; inspect the diff for unexpected package
  changes.
- `cargo deny check` (advisories, bans, licenses, sources).
- The four consumer suites above plus `cargo xtask verify` (or the exact steps
  if an unrelated failure remains).
- A wasmtime smoke test: the jail/plugin runtime tests exercise the engine;
  add no new test unless the patch changes behavior.
- Verify `Cargo.lock` has no duplicate 48.0.8 and the 36.0.x LTS path is
  unchanged.

## Acceptance criteria

- `cargo deny check` passes with no new ignore.
- `Cargo.lock` resolves a single 48.0.x wasmtime at ≥48.0.9 (or a patched
  49/50 line if chosen).
- YARA/jail/plugin suites and `cargo xtask verify` pass.
- The dependency remediation doc records the advisory, the new version, and
  the evidence.

## Risks

- A wasmtime patch can change trap/fuel/memory behavior. Run the jail and
  plugin runtime suites, not just `cargo check`.
- Cranelift/pulley versions move with wasmtime; keep them in lockstep as the
  dry run shows.
- The 36.0.x LTS path is separate; do not "upgrade" it into 48.x.
- If a test failure is unrelated to the patch, record it separately; do not
  mask it with a deny ignore.

## Out of scope

- Broad dependency modernization.
- Removing yara-x or replacing the engine.
- Publication/release qualification beyond the routine gate.

## Outcome (2026-11-20)

The advisory database in use on 2026-11-20 contained more than the plan
recorded: besides `RUSTSEC-2026-0573` (wasmtime 48.0.8), the direct 36.0.20 LTS
line was flagged for `RUSTSEC-2026-0566`, `-0569` and `-0571`, and newly
published `RUSTSEC-2026-0543` marks `chrono` unmaintained.

Landed:

1. `cargo update -p wasmtime@48.0.8 --precise 48.0.9` — YARA transitive line;
   pulley 48.0.x, `wasmtime-environ`, `wasmtime-internal-*` and cranelift
   0.135.x moved in lockstep. Clears `RUSTSEC-2026-0573`.
2. `cargo update -p wasmtime@36.0.20 --precise 36.0.21` — direct LTS line;
   pulley 36.0.x, the 36.x `wasmtime-internal-*` family and cranelift 0.123.x
   moved in lockstep. Clears `RUSTSEC-2026-0566` / `-0569` / `-0571`. This
   follows the plan's own rule ("do not touch the 36.0.x LTS path unless
   `cargo deny` flags it").
3. New documented exception `RUSTSEC-2026-0543` (`chrono 0.4.45`, unmaintained,
   all versions, no patched release). `cargo update -p chrono` cannot clear it,
   and `chrono` is a direct dependency of 15 workspace crates plus
   `openraft → display-more → chrono-tz`. Recorded with path, capability,
   wasmtime-wasi status, exposure, owner, Reviewed/Re-audit dates and a removal
   condition in `deny.toml`, mirrored in `.cargo/audit.toml`. This is the
   repo's existing unmaintained-notice policy; no version-patched advisory is
   ignored.
4. Guards and evidence moved with the pins: baseline anchors §1/§2 plus a new
   §16, `deny.toml` (`[[bans.skip]] = 36.0.21`, review prose),
   `.cargo/audit.toml`, the root `[dev-dependencies]` pin,
   `synvoid-plugin-runtime` and `synvoid-yara` manifest comments,
   `SECURITY.md`, `docs/RELEASE.md`, `docs/testing/verification-contract.md`,
   `architecture/dependency_advisory_remediation.md`, and
   `tools/synvoid-repo-guards/tests/dependency_security.rs` (patched-line
   assertions moved to 36.0.21 / 48.0.9).

Verification:

- `cargo deny check` → exit 0, `advisories ok, bans ok, licenses ok, sources ok`
  (6 `advisory-not-detected` warnings from the narrow `unmaintained =
  "workspace"` scope).
- `cargo audit` → exit 0, 12 allowed warnings (transitive unmaintained/unsound
  notices; no vulnerability).
- `cargo test -p synvoid-repo-guards --test dependency_security` → 31 passed.
- `cargo test -p synvoid-yara` → 57 + 8; `synvoid-jail-runtime` → 4 + 3;
  `synvoid-plugin-runtime` → 351 + 7 + 6 (unchanged, so the patch is
  behavior-preserving for the engine tests).
- `cargo build -p synvoid --profile ci --bin synvoid` → clean (4m34s).

Not needed: the yara-x 1.24.0 fallback. The minimal lock patch was sufficient,
so the fallback stays unused.
