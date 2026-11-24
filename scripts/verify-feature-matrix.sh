#!/usr/bin/env bash
set -euo pipefail

# Feature-matrix verification for the YARA/honeypot residual corrective.
#
# Runs the affected packages in both feature profiles the campaign touches:
# standalone and `mesh`. Fails on the first non-zero exit, so a local run
# matches the CI matrix instead of relying on the reader's memory.
#
# Why this is a script and not a `cargo xtask verify` step:
#   * `verify_steps()` pairs every feature suite with a `--list` count guard so
#     a suite that silently runs zero cases fails. A shell wrapper has no
#     `--list` output, so it cannot satisfy that invariant.
#   * It recompiles `synvoid-honeypot`, `synvoid-upload`, `synvoid-http`,
#     `synvoid-yara`, and the root package in two profiles; putting it in the
#     routine gate would multiply gate time for evidence the per-package
#     `verify_steps` entries already carry.
# It is deterministic (loopback-only, no network, no clock dependence) and is
# intended for local verification and the dedicated CI matrix job.

cd "$(dirname "$0")/.."

run() {
    echo ""
    echo "=== $* ==="
    "$@"
}

# Honeypot: the same runtime suite must pass with and without `mesh`.
run cargo test -p synvoid-honeypot --profile ci
run cargo test -p synvoid-honeypot --features mesh --profile ci

# Upload lane bounds and the auto-window/coverage policy.
run cargo test -p synvoid-upload --profile ci
run cargo test -p synvoid-upload --features mesh --profile ci

# Upload dispatch (the request-boundary disposition).
run cargo test -p synvoid-http --profile ci

# Executor contract and lane-bound parity.
run cargo test -p synvoid-yara --profile ci

# The root package must still compile in both minimal profiles; the honeypot
# composition lives here.
run cargo check -p synvoid --no-default-features --profile ci
run cargo check -p synvoid --no-default-features --features mesh --profile ci

echo ""
echo "=== Feature matrix passed ==="
