#!/usr/bin/env bash
# Build the SYN-flood XDP program and refresh the checked-in bundle consumed by
# default `flood-ebpf` builds (see build.rs / assets/ebpf/).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUNDLE="${ROOT}/assets/ebpf/synvoid-flood.bpf"
BPF_LINKER="${BPF_LINKER:-bpf-linker}"

if ! command -v "${BPF_LINKER}" >/dev/null; then
  echo "error: ${BPF_LINKER} not found (install bpf-linker 0.13+; see ebpf-icmp/README.md)" >&2
  exit 1
fi

rustup component add rust-src --toolchain nightly >/dev/null 2>&1 || true

cd "${ROOT}/ebpf-flood"
RUSTC_BOOTSTRAP=1 cargo +nightly build --release --target bpfel-unknown-none -Z build-std=core

ARTIFACT="${ROOT}/target/bpfel-unknown-none/release/synvoid-flood"
if [[ ! -f "${ARTIFACT}" ]]; then
  ARTIFACT="${ROOT}/ebpf-flood/target/bpfel-unknown-none/release/synvoid-flood"
fi

install -D -m 0644 "${ARTIFACT}" "${BUNDLE}"

echo "Installed ${BUNDLE}"