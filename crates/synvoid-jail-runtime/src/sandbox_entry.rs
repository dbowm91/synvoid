//! Child-side jail startup captures parent-created stdio pipes, applies the
//! required sandbox once, then enters the framed request loop. The entered
//! guard stays live through serving; setup failures fail closed.
//!
//! Unsupported strict backends fail closed in production. The explicit
//! `SYNVOID_JAIL_PERMIT_NO_SANDBOX=1` escape hatch is test-only. See
//! `architecture/sandbox_jail_protocol.md` for the platform contract.

use std::io::{Read, Write};

use synvoid_jail_protocol::{serve_jail_connection, JailHandler, JailKind, ServeOutcome};
use synvoid_platform::{jail_guarantee_request, prepare_sandbox, EnteredSandbox};

/// Test-only escape hatch permitting jail execution without OS sandbox
/// enforcement (hermetic tests on platforms without a strict backend).
/// Production spawn paths must never set this.
pub const JAIL_PERMIT_NO_SANDBOX_ENV: &str = "SYNVOID_JAIL_PERMIT_NO_SANDBOX";

/// Crate version of the jail runtime (packaging identity, not wire compat).
/// Wire compatibility is governed by `synvoid_jail_protocol::JAIL_PROTOCOL_VERSION`.
pub const JAIL_RUNTIME_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Minimal stderr logging for jail children: stdout is the framed IPC
/// channel and must never carry logs.
pub fn init_jail_logging_stderr() {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

#[cfg(feature = "wasm")]
pub fn run_wasm_jail_main() -> ! {
    init_jail_logging_stderr();
    tracing::info!("Starting WASM plugin execution jail");
    std::process::exit(run_jail_main(JailKind::Wasm));
}

#[cfg(feature = "yara")]
pub fn run_yara_jail_main() -> ! {
    init_jail_logging_stderr();
    tracing::info!("Starting YARA rule evaluation jail");
    std::process::exit(run_jail_main(JailKind::Yara));
}

/// Exit codes: 0 = orderly shutdown or parent EOF (nothing left to serve),
/// 1 = fail-closed error (sandbox failure, protocol fatal, service setup).
fn run_jail_main(kind: JailKind) -> i32 {
    // Capture inherited stdio handles BEFORE sandboxing: the transport already
    // exists (parent-created pipes), so restriction order cannot break IPC.
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    // Keep the sandbox guard alive through serving: some backends tie
    // enforcement to its lifetime. `None` is reserved for the test-only
    // escape hatch; setup errors return before the request loop.
    let _sandbox_guard = match apply_jail_sandbox(kind) {
        Ok(guard) => guard,
        Err(code) => return code,
    };

    match kind {
        #[cfg(feature = "wasm")]
        JailKind::Wasm => {
            let mut service = crate::WasmJailService::new();
            serve(kind, &mut reader, &mut writer, &mut service)
        }
        #[cfg(not(feature = "wasm"))]
        JailKind::Wasm => {
            tracing::error!(
                "WASM jail requested but this binary was built without the `wasm` feature"
            );
            1
        }
        #[cfg(feature = "yara")]
        JailKind::Yara => match crate::YaraJailService::new() {
            Ok(mut service) => serve(kind, &mut reader, &mut writer, &mut service),
            Err(e) => {
                tracing::error!("Failed to initialize YARA jail service: {}", e);
                1
            }
        },
        #[cfg(not(feature = "yara"))]
        JailKind::Yara => {
            tracing::error!(
                "YARA jail requested but this binary was built without the `yara` feature"
            );
            1
        }
    }
}

fn serve(
    kind: JailKind,
    reader: &mut impl Read,
    writer: &mut impl Write,
    service: &mut impl JailHandler,
) -> i32 {
    match serve_jail_connection(kind, reader, writer, service) {
        ServeOutcome::CleanShutdown | ServeOutcome::ConnectionClosed => 0,
        ServeOutcome::ProtocolFatal => 1,
    }
}

/// Applies the required jail isolation and returns its live guard. A failed
/// installation cannot reach the request loop; only the explicit test hatch
/// permits an unenforced path.
fn apply_jail_sandbox(kind: JailKind) -> Result<Option<EnteredSandbox>, i32> {
    // Audit inherited descriptors: stdio is required for IPC/logging, but
    // unrelated listener, admin, mesh, config, plugin, or secret handles are not.
    #[cfg(unix)]
    {
        let unexpected = synvoid_platform::sandbox::audit_inherited_fds();
        if !unexpected.is_empty() {
            tracing::warn!(
                "Jail inherited {} unexpected fd(s) at entry (expected only 0/1/2 stdio): {:?}",
                unexpected.len(),
                unexpected,
            );
        }
    }
    // Only the dynamic loader's system libraries are readable; modules and
    // rules arrive over IPC. The guarantee request also denies network, child
    // creation, and exec. Enter the sandbox exactly once: a second transition
    // can change or invalidate platform enforcement.
    let request = jail_guarantee_request()
        .read_path("/usr/lib")
        .read_path("/lib");

    let prepared = prepare_sandbox(request).map_err(|e| {
        tracing::error!(
            "Failed to prepare {:?} jail sandbox, failing closed: {}",
            kind,
            e
        );
        1
    })?;
    match prepared.enter() {
        Ok(guard) => {
            tracing::info!(
                "Jail sandbox applied (kind: {}, backend: {}, abi: {}, scope: {:?}, runtime: {})",
                kind.as_str(),
                guard.report().backend,
                guard.report().abi,
                guard.report().scope,
                JAIL_RUNTIME_VERSION,
            );
            Ok(Some(guard))
        }
        Err(e) => {
            if std::env::var(JAIL_PERMIT_NO_SANDBOX_ENV).as_deref() == Ok("1") {
                tracing::warn!(
                    "JAIL SANDBOX BYPASSED via {} (test-only; refusing this in production): {}",
                    JAIL_PERMIT_NO_SANDBOX_ENV,
                    e
                );
                // Test-only hermetic path: explicit None (no enforcement
                // witness). Production spawn paths never set the hatch
                // (pinned by tests/jail_isolation_guard.rs). The Option
                // return keeps retention discipline structural: serve runs
                // only with Some(retained) or explicit None(hatch).
                tracing::warn!("Proceeding without OS sandbox (test-only hatch)");
                return Ok(None);
            }
            tracing::error!(
                "Failed to initialize {:?} jail sandbox, failing closed: {}",
                kind,
                e
            );
            Err(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synvoid_platform::{ProcessSandbox, SandboxLevel, SandboxPaths};

    /// A failed sandbox installation must never reach the request loop.
    /// `Err` carries no guard, so the caller cannot serve without enforcement.
    #[test]
    fn jail_sandbox_failure_never_enters_serve_loop() {
        // Simulate an unenforcing backend: Strict must fail closed.
        let res = ProcessSandbox::with_paths(
            SandboxLevel::Strict,
            SandboxPaths::new().add_read_path("/usr/lib"),
        );
        // On hosts with a real enforcing Strict backend (Linux Landlock,
        // macOS Seatbelt w/ feature+runtime, OpenBSD pledge) this succeeds
        // in-process — which would sandbox the test runner. Guard against
        // that: only assert fail-closed when no enforcing backend exists.
        let probe = ProcessSandbox::new(SandboxLevel::Strict);
        if probe.capabilities().can_enforce_strict() && probe.is_supported() {
            return;
        }
        assert!(
            res.is_err(),
            "Strict without an enforcing backend must fail closed (no guard, no serve loop)"
        );
        // There is no guard value on the error path by construction:
        // `apply_jail_sandbox` returns `Result<Option<EnteredSandbox>, i32>`,
        // so `run_jail_main` cannot enter `serve` without handling the
        // guard (Some(retained) / None(hatch-explicit) / Err(fail-closed)).
    }

    /// The jail request requires filesystem confinement, inherited IPC,
    /// confined descendants, and denial of network, child creation, and exec.
    #[test]
    fn jail_guarantee_request_is_minimal_and_valid() {
        let req = jail_guarantee_request()
            .read_path("/usr/lib")
            .read_path("/lib");
        req.validate().expect("jail request must validate");
        assert!(req
            .required
            .contains(&synvoid_platform::Guarantee::AmbientFilesystemDenied));
        assert!(req
            .required
            .contains(&synvoid_platform::Guarantee::FilesystemReadAllowlist));
        assert!(req
            .required
            .contains(&synvoid_platform::Guarantee::InheritedIpcUsable));
        assert!(req
            .required
            .contains(&synvoid_platform::Guarantee::DescendantsConfined));
        // These guarantees are required explicitly; backends must satisfy
        // them or fail closed.
        assert!(req
            .required
            .contains(&synvoid_platform::Guarantee::NetworkDenied));
        assert!(req
            .required
            .contains(&synvoid_platform::Guarantee::ChildCreationDenied));
        assert!(req
            .required
            .contains(&synvoid_platform::Guarantee::ExecDenied));
    }

    /// Production jail startup must enter the sandbox exactly once. A legacy
    /// strict-mode probe could create a second irreversible transition.
    #[test]
    fn jail_entry_has_single_irreversible_transition() {
        let source = include_str!("sandbox_entry.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("production section");
        // Strip doc/line comments: mentions in prose must not trip the
        // guard; only executable calls matter.
        let code: String = production
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("//")
                    || t.starts_with("//!")
                    || t.starts_with("///")
                    || t.starts_with('*'))
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code.contains("with_paths"),
            "production jail entry must not call ProcessSandbox::with_paths (single guarantee entry only)"
        );
        assert!(
            !code.contains("SandboxLevel::Strict"),
            "production jail entry must not reference legacy Strict entry"
        );
        assert!(
            production.contains("prepare_sandbox(request)"),
            "production jail entry must prepare the guarantee request"
        );
        assert!(
            production.contains("prepared.enter()"),
            "production jail entry must enter exactly via PreparedSandbox::enter()"
        );
        assert_eq!(
            production.matches("prepared.enter()").count(),
            1,
            "exactly one irreversible enter transition per jail startup"
        );
    }
}
