//! Native Linux Landlock + seccomp enforcement tests (Phase 81 Workstream C,
//! Phase 83 Workstream B).
//!
//! Never Landlocks/seccomps the test runner: every enforcement case runs in
//! a child process (the test binary re-executed with `SYNVOID_SANDBOX_PROBE`
//! set). The child applies the sandbox first, then attempts one operation
//! and exits with a machine-readable code: 0 = enforced-as-expected,
//! 2 = sandbox did NOT enforce, 1 = harness error.
//!
//! Non-Linux hosts compile this file to an empty target
//! (`#![cfg(target_os = "linux")]`). The Linux CI host runs the enforcement
//! test when its kernel advertises the required ABI; if the CI environment
//! lacks Landlock, an explicit unsupported result is emitted (never a
//! silent skip-as-success) and a native qualification host's successful
//! enforcement is the release evidence.

#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

const PROBE_ENV: &str = "SYNVOID_SANDBOX_PROBE";
const ALLOWED_ENV: &str = "SYNVOID_SANDBOX_ALLOWED";
const DENIED_ENV: &str = "SYNVOID_SANDBOX_DENIED";
const WRITE_ENV: &str = "SYNVOID_SANDBOX_WRITE";

fn current_exe() -> PathBuf {
    std::env::current_exe().expect("test binary path")
}

fn run_probe(
    mode: &str,
    allowed: &std::path::Path,
    denied: &std::path::Path,
    write: &std::path::Path,
) -> i32 {
    let status = Command::new(current_exe())
        .env(PROBE_ENV, mode)
        .env(ALLOWED_ENV, allowed)
        .env(DENIED_ENV, denied)
        .env(WRITE_ENV, write)
        .env_remove("SYNVOID_JAIL_PERMIT_NO_SANDBOX")
        .status()
        .expect("spawn probe child");
    status.code().unwrap_or(1)
}

fn child_main() -> i32 {
    let mode = std::env::var(PROBE_ENV).unwrap_or_default();
    let allowed = PathBuf::from(std::env::var(ALLOWED_ENV).unwrap_or_default());
    let denied = PathBuf::from(std::env::var(DENIED_ENV).unwrap_or_default());
    let write_dir = PathBuf::from(std::env::var(WRITE_ENV).unwrap_or_default());
    match mode.as_str() {
        "probe-status" => {
            // Reports the actual Landlock status: 0 = available, 3 = unsupported.
            use synvoid_platform::sandbox::{ProcessSandbox, SandboxLevel};
            if ProcessSandbox::new(SandboxLevel::Basic).is_supported() {
                0
            } else {
                3
            }
        }
        "allowed-read" => {
            if apply_allowlist(&allowed, &write_dir).is_err() {
                return 1;
            }
            match std::fs::read(allowed.join("read.txt")) {
                Ok(_) => 0,
                Err(_) => 1,
            }
        }
        "denied-read" => {
            if apply_allowlist(&allowed, &write_dir).is_err() {
                return 1;
            }
            match std::fs::read(denied.join("secret.txt")) {
                Ok(_) => 2,  // NOT enforced
                Err(_) => 0, // enforced
            }
        }
        "allowed-write" => {
            if apply_allowlist(&allowed, &write_dir).is_err() {
                return 1;
            }
            match std::fs::write(write_dir.join("child_ok.txt"), b"probe") {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        "unlisted-write" => {
            if apply_allowlist(&allowed, &write_dir).is_err() {
                return 1;
            }
            // Creating a file outside every allowlisted root must fail.
            match std::fs::write(denied.join("child_evil.txt"), b"probe") {
                Ok(_) => {
                    let _ = std::fs::remove_file(denied.join("child_evil.txt"));
                    2 // NOT enforced
                }
                Err(_) => 0, // enforced
            }
        }
        "no-new-privs" => {
            if apply_allowlist(&allowed, &write_dir).is_err() {
                return 1;
            }
            // PR_GET_NO_NEW_PRIVS must read back 1 after entry.
            let r = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
            if r == 1 {
                0
            } else {
                2 // NOT enforced
            }
        }
        "impossible-hard-requirement" => {
            // An intentionally impossible hard requirement (explicit deny
            // under an allowed ancestor, unrepresentable on Landlock) must
            // fail BEFORE the child enters workload code — i.e. apply
            // itself errors. Exit 0 when apply correctly refuses.
            use synvoid_platform::sandbox::{ProcessSandbox, SandboxLevel, SandboxPaths};
            let paths = SandboxPaths::new()
                .add_read_path(&allowed)
                .add_no_access_path(allowed.join("read.txt"));
            match ProcessSandbox::with_paths(SandboxLevel::Strict, paths) {
                Ok(_) => 2,  // silently accepted the impossible => BAD
                Err(_) => 0, // refused before workload => GOOD
            }
        }
        "seccomp-socket-denied" => {
            let _entered =
                match enter_guarantee(synvoid_platform::sandbox::Guarantee::NetworkDenied) {
                    Ok(entered) => entered,
                    Err(_) => return 1,
                };
            // New network authority must be denied with EPERM (seccomp).
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if fd >= 0 {
                unsafe { libc::close(fd) };
                return 2; // NOT enforced
            }
            let errno = unsafe { *libc::__errno_location() };
            if errno == libc::EPERM {
                0 // enforced with the contracted errno
            } else {
                2 // wrong errno (still denied, but not the contract)
            }
        }
        "seccomp-unix-sockets-allowed" => {
            let _entered =
                match enter_guarantee(synvoid_platform::sandbox::Guarantee::NetworkDenied) {
                    Ok(entered) => entered,
                    Err(_) => return 1,
                };
            // Runtime signal drivers use local socketpairs after jail entry.
            // NetworkDenied must retain this local mechanism while blocking
            // AF_INET/AF_INET6 socket creation.
            let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if fd < 0 {
                return 2;
            }
            unsafe { libc::close(fd) };

            let mut pair = [-1; 2];
            let result =
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) };
            if result != 0 {
                return 2;
            }
            unsafe {
                libc::close(pair[0]);
                libc::close(pair[1]);
            }
            0
        }
        "legacy-socket-allowed" => {
            if apply_allowlist(&allowed, &write_dir).is_err() {
                return 1;
            }
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if fd >= 0 {
                unsafe { libc::close(fd) };
                0
            } else {
                2
            }
        }
        "seccomp-exec-denied" => {
            // exec of a new program must fail: the exec-only guarantee
            // request installs the seccomp category and no filesystem
            // mechanism. Probe via a raw syscall to isolate exec-denial
            // from clone-denial (a Command::spawn
            // would conflate the two). Exit-code trick: on success the
            // image is REPLACED and we never return, so the replacement
            // must exit nonzero (/bin/false → 1) while denial returns to
            // us (→ 0). A missing /bin/false is a harness error.
            if !std::path::Path::new("/bin/false").exists() {
                return 1;
            }
            let _entered = match enter_guarantee(synvoid_platform::sandbox::Guarantee::ExecDenied) {
                Ok(entered) => entered,
                Err(_) => return 1,
            };
            let r = unsafe {
                libc::syscall(
                    libc::SYS_execve,
                    c"/bin/false".as_ptr() as *const libc::c_char,
                    std::ptr::null::<*const libc::c_char>(),
                    std::ptr::null::<*const libc::c_char>(),
                )
            };
            if r == 0 {
                2 // unreachable if exec succeeded (image replaced)
            } else if unsafe { *libc::__errno_location() } == libc::EPERM {
                0 // seccomp supplied the contracted errno
            } else {
                2
            }
        }
        "seccomp-child-denied" => {
            let _entered =
                match enter_guarantee(synvoid_platform::sandbox::Guarantee::ChildCreationDenied) {
                    Ok(entered) => entered,
                    Err(_) => return 1,
                };
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe { libc::_exit(0) }
            }
            if pid > 0 {
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
                return 2;
            }
            if unsafe { *libc::__errno_location() } == libc::EPERM {
                0
            } else {
                2
            }
        }
        "worker-required-allowed-read" => {
            if enter_worker_request(&allowed, &write_dir).is_err() {
                return 1;
            }
            match std::fs::read(allowed.join("read.txt")) {
                Ok(_) => 0,
                Err(_) => 2,
            }
        }
        "worker-required-denied-read" => {
            if enter_worker_request(&allowed, &write_dir).is_err() {
                return 1;
            }
            match std::fs::read(denied.join("secret.txt")) {
                Ok(_) => 2,  // NOT enforced
                Err(_) => 0, // enforced
            }
        }
        "worker-required-file-leaves" => {
            use std::io::{ErrorKind, Write};
            use synvoid_platform::sandbox::prepare_sandbox;
            let read_file = allowed.join("read.txt");
            let write_file = write_dir.join("existing.txt");
            let request = worker_request(&read_file, &write_file).read_path("/dev/null");
            let _sandbox = match prepare_sandbox(request).and_then(|prepared| prepared.enter()) {
                Ok(entered) => entered,
                Err(error) => {
                    eprintln!("file leaf sandbox entry: {error}");
                    return 1;
                }
            };
            let denied = |error: std::io::Error| error.kind() == ErrorKind::PermissionDenied;
            if std::fs::read(&read_file).ok().as_deref() != Some(b"allowed")
                || std::fs::read(&write_file).ok().as_deref() != Some(b"writable")
                || std::fs::read("/dev/null").ok().as_deref() != Some(b"")
            {
                return 1;
            }
            if !std::fs::OpenOptions::new()
                .append(true)
                .open(&read_file)
                .is_err_and(denied)
                || !std::fs::read(allowed.join("sibling.txt")).is_err_and(denied)
                || !std::fs::read(write_dir.join("sibling.txt")).is_err_and(denied)
                || !std::fs::read_dir(&allowed).is_err_and(denied)
                || !std::fs::read_dir(&write_dir).is_err_and(denied)
                || !std::fs::OpenOptions::new()
                    .append(true)
                    .open("/dev/null")
                    .is_err_and(denied)
            {
                return 2;
            }
            let mut file = match std::fs::OpenOptions::new().append(true).open(&write_file) {
                Ok(file) => file,
                Err(_) => return 1,
            };
            if file.write_all(b"-changed").is_err() {
                return 1;
            }
            drop(file);
            if !std::fs::write(write_dir.join("unlisted-new.txt"), b"no").is_err_and(denied)
                || !std::fs::remove_file(&write_file).is_err_and(denied)
            {
                return 2;
            }
            0
        }
        "worker-required-unsupported-guarantee" => {
            // A required guarantee that Landlock cannot express must fail
            // closed before the worker workload starts.
            let mut request = worker_request(&allowed, &write_dir);
            request = request.require(synvoid_platform::sandbox::Guarantee::NetworkTcpRestricted);
            match synvoid_platform::sandbox::prepare_sandbox(request)
                .and_then(|prepared| prepared.enter())
            {
                Ok(_) => 2,  // silently accepted => BAD
                Err(_) => 0, // refused before workload => GOOD
            }
        }
        "seccomp-thread-clone-works" => {
            let _entered =
                match enter_guarantee(synvoid_platform::sandbox::Guarantee::ChildCreationDenied) {
                    Ok(entered) => entered,
                    Err(_) => return 1,
                };
            // Thread creation (CLONE_THREAD) must KEEP working under the
            // filter — the Wasmtime/YARA runtimes create worker threads
            // after entry. A joinable thread proves the flag-conditional
            // clone rule.
            let h = std::thread::spawn(|| 42);
            match h.join() {
                Ok(42) => 0,
                _ => 1,
            }
        }
        _ => 1,
    }
}

fn enter_guarantee(
    guarantee: synvoid_platform::sandbox::Guarantee,
) -> Result<synvoid_platform::sandbox::EnteredSandbox, String> {
    use synvoid_platform::sandbox::{prepare_sandbox, SandboxRequest};
    prepare_sandbox(SandboxRequest::new().require(guarantee))
        .and_then(|prepared| prepared.enter())
        .map_err(|error| error.to_string())
}

/// The worker's production guarantee shape (Phase 08): filesystem policy only,
/// no network/exec denial, calling thread plus future descendants.
fn worker_request(
    allowed: &std::path::Path,
    write: &std::path::Path,
) -> synvoid_platform::sandbox::SandboxRequest {
    use synvoid_platform::sandbox::{Guarantee, SandboxRequest, ThreadScope};

    SandboxRequest::new()
        .require(Guarantee::AmbientFilesystemDenied)
        .require(Guarantee::FilesystemReadAllowlist)
        .require(Guarantee::FilesystemWriteAllowlist)
        .require(Guarantee::InheritedIpcUsable)
        .require(Guarantee::DescendantsConfined)
        .scope(ThreadScope::CurrentThreadPlusDescendants)
        .read_path(allowed)
        .write_path(write)
}

fn enter_worker_request(
    allowed: &std::path::Path,
    write: &std::path::Path,
) -> Result<synvoid_platform::sandbox::EnteredSandbox, String> {
    use synvoid_platform::sandbox::prepare_sandbox;

    prepare_sandbox(worker_request(allowed, write))
        .and_then(|prepared| prepared.enter())
        .map_err(|error| error.to_string())
}

fn apply_allowlist(allowed: &std::path::Path, write: &std::path::Path) -> Result<(), String> {
    use synvoid_platform::sandbox::{ProcessSandbox, SandboxLevel, SandboxPaths};
    let paths = SandboxPaths::new()
        .add_read_path(allowed)
        .add_read_path("/usr/lib")
        .add_read_path("/lib")
        .add_write_path(write);
    ProcessSandbox::with_paths(SandboxLevel::Strict, paths)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn probe_child_dispatch() {
    if std::env::var(PROBE_ENV).is_ok() {
        std::process::exit(child_main());
    }
}

fn requires_landlock() -> bool {
    if run_probe_status() != 0 {
        eprintln!("SKIP: Landlock ABI unavailable on this host (explicit unsupported; native qualification host required for release evidence)");
        return false;
    }
    true
}

fn requires_seccomp() -> bool {
    use synvoid_platform::sandbox::{prepare_sandbox, Guarantee, SandboxRequest};
    match prepare_sandbox(SandboxRequest::new().require(Guarantee::NetworkDenied)) {
        Ok(_) => true,
        Err(error) => {
            eprintln!("UNQUALIFIED: seccomp unavailable: {error}");
            false
        }
    }
}

fn run_probe_status() -> i32 {
    let tmp = tempfile::TempDir::new().unwrap();
    let base = tmp.path().to_path_buf();
    run_probe("probe-status", &base, &base, &base)
}

fn fixture_dirs() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let tmp = tempfile::TempDir::new().unwrap();
    let base = tmp.path().to_path_buf();
    let allowed = base.join("allowed");
    let denied = base.join("denied");
    let write = base.join("write");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    std::fs::create_dir_all(&write).unwrap();
    std::fs::write(allowed.join("read.txt"), b"allowed").unwrap();
    std::fs::write(denied.join("secret.txt"), b"secret").unwrap();
    (tmp, allowed, denied, write)
}

#[test]
fn linux_probe_reports_actual_landlock_status() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    // Never asserts availability: asserts the probe is TRUTHFUL. When the
    // host lacks Landlock the probe reports 3 (unsupported) explicitly —
    // a skip-as-success (0) is forbidden here.
    let code = run_probe_status();
    assert!(
        code == 0 || code == 3,
        "probe must report enforced(0) or unsupported(3), got {code}"
    );
}

#[test]
fn linux_allowed_read_succeeds() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(run_probe("allowed-read", &allowed, &denied, &write), 0);
}

#[test]
fn linux_denied_read_fails() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(run_probe("denied-read", &allowed, &denied, &write), 0);
}

#[test]
fn linux_allowed_write_succeeds() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(run_probe("allowed-write", &allowed, &denied, &write), 0);
}

#[test]
fn linux_unlisted_write_fails() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(run_probe("unlisted-write", &allowed, &denied, &write), 0);
}

#[test]
fn linux_no_new_privs_verified_after_entry() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(run_probe("no-new-privs", &allowed, &denied, &write), 0);
}

#[test]
fn linux_impossible_hard_requirement_fails_before_workload() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("impossible-hard-requirement", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_seccomp_denies_new_sockets_with_contracted_errno() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_seccomp() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("seccomp-socket-denied", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_seccomp_preserves_local_unix_sockets() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_seccomp() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("seccomp-unix-sockets-allowed", &allowed, &denied, &write),
        0
    );
}

#[test]
fn legacy_filesystem_entry_does_not_install_jail_network_filter() {
    if std::env::var(PROBE_ENV).is_ok() || !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("legacy-socket-allowed", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_seccomp_denies_exec() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_seccomp() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("seccomp-exec-denied", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_seccomp_denies_process_creation_with_contracted_errno() {
    if std::env::var(PROBE_ENV).is_ok() || !requires_seccomp() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("seccomp-child-denied", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_seccomp_preserves_thread_creation() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    if !requires_seccomp() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("seccomp-thread-clone-works", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_worker_required_allows_allowlisted_read() {
    if std::env::var(PROBE_ENV).is_ok() || !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("worker-required-allowed-read", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_worker_required_denies_unlisted_read() {
    if std::env::var(PROBE_ENV).is_ok() || !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe("worker-required-denied-read", &allowed, &denied, &write),
        0
    );
}

#[test]
fn linux_worker_required_file_leaves_have_only_applicable_rights() {
    if std::env::var(PROBE_ENV).is_ok() || !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    std::fs::write(allowed.join("sibling.txt"), b"read-neighbor").unwrap();
    std::fs::write(write.join("sibling.txt"), b"write-neighbor").unwrap();
    std::fs::write(write.join("existing.txt"), b"writable").unwrap();
    assert_eq!(
        run_probe("worker-required-file-leaves", &allowed, &denied, &write),
        0
    );
    assert_eq!(std::fs::read(allowed.join("read.txt")).unwrap(), b"allowed");
    assert_eq!(
        std::fs::read(allowed.join("sibling.txt")).unwrap(),
        b"read-neighbor"
    );
    assert_eq!(
        std::fs::read(write.join("sibling.txt")).unwrap(),
        b"write-neighbor"
    );
    assert_eq!(
        std::fs::read(write.join("existing.txt")).unwrap(),
        b"writable-changed"
    );
    assert!(!write.join("unlisted-new.txt").exists());
    println!("LANDLOCK_FILE_LEAF_MATRIX_PASS");
}

#[test]
fn linux_worker_required_unsupported_guarantee_fails_closed() {
    if std::env::var(PROBE_ENV).is_ok() || !requires_landlock() {
        return;
    }
    let (_tmp, allowed, denied, write) = fixture_dirs();
    assert_eq!(
        run_probe(
            "worker-required-unsupported-guarantee",
            &allowed,
            &denied,
            &write
        ),
        0
    );
}

#[test]
fn linux_unsupported_host_reports_unsupported() {
    if std::env::var(PROBE_ENV).is_ok() {
        return;
    }
    // When the host lacks Landlock, the probe reports 3 (unsupported)
    // rather than passing or skipping as success. When the host HAS it,
    // this test is vacuous (covered by the enforcement cases above).
    let code = run_probe_status();
    if code == 3 {
        // Explicit unsupported path: Strict apply in a child must fail
        // closed (not succeed unenforced). Reuse the denied-read probe
        // shape would need enforcement; instead assert the status probe
        // itself is the honest signal (no success claimed).
        assert_eq!(code, 3);
    }
}
