fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads/");
    println!("cargo:rustc-env=BUILD_TIMESTAMP={}", build_timestamp());

    // Only compile protobuf when mesh feature is enabled (requires protoc).
    // Generates mesh.proto into the root crate's OUT_DIR. The synvoid-mesh
    // crate generates the same proto into its own OUT_DIR unconditionally
    // (see crates/synvoid-mesh/build.rs); duplication across OUT_DIRs is
    // intentional and not a build waste — a shared -sys crate would be needed
    // to deduplicate.
    if std::env::var("CARGO_FEATURE_MESH").is_ok() {
        let proto_files = &["src/mesh/proto/mesh.proto", "proto/control.proto"];
        let out_dir = std::env::var("OUT_DIR")?;

        tonic_prost_build::configure()
            .type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]")
            .out_dir(out_dir)
            .build_server(true)
            .compile_protos(proto_files, &["src/", "proto/"])?;

        println!("cargo:rerun-if-changed=src/mesh/proto/mesh.proto");
        println!("cargo:rerun-if-changed=proto/control.proto");
    }

    if std::env::var("CARGO_FEATURE_FLOOD_EBPF").is_ok() {
        install_flood_ebpf_bytecode()?;
    }

    Ok(())
}

/// Ship a loadable SYN-flood eBPF object for default `flood-ebpf` builds.
///
/// Prefer a fresh `aya-build` compile when the toolchain supports it; otherwise
/// copy the checked-in bundle so `include_bytes!(OUT_DIR/synvoid-flood)` always works.
fn install_flood_ebpf_bytecode() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::Path;

    const BUNDLED: &str = "assets/ebpf/synvoid-flood.bpf";
    println!("cargo:rerun-if-changed={BUNDLED}");
    println!("cargo:rerun-if-changed=ebpf-flood");

    let out_dir = std::env::var("OUT_DIR")?;
    let out_dir = Path::new(&out_dir);
    let dst = out_dir.join("synvoid-flood");

    let mut built = false;
    if !aya_build_skip() {
        use aya_build::{build_ebpf, Package, Toolchain};

        let result = build_ebpf(
            [Package {
                name: "synvoid-ebpf-flood",
                root_dir: "ebpf-flood",
                no_default_features: false,
                features: &[],
            }],
            Toolchain::Nightly,
        );
        if result.is_ok() && dst.exists() {
            built = true;
            maybe_refresh_bundled_bytecode(&dst, Path::new(BUNDLED))?;
        } else {
            eprintln!(
                "cargo:warning=synvoid eBPF flood build failed; using bundled bytecode at {BUNDLED}"
            );
        }
    }

    if !built {
        let bundled = Path::new(BUNDLED);
        if !bundled.exists() {
            return Err(format!(
                "missing bundled eBPF object at {BUNDLED}; run scripts/build-ebpf-flood.sh or set AYA_BUILD_SKIP=0 with a nightly BPF toolchain"
            )
            .into());
        }
        std::fs::copy(bundled, &dst)?;
    }

    Ok(())
}

fn aya_build_skip() -> bool {
    std::env::var("AYA_BUILD_SKIP")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// When a live BPF build succeeds, refresh the committed bundle if it drifted.
fn maybe_refresh_bundled_bytecode(
    built: &std::path::Path,
    bundled: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let built_bytes = std::fs::read(built)?;
    let bundled_bytes = bundled
        .exists()
        .then(|| std::fs::read(bundled))
        .transpose()?;
    if bundled_bytes.as_deref() != Some(built_bytes.as_slice()) {
        if let Some(parent) = bundled.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(built, bundled)?;
        println!(
            "cargo:warning=refreshed bundled eBPF object at {}",
            bundled.display()
        );
    }
    Ok(())
}

fn build_timestamp() -> String {
    let epoch = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .or_else(|| {
            std::process::Command::new("git")
                .args(["show", "-s", "--format=%ct", "HEAD"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .and_then(|output| String::from_utf8(output.stdout).ok())
                .and_then(|value| value.trim().parse::<i64>().ok())
        })
        .unwrap_or(0);

    chrono::DateTime::<chrono::Utc>::from_timestamp(epoch, 0)
        .map(|timestamp| timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "1970-01-01 00:00:00".to_string())
}
