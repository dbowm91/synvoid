//! Guard source-version cache identity and removal of worker disk writers.

use synvoid_repo_guards::{prepare_for_scanning, strip_comments, workspace_root, Violations};

const MINIFIER_SOURCE: &str = "crates/synvoid-static-files/src/minifier.rs";
const WORKER_SOURCES: &[&str] = &["src/worker/response_builder.rs", "src/worker/mod.rs"];

fn brace_body(source: &str, start: usize) -> Option<&str> {
    let opening = source[start..].find('{')? + start;
    let mut depth = 0usize;
    for (offset, byte) in source[opening..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&source[opening + 1..opening + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn cache_key_literals(source: &str) -> Result<Vec<&str>, String> {
    let mut literals = Vec::new();
    let mut cursor = 0usize;
    while let Some(relative) = source[cursor..].find("CacheKey {") {
        let start = cursor + relative;
        let prefix = source[..start].trim_end();
        if prefix.ends_with("struct") {
            cursor = start + "CacheKey {".len();
            continue;
        }
        let body = brace_body(source, start)
            .ok_or_else(|| "CacheKey literal is not brace-balanced".to_string())?;
        literals.push(body);
        cursor = start + "CacheKey {".len();
    }
    Ok(literals)
}

fn check_cache_key_identity(
    definition_source: &str,
    worker_sources: &[&str],
) -> Result<(), String> {
    let definition = strip_comments(definition_source);
    let type_start = definition
        .find("pub struct CacheKey {")
        .ok_or_else(|| "minifier CacheKey definition not found".to_string())?;
    let type_body = brace_body(&definition, type_start)
        .ok_or_else(|| "CacheKey definition is not brace-balanced".to_string())?;
    if !type_body.contains("source_version: u64") && !type_body.contains("source_version:u64") {
        return Err("CacheKey is missing its source_version field".to_string());
    }

    let mut literal_count = 0usize;
    let mut worker_compact = String::new();
    for source in worker_sources {
        let prepared = prepare_for_scanning(&strip_comments(source));
        let literals = cache_key_literals(&prepared)?;
        for literal in literals {
            literal_count += 1;
            if !literal.contains("source_version:") && !literal.contains("source_version,") {
                return Err("CacheKey literal is missing source_version".to_string());
            }
        }
        let compact: String = prepared.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("fnwrite_to_disk(") || compact.contains("fnwrite_compressed_to_disk(") {
            return Err("worker disk-cache writer helper has been reintroduced".to_string());
        }
        if compact.contains("locations.first(") {
            return Err("worker source root must not fall back to locations.first()".to_string());
        }
        worker_compact.push_str(&compact);
    }
    if !worker_compact.contains("locations.get(location_identity)") {
        return Err("worker source root is not resolved by location_identity".to_string());
    }
    if !worker_compact.contains("resolve_location_root(")
        || !worker_compact.contains("task.location_identity")
    {
        return Err(
            "compression task source root is not resolved by its location_identity".to_string(),
        );
    }
    if literal_count == 0 {
        return Err("no worker CacheKey literals found to inspect".to_string());
    }
    // The CacheKey field is shared by these workspace constructors; Rust's
    // type-checker rejects any additional workspace literal that omits it.
    Ok(())
}

#[test]
fn cache_key_has_source_version_and_worker_writes_stay_in_memory() {
    let root = workspace_root();
    let definition =
        std::fs::read_to_string(root.join(MINIFIER_SOURCE)).expect("read minifier source");
    let workers: Vec<String> = WORKER_SOURCES
        .iter()
        .map(|path| std::fs::read_to_string(root.join(path)).expect("read worker source"))
        .collect();
    let refs: Vec<&str> = workers.iter().map(String::as_str).collect();
    let mut violations = Violations::new();
    if let Err(error) = check_cache_key_identity(&definition, &refs) {
        violations.push(error);
    }
    violations.assert_ok("minifier cache-key source identity");
}

#[test]
fn synthetic_cache_key_without_source_version_is_rejected() {
    let definition =
        r#"pub struct CacheKey { site_id: Arc<str>, path: Arc<str>, encoding: Encoding }"#;
    let worker = r#"let key = CacheKey { site_id: site, path, encoding: Encoding::None };"#;
    let error = check_cache_key_identity(definition, &[worker])
        .expect_err("missing source version must fail");
    assert!(
        error.contains("missing its source_version field"),
        "unexpected diagnostic: {error}"
    );
}

#[test]
fn synthetic_reintroduced_disk_writer_is_rejected() {
    let definition = r#"pub struct CacheKey { site_id: Arc<str>, path: Arc<str>, encoding: Encoding, source_version: u64 }"#;
    let worker = r#"let key = CacheKey { site_id: site, path, encoding: Encoding::None, source_version: 1 }; fn write_to_disk() {}"#;
    let error = check_cache_key_identity(definition, &[worker]).expect_err("disk writer must fail");
    assert!(
        error.contains("disk-cache writer"),
        "unexpected diagnostic: {error}"
    );
}
