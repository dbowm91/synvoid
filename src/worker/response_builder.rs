use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use super::cpu_task::state::{CompressionTask, CpuWorkerState};
use synvoid_ipc::ipc::LEGACY_LOCATION_IDENTITY;
use synvoid_ipc::CpuTaskResult;
use synvoid_static_files::minifier;

/// The CPU lane has its own explicit source-read limit, matching the static
/// handler's default maximum file size.
const CPU_TASK_MAX_SOURCE_BYTES: u64 = 100 * 1024 * 1024;

/// Typed read-containment failure for the CPU lane.
///
/// `Display`/`Error`/`From<std::io::Error>` are written by hand rather than
/// derived: `thiserror` is a root dependency whose consumer entitlement in
/// `architecture/root_dependency_ownership.md` does not include `src/worker`,
/// and the CPU lane needs nothing thiserror offers beyond this mapping. The
/// messages are part of the existing `String` boundary, so they are preserved
/// verbatim.
#[derive(Debug)]
enum TaskError {
    PathEscape { rejected_component: &'static str },
    TooLarge { actual_bytes: u64, limit_bytes: u64 },
    InvalidSite,
    UnknownLocation { identity: usize, available: usize },
    LegacyLocationAmbiguous { site_id: String, locations: usize },
    MissingLocationRoot { identity: usize },
    Io(std::io::Error),
}

impl std::fmt::Display for TaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PathEscape { rejected_component } => {
                write!(f, "CPU-task path rejected ({rejected_component})")
            }
            Self::TooLarge {
                actual_bytes,
                limit_bytes,
            } => write!(
                f,
                "CPU-task source is {actual_bytes} bytes; limit is {limit_bytes} bytes"
            ),
            Self::InvalidSite => f.write_str("invalid CPU-task site identifier"),
            Self::UnknownLocation {
                identity,
                available,
            } => write!(
                f,
                "unknown CPU-task location identity {identity}; available locations: {available}"
            ),
            Self::LegacyLocationAmbiguous { site_id, locations } => write!(
                f,
                "legacy CPU-task location is ambiguous for site {site_id}; configured locations: {locations}"
            ),
            Self::MissingLocationRoot { identity } => write!(
                f,
                "CPU-task location {identity} has an empty root and the site has no default_root"
            ),
            Self::Io(error) => write!(f, "CPU-task filesystem operation failed: {error}"),
        }
    }
}

impl std::error::Error for TaskError {}

impl From<std::io::Error> for TaskError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl TaskError {
    fn rejected_component(&self) -> Option<&'static str> {
        match self {
            Self::PathEscape { rejected_component } => Some(rejected_component),
            Self::TooLarge { .. } => Some("source_size"),
            Self::InvalidSite => Some("site_id"),
            Self::UnknownLocation { .. }
            | Self::LegacyLocationAmbiguous { .. }
            | Self::MissingLocationRoot { .. } => Some("location_identity"),
            Self::Io(_) => None,
        }
    }
}

fn resolve_location_root(
    site_id: &str,
    static_config: &crate::config::site::SiteStaticConfig,
    location_identity: usize,
) -> Result<PathBuf, TaskError> {
    let location = if location_identity == LEGACY_LOCATION_IDENTITY {
        match static_config.locations.as_slice() {
            [single] => single,
            locations => {
                metrics::counter!("cpu_task_legacy_ambiguous_location_total").increment(1);
                return Err(TaskError::LegacyLocationAmbiguous {
                    site_id: site_id.to_string(),
                    locations: locations.len(),
                });
            }
        }
    } else {
        static_config
            .locations
            .get(location_identity)
            .ok_or(TaskError::UnknownLocation {
                identity: location_identity,
                available: static_config.locations.len(),
            })?
    };
    // Same rule the handler uses: an empty `root` means "under default_root".
    // Resolving it here by hand would let the two sides diverge, which is how
    // a request served from a default-root location ends up read against the
    // worker's working directory.
    synvoid_static_files::effective_location_root(location, static_config.default_root.as_deref())
        .map_err(|_| TaskError::MissingLocationRoot {
            identity: location_identity,
        })
}

fn is_valid_site_id(site_id: &str) -> bool {
    (1..=64).contains(&site_id.len())
        && site_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn validate_site_id(site_id: &str) -> Result<(), TaskError> {
    if is_valid_site_id(site_id) {
        Ok(())
    } else {
        Err(TaskError::InvalidSite)
    }
}

fn resolve_under_root(root: &Path, requested: &str) -> Result<PathBuf, TaskError> {
    let rejected_component = if requested.is_empty() {
        Some("empty")
    } else if requested.as_bytes().contains(&0) {
        Some("nul")
    } else if requested.contains('\\') {
        Some("backslash")
    } else if requested.to_ascii_lowercase().contains("%2f")
        || requested.to_ascii_lowercase().contains("%5c")
    {
        Some("encoded_separator")
    } else if requested.starts_with('/') || Path::new(requested).is_absolute() {
        Some("absolute")
    } else if requested
        .as_bytes()
        .get(1)
        .is_some_and(|colon| *colon == b':')
        && requested.as_bytes()[0].is_ascii_alphabetic()
    {
        Some("drive_prefix")
    } else if Path::new(requested)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        Some("parent")
    } else if requested
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .is_some_and(|component| matches!(component, "." | ".."))
    {
        Some("final_component")
    } else {
        None
    };

    if let Some(rejected_component) = rejected_component {
        return Err(TaskError::PathEscape { rejected_component });
    }

    let canonical_root = std::fs::canonicalize(root)?;
    let canonical_target = std::fs::canonicalize(canonical_root.join(requested))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(TaskError::PathEscape {
            rejected_component: "canonical_target",
        });
    }
    Ok(canonical_target)
}

struct SourceRead {
    content: Vec<u8>,
    mtime: SystemTime,
    file_len: u64,
}

fn read_source_under_root(root: &Path, requested: &str) -> Result<SourceRead, TaskError> {
    read_source_under_root_with_limit(root, requested, CPU_TASK_MAX_SOURCE_BYTES)
}

fn read_source_under_root_with_limit(
    root: &Path,
    requested: &str,
    limit_bytes: u64,
) -> Result<SourceRead, TaskError> {
    let canonical_path = resolve_under_root(root, requested)?;
    let file = File::open(canonical_path)?;
    let metadata = file.metadata()?;
    let file_len = metadata.len();
    if file_len > limit_bytes {
        return Err(TaskError::TooLarge {
            actual_bytes: file_len,
            limit_bytes,
        });
    }

    let mut content = vec![0; file_len as usize];
    let mut file = file;
    file.read_exact(&mut content)?;
    let final_len = file.metadata()?.len();
    if final_len > limit_bytes {
        return Err(TaskError::TooLarge {
            actual_bytes: final_len,
            limit_bytes,
        });
    }

    let content_len = content.len() as u64;
    Ok(SourceRead {
        content,
        mtime: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        file_len: content_len,
    })
}

fn report_task_error(error: &TaskError, site_id: &str, request_id: Option<u64>) {
    let Some(rejected_component) = error.rejected_component() else {
        return;
    };
    match error {
        TaskError::PathEscape { .. } => {
            metrics::counter!("cpu_task_path_escape_total").increment(1);
        }
        TaskError::TooLarge { .. } => {
            metrics::counter!("cpu_task_source_too_large_total").increment(1);
        }
        TaskError::InvalidSite => {
            metrics::counter!("cpu_task_invalid_site_total").increment(1);
        }
        TaskError::UnknownLocation { .. } => {
            metrics::counter!("cpu_task_unknown_location_total").increment(1);
        }
        TaskError::LegacyLocationAmbiguous { .. } => {}
        TaskError::MissingLocationRoot { .. } => {
            metrics::counter!("cpu_task_missing_location_root_total").increment(1);
        }
        TaskError::Io(_) => unreachable!("I/O errors do not have a rejected component"),
    }
    tracing::warn!(
        site_id = if is_valid_site_id(site_id) { site_id } else { "<invalid>" },
        request_id = ?request_id,
        rejected_component,
        error = %error,
        "CPU task rejected"
    );
}

fn task_error_string(error: TaskError, site_id: &str, request_id: Option<u64>) -> String {
    report_task_error(&error, site_id, request_id);
    error.to_string()
}

/// Legacy `Message::MinifyRequest` and `Message::GetCompressedRequest` carry no
/// location identity; their adapters use the serde-compatible location-0 default.
pub(in crate::worker) fn process_minify_request(
    state: &CpuWorkerState,
    request_id: u64,
    site_id: String,
    location_identity: usize,
    path: String,
    encoding: Option<String>,
) -> Result<CpuTaskResult, String> {
    validate_site_id(&site_id)
        .map_err(|error| task_error_string(error, &site_id, Some(request_id)))?;
    let cache = {
        let caches = state
            .minifier_caches
            .read()
            .map_err(|_| "Cache lock poisoned".to_string())?;
        caches
            .get(&site_id)
            .cloned()
            .ok_or_else(|| format!("No cache for site: {}", site_id))?
    };

    let config = cache.config();
    let source_root = {
        let config_manager = state
            .config_manager
            .read()
            .map_err(|_| "Config lock poisoned".to_string())?;
        let site = config_manager
            .sites
            .get(&site_id)
            .ok_or_else(|| "No source root found".to_string())?;
        resolve_location_root(&site_id, &site.r#static, location_identity)
            .map_err(|error| task_error_string(error, &site_id, Some(request_id)))?
    };

    let source = read_source_under_root(&source_root, &path)
        .map_err(|error| task_error_string(error, &site_id, Some(request_id)))?;
    let original_content = source.content;
    let mtime = source.mtime;
    let file_len = source.file_len;
    let source_version =
        minifier::source_version(mtime, file_len, location_identity, &original_content);

    let key = minifier::CacheKey {
        site_id: Arc::from(site_id.as_str()),
        path: Arc::from(path.as_str()),
        encoding: minifier::Encoding::None,
        source_version,
    };

    let minified_content = match cache.get(&key) {
        Some(entry) => entry.content.to_vec(),
        _ => {
            let entry = cache
                .minify_and_cache(&site_id, &path, &original_content, mtime, source_version)
                .map_err(|e| format!("Minification failed: {}", e))?;
            entry.content.to_vec()
        }
    };

    let content_type = path
        .rsplit('.')
        .next()
        .and_then(|e| crate::mime::MIME_REGISTRY.read().get_mime_for_extension(e))
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let mut queued_encodings = Vec::new();

    let response_content = if let Some(ref enc) = encoding {
        match enc.as_str() {
            "gzip" => cache
                .get_or_create_compressed(
                    &site_id,
                    &path,
                    &minified_content,
                    "gzip",
                    source_version,
                )
                .map_err(|e| format!("Gzip compression failed: {}", e))?
                .to_vec(),
            "br" => cache
                .get_or_create_compressed(&site_id, &path, &minified_content, "br", source_version)
                .map_err(|e| format!("Brotli compression failed: {}", e))?
                .to_vec(),
            _ => minified_content,
        }
    } else {
        minified_content
    };

    if config.enable_gzip && encoding.as_ref().map(|e| e != "gzip").unwrap_or(true) {
        queued_encodings.push("gzip".to_string());
    }
    if config.enable_brotli && encoding.as_ref().map(|e| e != "br").unwrap_or(true) {
        queued_encodings.push("br".to_string());
    }

    for enc in &queued_encodings {
        let compression_task = CompressionTask {
            site_id: site_id.clone(),
            location_identity,
            path: path.clone(),
            encoding: enc.clone(),
            source_version,
            queued_at: Instant::now(),
        };
        enqueue_compression_task(
            &state.compression_queue,
            &state.compression_degraded,
            compression_task,
        );
    }

    Ok(CpuTaskResult::Minify {
        site_id,
        path,
        content: response_content,
        content_type,
        encoding,
        queued_encodings,
    })
}

pub(in crate::worker) fn process_compressed_request(
    state: &CpuWorkerState,
    request_id: u64,
    site_id: String,
    location_identity: usize,
    path: String,
    encoding: String,
) -> Result<CpuTaskResult, String> {
    validate_site_id(&site_id)
        .map_err(|error| task_error_string(error, &site_id, Some(request_id)))?;
    let cache = {
        let caches = state
            .minifier_caches
            .read()
            .map_err(|_| "Cache lock poisoned".to_string())?;
        caches
            .get(&site_id)
            .cloned()
            .ok_or_else(|| format!("No cache for site: {}", site_id))?
    };

    let enc = match encoding.as_str() {
        "gzip" => minifier::Encoding::Gzip,
        "br" => minifier::Encoding::Br,
        _ => return Err(format!("Unknown encoding: {}", encoding)),
    };

    let source_root = {
        let config_manager = state
            .config_manager
            .read()
            .map_err(|_| "Config lock poisoned".to_string())?;
        let site = config_manager
            .sites
            .get(&site_id)
            .ok_or_else(|| "No source root found".to_string())?;
        resolve_location_root(&site_id, &site.r#static, location_identity)
            .map_err(|error| task_error_string(error, &site_id, Some(request_id)))?
    };
    let source = read_source_under_root(&source_root, &path)
        .map_err(|error| task_error_string(error, &site_id, Some(request_id)))?;
    let original_content = source.content;
    let mtime = source.mtime;
    let file_len = source.file_len;
    let source_version =
        minifier::source_version(mtime, file_len, location_identity, &original_content);
    let key = minifier::CacheKey {
        site_id: Arc::from(site_id.as_str()),
        path: Arc::from(path.as_str()),
        encoding: enc,
        source_version,
    };

    let content = cache
        .get(&key)
        .ok_or("Compressed version not cached".to_string())?
        .content
        .to_vec();

    Ok(CpuTaskResult::GetCompressed { content })
}

pub(in crate::worker) fn init_minifier_caches(
    state: &CpuWorkerState,
    _main_config: &crate::config::MainConfig,
) {
    let config = match state.config_manager.read() {
        Ok(config) => config,
        Err(_) => return,
    };

    let site_configs: std::collections::HashMap<_, _> = config
        .sites
        .iter()
        .filter_map(|(site_id, site)| {
            if let Err(error) = validate_site_id(site_id) {
                task_error_string(error, site_id, None);
                return None;
            }
            Some((
                site_id.clone(),
                minifier::MinifierConfig::from_site_config(site_id, &site.r#static),
            ))
        })
        .collect();

    sweep_legacy_site_caches(&site_configs);
    let desired_configs = site_configs
        .into_iter()
        .filter(|(_, min_config)| min_config.enabled)
        .collect();

    let mut caches = match state.minifier_caches.write() {
        Ok(caches) => caches,
        Err(_) => return,
    };

    let mut disabled_sites: std::collections::HashSet<_> = config
        .sites
        .iter()
        .filter(|(site_id, site)| {
            if !is_valid_site_id(site_id) {
                return false;
            }
            !site.r#static.enable_minification.unwrap_or(true)
        })
        .map(|(site_id, _)| site_id.clone())
        .collect();
    disabled_sites.extend(
        config
            .sites
            .keys()
            .filter(|site_id| !is_valid_site_id(site_id))
            .cloned(),
    );
    reconcile_minifier_caches(&mut caches, desired_configs, &disabled_sites);
}

fn sweep_legacy_site_caches(
    site_configs: &std::collections::HashMap<String, minifier::MinifierConfig>,
) {
    for (site_id, min_config) in site_configs {
        match sweep_legacy_site_cache(min_config, site_id) {
            Ok(removed) if removed > 0 => tracing::info!(
                "Removed {} legacy minified cache files for site {}",
                removed,
                site_id
            ),
            Ok(_) => {}
            Err(error) => tracing::warn!(
                "Failed to sweep legacy minified cache for site {}: {}",
                site_id,
                error
            ),
        }
    }
}

fn sweep_legacy_site_cache(
    min_config: &minifier::MinifierConfig,
    site_id: &str,
) -> std::io::Result<usize> {
    minifier::remove_legacy_double_nested_tree(&min_config.minified_dir, site_id)
}

fn reconcile_minifier_caches(
    caches: &mut std::collections::HashMap<String, Arc<minifier::MinifierCache>>,
    desired_configs: std::collections::HashMap<String, minifier::MinifierConfig>,
    disabled_sites: &std::collections::HashSet<String>,
) {
    let removed_sites: Vec<_> = caches
        .keys()
        .filter(|site_id| !desired_configs.contains_key(*site_id))
        .cloned()
        .collect();
    for site_id in removed_sites {
        let reason = if disabled_sites.contains(&site_id) {
            "minification disabled"
        } else {
            "site removed"
        };
        caches.remove(&site_id);
        tracing::info!("Dropped minifier cache for site {}: {}", site_id, reason);
    }

    for (site_id, min_config) in desired_configs {
        match caches.get(&site_id) {
            Some(cache) if cache.config() == &min_config => continue,
            Some(_) => {
                caches.insert(
                    site_id.clone(),
                    Arc::new(minifier::MinifierCache::new(min_config)),
                );
                tracing::info!(
                    "Replaced minifier cache for site {}: configuration changed",
                    site_id
                );
            }
            None => {
                caches.insert(
                    site_id.clone(),
                    Arc::new(minifier::MinifierCache::new(min_config)),
                );
                tracing::info!("Initialized minifier cache for site: {}", site_id);
            }
        }
    }
}

pub(in crate::worker) async fn handle_minify_request(
    state: &CpuWorkerState,
    request_id: u64,
    site_id: String,
    location_identity: usize,
    path: String,
    encoding: Option<String>,
) {
    if let Err(error) = validate_site_id(&site_id) {
        send_error(
            state,
            request_id,
            task_error_string(error, &site_id, Some(request_id)),
        )
        .await;
        return;
    }
    let cache_result: Result<Arc<minifier::MinifierCache>, String> = {
        let guard = state.minifier_caches.read();
        match guard {
            Ok(ref c) => match c.get(&site_id).cloned() {
                Some(val) => Ok(val),
                None => Err(format!("No cache for site: {}", site_id)),
            },
            Err(_) => Err("Cache lock poisoned".to_string()),
        }
    };
    let cache = match cache_result {
        Ok(c) => c,
        Err(e) => {
            send_error(state, request_id, e).await;
            return;
        }
    };

    let config = cache.config();
    let source_root_result: Result<PathBuf, String> = {
        let guard = state.config_manager.read();
        match guard {
            Ok(ref cm) => cm
                .sites
                .get(&site_id)
                .ok_or_else(|| "No source root found".to_string())
                .and_then(|site| {
                    resolve_location_root(&site_id, &site.r#static, location_identity)
                        .map_err(|error| task_error_string(error, &site_id, Some(request_id)))
                }),
            Err(_) => Err("Config lock poisoned".to_string()),
        }
    };
    let source_root = match source_root_result {
        Ok(root) => root,
        Err(error) => {
            send_error(state, request_id, error).await;
            return;
        }
    };

    let source_path_clone = source_root.clone();
    let path_clone = path.clone();
    let site_id_for_read = site_id.clone();
    let file_result = tokio::task::spawn_blocking(move || {
        read_source_under_root(&source_path_clone, &path_clone)
            .map_err(|error| task_error_string(error, &site_id_for_read, Some(request_id)))
    })
    .await
    .unwrap_or_else(|error| Err(format!("CPU-task blocking file read failed: {}", error)));

    let (original_content, mtime, file_len) = match file_result {
        Ok(source) => (source.content, source.mtime, source.file_len),
        Err(error) => {
            send_error(state, request_id, error).await;
            return;
        }
    };
    let source_version =
        minifier::source_version(mtime, file_len, location_identity, &original_content);

    let key = minifier::CacheKey {
        site_id: Arc::from(site_id.as_str()),
        path: Arc::from(path.as_str()),
        encoding: minifier::Encoding::None,
        source_version,
    };

    let minified_content = match cache.get(&key) {
        Some(entry) => entry.content.to_vec(),
        _ => {
            match cache.minify_and_cache(&site_id, &path, &original_content, mtime, source_version)
            {
                Ok(entry) => entry.content.to_vec(),
                Err(e) => {
                    send_error(state, request_id, format!("Minification failed: {}", e)).await;
                    return;
                }
            }
        }
    };

    let content_type = path
        .rsplit('.')
        .next()
        .and_then(|e| crate::mime::MIME_REGISTRY.read().get_mime_for_extension(e))
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let mut queued_encodings = Vec::new();

    let response_content = if let Some(ref enc) = encoding {
        match enc.as_str() {
            "gzip" => match cache.get_or_create_compressed(
                &site_id,
                &path,
                &minified_content,
                "gzip",
                source_version,
            ) {
                Ok(content) => content.to_vec(),
                Err(e) => {
                    send_error(state, request_id, format!("Gzip compression failed: {}", e)).await;
                    return;
                }
            },
            "br" => match cache.get_or_create_compressed(
                &site_id,
                &path,
                &minified_content,
                "br",
                source_version,
            ) {
                Ok(content) => content.to_vec(),
                Err(e) => {
                    send_error(
                        state,
                        request_id,
                        format!("Brotli compression failed: {}", e),
                    )
                    .await;
                    return;
                }
            },
            _ => minified_content,
        }
    } else {
        minified_content
    };

    if config.enable_gzip && encoding.as_ref().map(|e| e != "gzip").unwrap_or(true) {
        queued_encodings.push("gzip".to_string());
    }
    if config.enable_brotli && encoding.as_ref().map(|e| e != "br").unwrap_or(true) {
        queued_encodings.push("br".to_string());
    }

    for enc in &queued_encodings {
        let compression_task = CompressionTask {
            site_id: site_id.clone(),
            location_identity,
            path: path.clone(),
            encoding: enc.clone(),
            source_version,
            queued_at: Instant::now(),
        };
        enqueue_compression_task(
            &state.compression_queue,
            &state.compression_degraded,
            compression_task,
        );
    }

    let mut ipc = state.ipc.lock().await;
    let _ = ipc
        .send(&crate::process::Message::MinifyResponse {
            request_id,
            site_id,
            path,
            content: response_content,
            content_type,
            encoding,
            queued_encodings,
        })
        .await;
}

pub(super) async fn send_error(state: &CpuWorkerState, request_id: u64, error: String) {
    let mut ipc = state.ipc.lock().await;
    let _ = ipc
        .send(&crate::process::Message::MinifyError { request_id, error })
        .await;
}

pub(in crate::worker) async fn handle_compressed_request(
    state: &CpuWorkerState,
    request_id: u64,
    site_id: String,
    location_identity: usize,
    path: String,
    encoding: String,
) {
    if let Err(error) = validate_site_id(&site_id) {
        send_error(
            state,
            request_id,
            task_error_string(error, &site_id, Some(request_id)),
        )
        .await;
        return;
    }
    let cache_result: Result<Arc<minifier::MinifierCache>, String> = {
        let guard = state.minifier_caches.read();
        match guard {
            Ok(ref c) => match c.get(&site_id).cloned() {
                Some(val) => Ok(val),
                None => Err(format!("No cache for site: {}", site_id)),
            },
            Err(_) => Err("Cache lock poisoned".to_string()),
        }
    };
    let cache = match cache_result {
        Ok(c) => c,
        Err(e) => {
            send_error(state, request_id, e).await;
            return;
        }
    };

    let enc = match encoding.as_str() {
        "gzip" => minifier::Encoding::Gzip,
        "br" => minifier::Encoding::Br,
        _ => {
            send_error(state, request_id, format!("Unknown encoding: {}", encoding)).await;
            return;
        }
    };

    let source_path_result = {
        let config_manager = state
            .config_manager
            .read()
            .map_err(|_| "Config lock poisoned".to_string());
        config_manager.and_then(|config_manager| {
            let site = config_manager
                .sites
                .get(&site_id)
                .ok_or_else(|| "No source root found".to_string())?;
            resolve_location_root(&site_id, &site.r#static, location_identity)
                .map_err(|error| task_error_string(error, &site_id, Some(request_id)))
        })
    };
    let source_root = match source_path_result {
        Ok(source_root) => source_root,
        Err(error) => {
            send_error(state, request_id, error).await;
            return;
        }
    };
    let source = match read_source_under_root(&source_root, &path) {
        Ok(source) => source,
        Err(error) => {
            send_error(
                state,
                request_id,
                task_error_string(error, &site_id, Some(request_id)),
            )
            .await;
            return;
        }
    };
    let original_content = source.content;
    let mtime = source.mtime;
    let file_len = source.file_len;
    let source_version =
        minifier::source_version(mtime, file_len, location_identity, &original_content);
    let enc_key = minifier::CacheKey {
        site_id: Arc::from(site_id.as_str()),
        path: Arc::from(path.as_str()),
        encoding: enc,
        source_version,
    };

    let content = match cache.get(&enc_key) {
        Some(entry) => entry.content.to_vec(),
        None => {
            send_error(
                state,
                request_id,
                "Compressed version not cached".to_string(),
            )
            .await;
            return;
        }
    };

    let mut ipc = state.ipc.lock().await;
    let _ = ipc
        .send(&crate::process::Message::GetCompressedResponse {
            request_id,
            content,
        })
        .await;
}

fn enqueue_compression_task(
    queue: &std::sync::RwLock<super::cpu_task::state::CompressionQueue>,
    degraded: &std::sync::atomic::AtomicBool,
    task: CompressionTask,
) {
    match queue.write() {
        Ok(mut queue) => match queue.enqueue(task) {
            Ok(true) => {}
            Ok(false) => {
                metrics::counter!("minifier_compression_queue_deduplicated_total").increment(1);
            }
            Err(_) => {
                metrics::counter!("minifier_compression_queue_dropped_total", "reason" => "full")
                    .increment(1);
            }
        },
        Err(_) => compression_queue_lock_failed(degraded),
    }
}

fn compression_queue_lock_failed(degraded: &std::sync::atomic::AtomicBool) {
    tracing::error!(
        lock = "compression_queue",
        "CPU worker compression queue lock poisoned"
    );
    metrics::counter!("minifier_compression_degraded").increment(1);
    degraded.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(in crate::worker) fn process_compression_queue(state: &CpuWorkerState) {
    let tasks: Vec<CompressionTask> = match state.compression_queue.write() {
        Ok(mut queue) => queue.drain(),
        Err(_) => {
            compression_queue_lock_failed(&state.compression_degraded);
            return;
        }
    };

    for task in tasks {
        if !state.running.is_running() {
            break;
        }

        if let Err(error) = validate_site_id(&task.site_id) {
            task_error_string(error, &task.site_id, None);
            continue;
        }

        let config_manager = match state.config_manager.read() {
            Ok(config_manager) => config_manager,
            Err(_) => continue,
        };
        let Some(site) = config_manager.sites.get(&task.site_id) else {
            continue;
        };
        let source_root =
            match resolve_location_root(&task.site_id, &site.r#static, task.location_identity) {
                Ok(root) => root,
                Err(error) => {
                    task_error_string(error, &task.site_id, None);
                    continue;
                }
            };
        let source = match read_source_under_root(&source_root, &task.path) {
            Ok(source) => source,
            Err(error) => {
                task_error_string(error, &task.site_id, None);
                continue;
            }
        };
        let source_version = minifier::source_version(
            source.mtime,
            source.file_len,
            task.location_identity,
            &source.content,
        );
        if source_version != task.source_version {
            continue;
        }

        let caches = match state.minifier_caches.read() {
            Ok(caches) => caches,
            Err(_) => continue,
        };
        let Some(cache) = caches.get(&task.site_id) else {
            continue;
        };
        let minified_key = minifier::CacheKey {
            site_id: Arc::from(task.site_id.as_str()),
            path: Arc::from(task.path.as_str()),
            encoding: minifier::Encoding::None,
            source_version: task.source_version,
        };

        let minified_content = match cache.get(&minified_key) {
            Some(e) => e.content.to_vec(),
            None => continue,
        };

        let enc = match task.encoding.as_str() {
            "gzip" => minifier::Encoding::Gzip,
            "br" => minifier::Encoding::Br,
            _ => continue,
        };

        match cache.generate_compressed(
            &task.site_id,
            &task.path,
            &minified_content,
            &enc,
            task.source_version,
        ) {
            Ok(_) => tracing::debug!(
                "Generated {} for {}/{}",
                task.encoding,
                task.site_id,
                task.path
            ),
            Err(e) => tracing::warn!("Failed to generate {}: {}", task.encoding, e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::site::{SiteConfig, SiteStaticConfig, StaticLocation};
    use crate::worker::cpu_task::state::{CpuTaskLimits, CpuWorkerState};
    use bytes::Bytes;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime};
    use synvoid_static_files::minifier::{CacheEntry, ContentType, MinifierCache};

    type CounterStore = Arc<parking_lot::Mutex<Vec<(String, Arc<AtomicU64>)>>>;

    #[derive(Clone)]
    struct TestRecorder {
        counters: CounterStore,
    }

    impl TestRecorder {
        fn new() -> (Self, CounterStore) {
            let counters = Arc::new(parking_lot::Mutex::new(Vec::new()));
            (
                Self {
                    counters: counters.clone(),
                },
                counters,
            )
        }
    }

    impl metrics::Recorder for TestRecorder {
        fn describe_counter(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }
        fn describe_gauge(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }
        fn describe_histogram(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }

        fn register_counter(
            &self,
            key: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            let name = key.name().to_string();
            let mut counters = self.counters.lock();
            if let Some((_, counter)) = counters.iter().find(|(stored, _)| stored == &name) {
                return metrics::Counter::from_arc(counter.clone());
            }
            let counter = Arc::new(AtomicU64::new(0));
            counters.push((name, counter.clone()));
            metrics::Counter::from_arc(counter)
        }

        fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
            metrics::Gauge::noop()
        }

        fn register_histogram(
            &self,
            _: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    fn read_counter(counters: &CounterStore, name: &str) -> u64 {
        counters
            .lock()
            .iter()
            .find(|(stored, _)| stored == name)
            .map(|(_, counter)| counter.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    fn compression_task(path: &str) -> CompressionTask {
        compression_task_at(path, 0)
    }

    fn compression_task_at(path: &str, location_identity: usize) -> CompressionTask {
        CompressionTask {
            site_id: "site".to_string(),
            location_identity,
            path: path.to_string(),
            encoding: "gzip".to_string(),
            source_version: 1,
            queued_at: Instant::now(),
        }
    }

    fn test_config(minified_dir: PathBuf) -> minifier::MinifierConfig {
        minifier::MinifierConfig {
            enabled: true,
            enable_html: true,
            enable_css: true,
            enable_js: true,
            enable_svg: true,
            enable_gzip: true,
            enable_brotli: true,
            gzip_level: 6,
            brotli_level: 5,
            minified_dir,
            enable_cache: true,
            cache_max_entries: 32,
            cache_max_bytes: 1024,
            cache_ttl_secs: 3600,
        }
    }

    fn test_entry(content: &[u8]) -> CacheEntry {
        CacheEntry {
            content: Bytes::copy_from_slice(content),
            mtime: SystemTime::UNIX_EPOCH,
            generated_at: Instant::now(),
            content_type: ContentType::Other,
        }
    }

    fn key(path: &str, encoding: minifier::Encoding, source_version: u64) -> minifier::CacheKey {
        minifier::CacheKey {
            site_id: Arc::from("site"),
            path: Arc::from(path),
            encoding,
            source_version,
        }
    }

    #[test]
    fn compression_enqueue_deduplicates_by_location() {
        let queue = std::sync::RwLock::new(
            super::super::cpu_task::state::CompressionQueue::with_capacity(2),
        );
        let degraded = std::sync::atomic::AtomicBool::new(false);

        enqueue_compression_task(&queue, &degraded, compression_task_at("/same.css", 0));
        enqueue_compression_task(&queue, &degraded, compression_task_at("/same.css", 1));

        let queue = queue.read().expect("queue lock");
        assert_eq!(queue.tasks.len(), 2);
        assert_eq!(queue.tasks[0].location_identity, 0);
        assert_eq!(queue.tasks[1].location_identity, 1);
    }

    #[test]
    fn compression_enqueue_drops_newest_with_full_metric_and_deduplicates() {
        let (recorder, counters) = TestRecorder::new();
        let _recorder_guard = metrics::set_default_local_recorder(&recorder);
        let queue = std::sync::RwLock::new(
            super::super::cpu_task::state::CompressionQueue::with_capacity(1),
        );
        let degraded = std::sync::atomic::AtomicBool::new(false);

        enqueue_compression_task(&queue, &degraded, compression_task("/old"));
        enqueue_compression_task(&queue, &degraded, compression_task("/old"));
        enqueue_compression_task(&queue, &degraded, compression_task("/new"));

        let queue = queue.read().expect("queue lock");
        assert_eq!(queue.tasks.len(), 1);
        assert_eq!(queue.tasks.front().expect("old task retained").path, "/old");
        assert_eq!(
            read_counter(&counters, "minifier_compression_queue_dropped_total"),
            1,
            "overflow records one dropped-newest task"
        );
        assert_eq!(
            read_counter(&counters, "minifier_compression_queue_deduplicated_total"),
            1,
            "duplicate task is collapsed"
        );
        assert!(!degraded.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn poisoned_compression_queue_sets_degraded_stats_and_metric() {
        let (recorder, counters) = TestRecorder::new();
        let _recorder_guard = metrics::set_default_local_recorder(&recorder);
        let queue = Arc::new(std::sync::RwLock::new(
            super::super::cpu_task::state::CompressionQueue::default(),
        ));
        let poisoned_queue = queue.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned_queue.write().expect("unpoisoned lock");
            panic!("intentionally poison compression queue for the test");
        })
        .join();
        let degraded = std::sync::atomic::AtomicBool::new(false);
        let (stream, _peer) = tokio::net::UnixStream::pair().expect("IPC pair");
        let mut config_manager = crate::config::ConfigManager::new(PathBuf::new());
        config_manager
            .sites
            .insert("site".to_string(), SiteConfig::default());
        let state = CpuWorkerState {
            worker_id: 0,
            running: crate::RunningFlag::new(),
            stop_background_tasks: crate::DrainFlag::new(),
            ipc: Arc::new(tokio::sync::Mutex::new(
                synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(stream),
            )),
            config_manager: Arc::new(std::sync::RwLock::new(config_manager)),
            minifier_caches: Arc::new(std::sync::RwLock::new(HashMap::new())),
            compression_queue: queue,
            compression_degraded: Arc::new(degraded),
            cpu_task_limiter: Arc::new(crate::worker::cpu_task::state::CpuTaskLimiter::new(
                CpuTaskLimits {
                    max_active_global: 1,
                    max_queue_global: 1,
                    max_active_per_site: 1,
                    max_queue_per_site: 1,
                    max_payload_bytes: 1024,
                    max_output_bytes: 1024,
                },
            )),
            yara_registry: None,
        };

        enqueue_compression_task(
            &state.compression_queue,
            &state.compression_degraded,
            compression_task("/poisoned"),
        );
        let snapshot = super::super::cpu_task::metrics::snapshot_static_cpu_offload_stats_with_compression_degraded(
            0,
            state.compression_degraded.load(Ordering::Relaxed),
        );
        assert!(
            snapshot.minifier_compression_degraded,
            "heartbeat stats expose degraded state"
        );
        assert_eq!(read_counter(&counters, "minifier_compression_degraded"), 1);

        // Drain-side poison: the consumer takes the same lock. Without its own
        // poison branch this call is silent, so the second increment (and the
        // worker-wide degraded flag it re-asserts) is what proves the consumer
        // path is covered, not just the enqueue path.
        super::process_compression_queue(&state);
        assert_eq!(
            read_counter(&counters, "minifier_compression_degraded"),
            2,
            "the drain path must report the poisoned queue too"
        );
        assert!(
            state.compression_degraded.load(Ordering::Relaxed),
            "the drain path must keep the worker degraded"
        );
    }

    #[tokio::test]
    async fn legacy_minify_on_a_single_location_site_still_serves() {
        let root = tempfile::tempdir().expect("single site root");
        std::fs::write(
            root.path().join("index.html"),
            b"<html><body>legacy</body></html>",
        )
        .expect("write asset");
        let mut config_manager = crate::config::ConfigManager::new(PathBuf::new());
        config_manager.sites.insert(
            "single-site".to_string(),
            SiteConfig {
                r#static: SiteStaticConfig {
                    locations: vec![StaticLocation {
                        path: "/".to_string(),
                        root: root.path().to_string_lossy().into_owned(),
                        index: None,
                        try_files: None,
                        cache_ttl: None,
                        theme: None,
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let (stream, _peer) = tokio::net::UnixStream::pair().expect("IPC pair");
        let state = CpuWorkerState {
            worker_id: 0,
            running: crate::RunningFlag::new(),
            stop_background_tasks: crate::DrainFlag::new(),
            ipc: Arc::new(tokio::sync::Mutex::new(
                synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(stream),
            )),
            config_manager: Arc::new(std::sync::RwLock::new(config_manager)),
            minifier_caches: Arc::new(std::sync::RwLock::new(HashMap::from([(
                "single-site".to_string(),
                Arc::new(MinifierCache::new(test_config(PathBuf::new()))),
            )]))),
            compression_queue: Arc::new(std::sync::RwLock::new(
                super::super::cpu_task::state::CompressionQueue::default(),
            )),
            compression_degraded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cpu_task_limiter: Arc::new(crate::worker::cpu_task::state::CpuTaskLimiter::new(
                CpuTaskLimits {
                    max_active_global: 1,
                    max_queue_global: 1,
                    max_active_per_site: 1,
                    max_queue_per_site: 1,
                    max_payload_bytes: 1024,
                    max_output_bytes: 1024,
                },
            )),
            yara_registry: None,
        };

        let result = process_minify_request(
            &state,
            27,
            "single-site".to_string(),
            usize::MAX,
            "index.html".to_string(),
            None,
        )
        .expect("legacy request serves the only location");
        assert!(matches!(result, CpuTaskResult::Minify { .. }));
    }

    // `tokio::test`: the fixture builds a `tokio::net::UnixStream` pair for the
    // worker IPC slot, which panics without a reactor.
    #[tokio::test]
    async fn legacy_minify_on_a_multi_location_site_fails_closed() {
        let (recorder, counters) = TestRecorder::new();
        let _recorder_guard = metrics::set_default_local_recorder(&recorder);
        let roots = ["/srv/location-a", "/srv/location-b"];
        let static_config = SiteStaticConfig {
            locations: roots
                .iter()
                .map(|root| StaticLocation {
                    path: "/".to_string(),
                    root: (*root).to_string(),
                    index: None,
                    try_files: None,
                    cache_ttl: None,
                    theme: None,
                })
                .collect(),
            ..Default::default()
        };
        let error = resolve_location_root("multi-site", &static_config, usize::MAX)
            .expect_err("ambiguous legacy identity must fail closed");

        let mut config_manager = crate::config::ConfigManager::new(PathBuf::new());
        config_manager.sites.insert(
            "multi-site".to_string(),
            SiteConfig {
                r#static: static_config.clone(),
                ..Default::default()
            },
        );
        let (stream, _peer) = tokio::net::UnixStream::pair().expect("IPC pair");
        let state = CpuWorkerState {
            worker_id: 0,
            running: crate::RunningFlag::new(),
            stop_background_tasks: crate::DrainFlag::new(),
            ipc: Arc::new(tokio::sync::Mutex::new(
                synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(stream),
            )),
            config_manager: Arc::new(std::sync::RwLock::new(config_manager)),
            minifier_caches: Arc::new(std::sync::RwLock::new(HashMap::from([(
                "multi-site".to_string(),
                Arc::new(MinifierCache::new(test_config(PathBuf::new()))),
            )]))),
            compression_queue: Arc::new(std::sync::RwLock::new(
                super::super::cpu_task::state::CompressionQueue::default(),
            )),
            compression_degraded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cpu_task_limiter: Arc::new(crate::worker::cpu_task::state::CpuTaskLimiter::new(
                CpuTaskLimits {
                    max_active_global: 1,
                    max_queue_global: 1,
                    max_active_per_site: 1,
                    max_queue_per_site: 1,
                    max_payload_bytes: 1024,
                    max_output_bytes: 1024,
                },
            )),
            yara_registry: None,
        };
        let minify_error = process_minify_request(
            &state,
            28,
            "multi-site".to_string(),
            usize::MAX,
            "index.html".to_string(),
            None,
        )
        .expect_err("legacy minify must not select location zero");
        assert!(minify_error.contains("multi-site"));
        assert!(minify_error.contains("2"));

        assert!(matches!(
            &error,
            TaskError::LegacyLocationAmbiguous {
                site_id,
                locations: 2
            } if site_id == "multi-site"
        ));
        assert!(error.to_string().contains("multi-site"));
        assert!(error.to_string().contains("2"));
        assert_eq!(
            read_counter(&counters, "cpu_task_legacy_ambiguous_location_total"),
            2
        );
    }

    #[test]
    fn unknown_location_is_typed_and_does_not_resolve_any_root() {
        let static_config = crate::config::site::SiteStaticConfig {
            locations: vec![StaticLocation {
                path: "/".to_string(),
                root: "/a/root/that/must/not/be/read".to_string(),
                index: None,
                try_files: None,
                cache_ttl: None,
                theme: None,
            }],
            ..Default::default()
        };
        let error =
            resolve_location_root("site", &static_config, 9).expect_err("identity out of range");
        assert!(matches!(
            error,
            TaskError::UnknownLocation {
                identity: 9,
                available: 1
            }
        ));
        assert_eq!(
            error.to_string(),
            "unknown CPU-task location identity 9; available locations: 1"
        );
    }

    #[test]
    fn empty_location_root_resolves_through_default_root_like_the_handler() {
        // The handler serves this configuration from `default_root/prefix`. If
        // the worker read `location.root` directly it would resolve to an empty
        // path — the worker's working directory — so this pins the shared rule.
        let static_config = crate::config::site::SiteStaticConfig {
            default_root: Some("/srv/default".to_string()),
            locations: vec![StaticLocation {
                path: "/assets/".to_string(),
                root: String::new(),
                index: None,
                try_files: None,
                cache_ttl: None,
                theme: None,
            }],
            ..Default::default()
        };
        assert_eq!(
            resolve_location_root("site", &static_config, 0).expect("default-root location"),
            PathBuf::from("/srv/default/assets")
        );

        let without_default = crate::config::site::SiteStaticConfig {
            default_root: None,
            ..static_config
        };
        let error =
            resolve_location_root("site", &without_default, 0).expect_err("no root and no default");
        assert!(matches!(
            error,
            TaskError::MissingLocationRoot { identity: 0 }
        ));
    }

    #[test]
    fn location_identity_separates_source_versions_for_same_relative_path() {
        let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(11);
        let first = b"body{color:red}";
        let second = first;
        let first_version = minifier::source_version(mtime, first.len() as u64, 0, first);
        let second_version = minifier::source_version(mtime, second.len() as u64, 1, second);
        let cache = MinifierCache::new(test_config(PathBuf::new()));
        let first_minified = cache
            .minify_and_cache("site", "assets/site.css", first, mtime, first_version)
            .expect("first location minifies");
        let second_minified = cache
            .minify_and_cache("site", "assets/site.css", second, mtime, second_version)
            .expect("second location minifies");

        assert_ne!(first_version, second_version);
        assert_eq!(first_minified.content, second_minified.content);
        assert_eq!(
            cache
                .get(&key(
                    "assets/site.css",
                    minifier::Encoding::None,
                    first_version
                ))
                .expect("location 0 cache entry")
                .content,
            first_minified.content
        );
        assert_eq!(
            cache
                .get(&key(
                    "assets/site.css",
                    minifier::Encoding::None,
                    second_version
                ))
                .expect("location 1 cache entry")
                .content,
            second_minified.content
        );
    }

    #[tokio::test]
    async fn location_one_minifies_only_its_root_and_location_zero_misses() {
        let first_root = tempfile::tempdir().expect("first location");
        let second_root = tempfile::tempdir().expect("second location");
        let relative_path = "assets/site.css";
        std::fs::create_dir_all(second_root.path().join("assets")).expect("second dirs");
        let second_content = b"body { color: blue; }";
        std::fs::write(second_root.path().join(relative_path), second_content)
            .expect("second asset");
        let cache = Arc::new(MinifierCache::new(test_config(PathBuf::new())));
        let mut config_manager = crate::config::ConfigManager::new(PathBuf::new());
        config_manager.sites.insert(
            "site".to_string(),
            SiteConfig {
                r#static: SiteStaticConfig {
                    locations: vec![
                        StaticLocation {
                            path: "/first/".to_string(),
                            root: first_root.path().to_string_lossy().into_owned(),
                            index: None,
                            try_files: None,
                            cache_ttl: None,
                            theme: None,
                        },
                        StaticLocation {
                            path: "/second/".to_string(),
                            root: second_root.path().to_string_lossy().into_owned(),
                            index: None,
                            try_files: None,
                            cache_ttl: None,
                            theme: None,
                        },
                    ],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let (stream, _peer) = tokio::net::UnixStream::pair().expect("ephemeral IPC pair");
        let state = CpuWorkerState {
            worker_id: 0,
            running: crate::RunningFlag::new(),
            stop_background_tasks: crate::DrainFlag::new(),
            ipc: Arc::new(tokio::sync::Mutex::new(
                synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(stream),
            )),
            config_manager: Arc::new(std::sync::RwLock::new(config_manager)),
            minifier_caches: Arc::new(std::sync::RwLock::new(HashMap::from([(
                "site".to_string(),
                cache,
            )]))),
            compression_queue: Arc::new(std::sync::RwLock::new(
                super::super::cpu_task::state::CompressionQueue::default(),
            )),
            compression_degraded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cpu_task_limiter: Arc::new(crate::worker::cpu_task::state::CpuTaskLimiter::new(
                CpuTaskLimits {
                    max_active_global: 1,
                    max_queue_global: 1,
                    max_active_per_site: 1,
                    max_queue_per_site: 1,
                    max_payload_bytes: 1024,
                    max_output_bytes: 1024,
                },
            )),
            yara_registry: None,
        };

        let served = process_minify_request(
            &state,
            11,
            "site".to_string(),
            1,
            relative_path.to_string(),
            None,
        )
        .expect("second location is served");
        let CpuTaskResult::Minify { content, .. } = served else {
            panic!("unexpected task result")
        };
        assert_ne!(content.as_slice(), second_content, "CSS is minified");
        let expected_version = minifier::source_version(
            std::fs::metadata(second_root.path().join(relative_path))
                .expect("second metadata")
                .modified()
                .expect("second mtime"),
            second_content.len() as u64,
            1,
            second_content,
        );
        assert_eq!(
            state.minifier_caches.read().expect("cache lock")["site"]
                .get(&key(
                    relative_path,
                    minifier::Encoding::None,
                    expected_version
                ))
                .expect("entry keyed by location 1")
                .content
                .as_ref(),
            content.as_slice()
        );
        assert!(
            process_minify_request(
                &state,
                12,
                "site".to_string(),
                0,
                relative_path.to_string(),
                None,
            )
            .is_err(),
            "location 0 must miss rather than use location 1's asset"
        );

        let first_content = b"body { color: red; }";
        std::fs::create_dir_all(first_root.path().join("assets")).expect("first dirs");
        std::fs::write(first_root.path().join(relative_path), first_content)
            .expect("first location asset");
        let first_served = process_minify_request(
            &state,
            13,
            "site".to_string(),
            0,
            relative_path.to_string(),
            None,
        )
        .expect("first location serves its own asset");
        let CpuTaskResult::Minify {
            content: first_minified,
            ..
        } = first_served
        else {
            panic!("unexpected first-location task result")
        };
        assert_ne!(first_minified.as_slice(), content.as_slice());
        let first_metadata =
            std::fs::metadata(first_root.path().join(relative_path)).expect("first metadata");
        let first_version = minifier::source_version(
            first_metadata.modified().expect("first mtime"),
            first_metadata.len(),
            0,
            first_content,
        );
        assert_eq!(
            state.minifier_caches.read().expect("cache lock")["site"]
                .get(&key(relative_path, minifier::Encoding::None, first_version))
                .expect("location 0 cache entry")
                .content
                .as_ref(),
            first_minified.as_slice()
        );
        assert_ne!(first_version, expected_version);
        assert_eq!(
            state.minifier_caches.read().expect("cache lock")["site"]
                .get(&key(
                    relative_path,
                    minifier::Encoding::None,
                    expected_version
                ))
                .expect("location 1 cache entry")
                .content
                .as_ref(),
            content.as_slice()
        );
    }

    #[tokio::test]
    async fn unknown_location_fails_before_reading_any_location_root_and_counts_error() {
        let (recorder, counters) = TestRecorder::new();
        let _recorder_guard = metrics::set_default_local_recorder(&recorder);
        let root = tempfile::tempdir().expect("source root");
        std::fs::write(root.path().join("site.html"), b"not read")
            .expect("existing file makes accidental fallback detectable");
        let cache = Arc::new(MinifierCache::new(test_config(PathBuf::new())));
        let mut config_manager = crate::config::ConfigManager::new(PathBuf::new());
        config_manager.sites.insert(
            "site".to_string(),
            SiteConfig {
                r#static: SiteStaticConfig {
                    locations: vec![StaticLocation {
                        path: "/".to_string(),
                        root: root.path().to_string_lossy().into_owned(),
                        index: None,
                        try_files: None,
                        cache_ttl: None,
                        theme: None,
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let (stream, _peer) = tokio::net::UnixStream::pair().expect("ephemeral IPC pair");
        let state = CpuWorkerState {
            worker_id: 0,
            running: crate::RunningFlag::new(),
            stop_background_tasks: crate::DrainFlag::new(),
            ipc: Arc::new(tokio::sync::Mutex::new(
                synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(stream),
            )),
            config_manager: Arc::new(std::sync::RwLock::new(config_manager)),
            minifier_caches: Arc::new(std::sync::RwLock::new(HashMap::from([(
                "site".to_string(),
                cache.clone(),
            )]))),
            compression_queue: Arc::new(std::sync::RwLock::new(
                super::super::cpu_task::state::CompressionQueue::default(),
            )),
            compression_degraded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cpu_task_limiter: Arc::new(crate::worker::cpu_task::state::CpuTaskLimiter::new(
                CpuTaskLimits {
                    max_active_global: 1,
                    max_queue_global: 1,
                    max_active_per_site: 1,
                    max_queue_per_site: 1,
                    max_payload_bytes: 1024,
                    max_output_bytes: 1024,
                },
            )),
            yara_registry: None,
        };

        let error = process_minify_request(
            &state,
            13,
            "site".to_string(),
            4,
            "site.html".to_string(),
            None,
        )
        .expect_err("out-of-range identity is rejected");
        assert_eq!(
            error,
            "unknown CPU-task location identity 4; available locations: 1"
        );
        assert_eq!(cache.cache_bytes(), 0, "no cache entry was created");
        assert_eq!(
            read_counter(&counters, "cpu_task_unknown_location_total"),
            1
        );
    }

    #[test]
    fn resolve_under_root_rejects_untrusted_path_shapes() {
        let root = tempfile::tempdir().expect("temporary root");
        for requested in [
            "../etc/passwd",
            "a/../../b",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "C:/Windows/win.ini",
            "\\\\server\\share",
            "a\\0b",
            "..%2f..%2fetc%2fpasswd",
            "",
            "assets/.",
            "assets/..",
        ] {
            assert!(
                matches!(
                    resolve_under_root(root.path(), requested),
                    Err(TaskError::PathEscape { .. })
                ),
                "must reject {requested:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_under_root_rejects_symlink_escape_after_canonicalization() {
        let root = tempfile::tempdir().expect("temporary root");
        let outside = tempfile::tempdir().expect("temporary outside root");
        std::fs::write(outside.path().join("secret.txt"), b"secret").expect("outside file");
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape"))
            .expect("create escaping symlink");

        assert!(matches!(
            resolve_under_root(root.path(), "escape/secret.txt"),
            Err(TaskError::PathEscape {
                rejected_component: "canonical_target"
            })
        ));
    }

    #[test]
    fn bounded_cpu_source_read_resolves_and_reads_legitimate_nested_path() {
        let root = tempfile::tempdir().expect("temporary root");
        let source = root.path().join("assets/css/site.css");
        std::fs::create_dir_all(source.parent().expect("source parent")).expect("nested dirs");
        std::fs::write(&source, b"body { color: red; }").expect("source file");

        let resolved = resolve_under_root(root.path(), "assets/css/site.css").expect("resolved");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&source).expect("canonical source")
        );
        let read =
            read_source_under_root(root.path(), "assets/css/site.css").expect("bounded read");
        assert_eq!(read.content, b"body { color: red; }");
    }

    #[test]
    fn cpu_source_read_accepts_limit_and_rejects_one_byte_over() {
        let root = tempfile::tempdir().expect("temporary root");
        let exact = root.path().join("exact.bin");
        let exact_file = std::fs::File::create(&exact).expect("create exact-limit file");
        exact_file
            .set_len(CPU_TASK_MAX_SOURCE_BYTES)
            .expect("set exact-limit length");

        let read =
            read_source_under_root_with_limit(root.path(), "exact.bin", CPU_TASK_MAX_SOURCE_BYTES)
                .expect("exact-limit file is accepted");
        assert_eq!(read.file_len, CPU_TASK_MAX_SOURCE_BYTES);
        assert_eq!(read.content.len() as u64, CPU_TASK_MAX_SOURCE_BYTES);

        let over = root.path().join("over.bin");
        std::fs::File::create(&over)
            .expect("create over-limit file")
            .set_len(CPU_TASK_MAX_SOURCE_BYTES + 1)
            .expect("set over-limit length");
        assert!(matches!(
            read_source_under_root(root.path(), "over.bin"),
            Err(TaskError::TooLarge {
                actual_bytes,
                limit_bytes
            }) if actual_bytes == CPU_TASK_MAX_SOURCE_BYTES + 1
                && limit_bytes == CPU_TASK_MAX_SOURCE_BYTES
        ));
    }

    #[test]
    fn invalid_site_ids_fail_validation_before_filesystem_resolution() {
        for site_id in [
            "",
            "a/b",
            "a\\b",
            "site.name",
            "with space",
            "é",
            &"a".repeat(65),
        ] {
            assert!(matches!(
                validate_site_id(site_id),
                Err(TaskError::InvalidSite)
            ));
        }
        for site_id in ["a", "site_1", "site-1", &"a".repeat(64)] {
            assert!(
                validate_site_id(site_id).is_ok(),
                "valid site id: {site_id:?}"
            );
        }

        // An invalid identifier is rejected without asking the nonexistent
        // source root to resolve (which would otherwise yield an I/O error).
        assert!(matches!(
            validate_site_id("bad/site"),
            Err(TaskError::InvalidSite)
        ));
    }

    #[test]
    fn stale_source_gzip_variant_returns_bytes_from_new_content() {
        let cache = MinifierCache::new(test_config(PathBuf::new()));
        let old_content = b"<p>old revision</p>";
        let new_content = b"<p>new revision with different bytes</p>";
        let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let old_version = minifier::source_version(mtime, old_content.len() as u64, 0, old_content);
        let new_version = minifier::source_version(mtime, new_content.len() as u64, 0, new_content);
        let old = cache
            .get_or_create_compressed("site", "/index.html", old_content, "gzip", old_version)
            .expect("old gzip");
        let fresh = cache
            .get_or_create_compressed("site", "/index.html", new_content, "gzip", new_version)
            .expect("new gzip");
        let expected = MinifierCache::new(test_config(PathBuf::new()))
            .get_or_create_compressed("site", "/index.html", new_content, "gzip", new_version)
            .expect("fresh-cache gzip");

        assert_ne!(old_version, new_version);
        assert_ne!(old, fresh);
        assert_eq!(fresh, expected);
        assert!(cache
            .get(&key("/index.html", minifier::Encoding::Gzip, new_version))
            .is_some());
    }

    #[test]
    fn stale_source_brotli_variant_returns_bytes_from_new_content() {
        let cache = MinifierCache::new(test_config(PathBuf::new()));
        let old_content = b"<p>old revision</p>";
        let new_content = b"<p>new revision with different bytes</p>";
        let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let old_version = minifier::source_version(mtime, old_content.len() as u64, 0, old_content);
        let new_version = minifier::source_version(mtime, new_content.len() as u64, 0, new_content);
        let old = cache
            .get_or_create_compressed("site", "/index.html", old_content, "br", old_version)
            .expect("old brotli");
        let fresh = cache
            .get_or_create_compressed("site", "/index.html", new_content, "br", new_version)
            .expect("new brotli");
        let expected = MinifierCache::new(test_config(PathBuf::new()))
            .get_or_create_compressed("site", "/index.html", new_content, "br", new_version)
            .expect("fresh-cache brotli");

        assert_ne!(old_version, new_version);
        assert_ne!(old, fresh);
        assert_eq!(fresh, expected);
        assert!(cache
            .get(&key("/index.html", minifier::Encoding::Br, new_version))
            .is_some());
    }

    #[test]
    fn same_second_rewrite_with_different_size_changes_source_version() {
        let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(42);
        let first = b"a";
        let rewrite = b"rewritten content";
        let first_version = minifier::source_version(mtime, first.len() as u64, 0, first);
        let rewrite_version = minifier::source_version(mtime, rewrite.len() as u64, 0, rewrite);

        assert_ne!(first_version, rewrite_version);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn worker_minify_request_does_not_write_cache_files_and_sweep_removes_legacy_file() {
        let root = tempfile::tempdir().expect("temp source root");
        let source = root.path().join("index.html");
        std::fs::write(&source, b"<html>worker source</html>").expect("source write");
        let cache_dir = root.path().join("cache/minified/site");
        let static_config = SiteStaticConfig {
            locations: vec![StaticLocation {
                path: "/".to_string(),
                root: root.path().to_string_lossy().into_owned(),
                index: None,
                try_files: None,
                cache_ttl: None,
                theme: None,
            }],
            ..Default::default()
        };
        let mut config_manager = crate::config::ConfigManager::new(root.path().to_path_buf());
        config_manager.sites.insert(
            "site".to_string(),
            SiteConfig {
                r#static: static_config,
                ..Default::default()
            },
        );
        let cache = Arc::new(MinifierCache::new(test_config(cache_dir.clone())));
        let caches = Arc::new(std::sync::RwLock::new(HashMap::from([(
            "site".to_string(),
            cache,
        )])));
        let (stream, _peer) = tokio::net::UnixStream::pair().expect("IPC pair");
        let state = CpuWorkerState {
            worker_id: 0,
            running: crate::RunningFlag::new(),
            stop_background_tasks: crate::DrainFlag::new(),
            ipc: Arc::new(tokio::sync::Mutex::new(
                synvoid_ipc::ipc_transport::IpcStream::from_unix_stream(stream),
            )),
            config_manager: Arc::new(std::sync::RwLock::new(config_manager)),
            minifier_caches: caches,
            compression_queue: Arc::new(std::sync::RwLock::new(
                super::super::cpu_task::state::CompressionQueue::default(),
            )),
            compression_degraded: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cpu_task_limiter: Arc::new(crate::worker::cpu_task::state::CpuTaskLimiter::new(
                CpuTaskLimits {
                    max_active_global: 1,
                    max_queue_global: 1,
                    max_active_per_site: 1,
                    max_queue_per_site: 1,
                    max_payload_bytes: 1024,
                    max_output_bytes: 1024,
                },
            )),
            yara_registry: None,
        };

        assert_eq!(
            process_minify_request(
                &state,
                0,
                "bad/site".to_string(),
                0,
                "assets/css/site.css".to_string(),
                None,
            )
            .expect_err("invalid ID must be rejected before cache/config/filesystem access"),
            "invalid CPU-task site identifier"
        );
        let result = process_minify_request(
            &state,
            1,
            "site".to_string(),
            0,
            "index.html".to_string(),
            None,
        )
        .expect("minify request");
        assert!(matches!(result, CpuTaskResult::Minify { .. }));
        assert!(!cache_dir.exists(), "worker must not write its disk cache");

        std::fs::create_dir_all(cache_dir.join("site")).expect("legacy subtree");
        let legacy_file = cache_dir.join("site/index.html");
        std::fs::write(&legacy_file, b"legacy").expect("legacy file");
        let removed =
            sweep_legacy_site_cache(&test_config(cache_dir.clone()), "site").expect("legacy sweep");
        assert_eq!(removed, 1);
        assert!(!legacy_file.exists());
    }

    #[test]
    fn startup_sweep_removes_legacy_cache_for_disabled_site() {
        let temp = tempfile::tempdir().expect("temp cache root");
        let legacy_dir = temp.path().join("minified/disabled/disabled");
        std::fs::create_dir_all(&legacy_dir).expect("legacy dir");
        let legacy_file = legacy_dir.join("index.html");
        std::fs::write(&legacy_file, b"legacy").expect("legacy file");

        let mut disabled_config = test_config(temp.path().join("minified/disabled"));
        disabled_config.enabled = false;
        let configs = HashMap::from([("disabled".to_string(), disabled_config)]);
        sweep_legacy_site_caches(&configs);

        assert!(!legacy_file.exists());
    }

    #[test]
    fn reload_replaces_changed_config_and_drops_removed_site_cache() {
        let initial_config = test_config(PathBuf::from("/cache/site"));
        let mut changed_config = test_config(PathBuf::from("/cache/site"));
        changed_config.gzip_level += 1;
        let retained_config = test_config(PathBuf::from("/cache/retained"));
        let original = Arc::new(MinifierCache::new(initial_config));
        let retained = Arc::new(MinifierCache::new(test_config(PathBuf::from(
            "/cache/retained",
        ))));
        let removed = Arc::new(MinifierCache::new(test_config(PathBuf::from(
            "/cache/removed",
        ))));
        let mut caches = HashMap::from([
            ("changed".to_string(), original.clone()),
            ("retained".to_string(), retained.clone()),
            ("removed".to_string(), removed),
        ]);
        let desired = HashMap::from([
            ("changed".to_string(), changed_config),
            ("retained".to_string(), retained_config),
        ]);

        reconcile_minifier_caches(&mut caches, desired, &HashSet::new());

        assert!(!Arc::ptr_eq(&caches["changed"], &original));
        assert!(Arc::ptr_eq(&caches["retained"], &retained));
        assert!(!caches.contains_key("removed"));
    }

    #[test]
    fn reload_replaces_a_changed_byte_budget() {
        let original = Arc::new(MinifierCache::new(test_config(PathBuf::from(
            "/cache/site",
        ))));
        let mut changed_config = test_config(PathBuf::from("/cache/site"));
        changed_config.cache_max_bytes += 1;
        let changed_bytes = changed_config.cache_max_bytes;
        let mut caches = HashMap::from([("site".to_string(), original.clone())]);
        let desired = HashMap::from([("site".to_string(), changed_config)]);

        reconcile_minifier_caches(&mut caches, desired, &HashSet::new());

        assert!(!Arc::ptr_eq(&caches["site"], &original));
        assert_eq!(caches["site"].config().cache_max_bytes, changed_bytes);
    }

    #[test]
    fn cache_byte_budget_evicts_to_bound_and_rejects_oversized_entry() {
        let mut config = test_config(PathBuf::new());
        config.cache_max_bytes = 5;
        let cache = MinifierCache::new(config);
        let first_key = key("/first", minifier::Encoding::None, 1);
        let second_key = key("/second", minifier::Encoding::None, 1);
        cache.insert(first_key.clone(), test_entry(b"123"));
        cache.insert(second_key.clone(), test_entry(b"456"));

        assert!(cache.cache_bytes() <= 5);
        assert!(cache.get(&first_key).is_none());
        assert!(cache.get(&second_key).is_some());
        assert_eq!(cache.cache_evictions(), 1);

        let oversized_key = key("/oversized", minifier::Encoding::None, 1);
        cache.insert(oversized_key.clone(), test_entry(b"123456"));
        assert!(cache.get(&oversized_key).is_none());
        assert_eq!(cache.cache_bytes(), 3);
        assert_eq!(cache.cache_entries_too_large(), 1);
    }

    #[test]
    fn cold_cache_miss_increments_miss_counter() {
        let cache = MinifierCache::new(test_config(PathBuf::new()));
        assert!(cache
            .get(&key("/cold", minifier::Encoding::None, 1))
            .is_none());
        assert_eq!(cache.cache_misses(), 1);
    }
}
