use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock as TokioRwLock;

// Phase 03 disposition: this FileManager module is **unmounted** —
// `create_file_manager_router` has no caller — so it is not a live YARA lane.
// Its upload backend intentionally stays on the in-process executor through
// the `MalwareScanner::with_yara` compatibility constructor (bundled rules).
// If the router is ever mounted, the backend must take the same
// `YaraExecutor` seam as the upload path (`UploadValidator::new_with_executor`)
// instead of building its own scanner, or the operator-selected
// `defaults.upload.yara_execution` would be silently ignored here.

use crate::admin::verify_admin_token_async;
use crate::config::ConfigManager;
use synvoid_static_files::file_manager::{FileManager, FileManagerSecurityBackend};

/// Production upload-security backend over `synvoid-upload` types.
///
/// Composition-root adapter: owns the concrete `MalwareScanner` (with bundled
/// YARA rules when `scan_on_upload`) and `UploadRateLimiter`, plus content
/// MIME detection via the upload signature registry. `synvoid-static-files`
/// consumes only the narrow `FileManagerSecurityBackend` trait so the domain
/// crate stays free of the upload → mesh → proxy → static-files cycle.
pub struct UploadFileManagerBackend {
    scanner: synvoid_upload::malware_scanner::MalwareScanner,
    rate_limiter: synvoid_upload::rate_limit::UploadRateLimiter,
}

impl UploadFileManagerBackend {
    pub fn new(
        scan_on_upload: bool,
        rate_config: synvoid_upload::rate_limit::RateLimitConfig,
    ) -> Self {
        let scanner = if scan_on_upload {
            match synvoid_upload::yara_scanner::YaraScanner::new(
                synvoid_upload::yara_scanner::YaraRulesSource::Bundled,
            ) {
                Ok(yara) => synvoid_upload::malware_scanner::MalwareScanner::with_yara(Some(yara)),
                Err(e) => {
                    tracing::warn!(
                        "Failed to create YARA scanner for FileManager: {}, using built-in rules only",
                        e
                    );
                    synvoid_upload::malware_scanner::MalwareScanner::new()
                }
            }
        } else {
            synvoid_upload::malware_scanner::MalwareScanner::with_yara(None)
        };
        Self {
            scanner,
            rate_limiter: synvoid_upload::rate_limit::UploadRateLimiter::new(rate_config),
        }
    }
}

#[async_trait::async_trait]
impl FileManagerSecurityBackend for UploadFileManagerBackend {
    async fn scan_upload_bytes(&self, data: &[u8]) -> Result<Vec<String>, String> {
        self.scanner
            .scan_bytes(data)
            .await
            .map(|result| result.matched_rule_names())
            .map_err(|e| e.to_string())
    }

    fn check_upload_rate_allowed(&self, client_key: &str, bytes: u64) -> bool {
        self.rate_limiter
            .check_rate_limit(client_key, bytes)
            .is_allowed()
    }

    fn detect_content_mime_types(&self, data: &[u8]) -> Vec<String> {
        synvoid_upload::signature::global_signature_registry()
            .detect(data)
            .map(|m| {
                m.detected_mime_types
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn yara_rule_version(&self) -> Option<String> {
        self.scanner.get_yara_version()
    }
}

#[derive(Debug, Serialize)]
struct ApiResponse<T> {
    success: bool,
    data: Option<T>,
    error: Option<String>,
}

impl<T> ApiResponse<T> {
    fn success(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    // SAFETY_REASON: Future use - error response helper
    #[allow(dead_code)]
    fn error(message: String) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(message),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct FileManagerQuery {
    pub path: Option<String>,
    pub recursive: Option<bool>,
    pub query: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CreateDirectoryRequest {
    pub path: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RenameRequest {
    pub old_path: String,
    pub new_path: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SetPermissionsRequest {
    pub path: String,
    pub mode: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ExtractArchiveRequest {
    pub archive_path: String,
    pub dest_path: String,
}

#[derive(Clone)]
struct FileManagerState {
    // SAFETY_REASON: Debugging - stored for introspection
    #[allow(dead_code)]
    config: Arc<TokioRwLock<ConfigManager>>,
    file_manager: Arc<FileManager>,
    admin_token_hash: String,
}

async fn require_auth(state: &FileManagerState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let token = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|auth| auth.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;

    match verify_admin_token_async(token, &state.admin_token_hash).await {
        synvoid_admin::auth::AdminTokenResult::Valid { .. } => {}
        synvoid_admin::auth::AdminTokenResult::Busy => return Err(StatusCode::SERVICE_UNAVAILABLE),
        synvoid_admin::auth::AdminTokenResult::Invalid => return Err(StatusCode::UNAUTHORIZED),
    }

    Ok(())
}

async fn list_handler(
    State(state): State<Arc<FileManagerState>>,
    Query(params): Query<FileManagerQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let path = params.path.unwrap_or_else(|| "/".to_string());

    let result = state
        .file_manager
        .list_directory(&path)
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(result)))
}

async fn read_handler(
    State(state): State<Arc<FileManagerState>>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let path = format!("/{}", path);
    let data = state.file_manager.read_file(&path).await.map_err(|e| {
        http::StatusCode::from_u16(e.status_code())
            .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
    })?;

    let ext = std::path::Path::new(&path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("bin");

    let mime = crate::mime::MIME_REGISTRY
        .read()
        .get_mime_for_extension(ext)
        .unwrap_or_else(|| "application/octet-stream".to_string());

    Ok((StatusCode::OK, [("Content-Type", mime)], data))
}

async fn write_handler(
    State(state): State<Arc<FileManagerState>>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let path = format!("/{}", path);

    state
        .file_manager
        .write_file(&path, body.to_vec())
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(
        serde_json::json!({ "path": path }),
    )))
}

async fn delete_handler(
    State(state): State<Arc<FileManagerState>>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let path = format!("/{}", path);

    state.file_manager.delete(&path).await.map_err(|e| {
        http::StatusCode::from_u16(e.status_code())
            .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
    })?;

    Ok(Json(ApiResponse::success(
        serde_json::json!({ "deleted": path }),
    )))
}

#[axum::debug_handler]
async fn mkdir_handler(
    State(state): State<Arc<FileManagerState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateDirectoryRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    state
        .file_manager
        .create_directory(&payload.path)
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(
        serde_json::json!({ "created": payload.path }),
    )))
}

#[axum::debug_handler]
async fn rename_handler(
    State(state): State<Arc<FileManagerState>>,
    headers: HeaderMap,
    Json(payload): Json<RenameRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    state
        .file_manager
        .rename(&payload.old_path, &payload.new_path)
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(serde_json::json!({
        "old_path": payload.old_path,
        "new_path": payload.new_path
    }))))
}

#[allow(dead_code)]
async fn get_permissions_handler(
    State(state): State<Arc<FileManagerState>>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let path = format!("/{}", path);

    let permissions = state
        .file_manager
        .get_permissions(&path)
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(permissions)))
}

#[axum::debug_handler]
async fn set_permissions_handler(
    State(state): State<Arc<FileManagerState>>,
    headers: HeaderMap,
    Json(payload): Json<SetPermissionsRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    state
        .file_manager
        .set_permissions(&payload.path, payload.mode)
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(
        serde_json::json!({ "path": payload.path, "mode": payload.mode }),
    )))
}

async fn search_handler(
    State(state): State<Arc<FileManagerState>>,
    Query(params): Query<FileManagerQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let query = params.query.ok_or(StatusCode::BAD_REQUEST)?;
    let path = params.path.unwrap_or_else(|| "/".to_string());

    let result = state
        .file_manager
        .search(&query, &path)
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(result)))
}

async fn upload_handler(
    State(state): State<Arc<FileManagerState>>,
    Query(params): Query<FileManagerQuery>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let filename = headers
        .get("X-Filename")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;

    let dest_path = params.path.unwrap_or_else(|| "/".to_string());

    let entry = state
        .file_manager
        .upload_file(&dest_path, filename, body.to_vec())
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(entry)))
}

#[axum::debug_handler]
async fn extract_handler(
    State(state): State<Arc<FileManagerState>>,
    headers: HeaderMap,
    Json(payload): Json<ExtractArchiveRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    require_auth(&state, &headers).await?;

    let extracted = state
        .file_manager
        .extract_archive(&payload.archive_path, &payload.dest_path)
        .await
        .map_err(|e| {
            http::StatusCode::from_u16(e.status_code())
                .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR)
        })?;

    Ok(Json(ApiResponse::success(serde_json::json!({
        "extracted": extracted.len(),
        "files": extracted
    }))))
}

pub fn create_file_manager_router(
    config: Arc<TokioRwLock<ConfigManager>>,
    file_manager: Arc<FileManager>,
    admin_token_hash: String,
) -> Router {
    let state = FileManagerState {
        config,
        file_manager,
        admin_token_hash,
    };

    Router::new()
        .route("/list", get(list_handler))
        .route("/read/*path", get(read_handler))
        .route("/write/*path", put(write_handler))
        .route("/delete/*path", delete(delete_handler))
        .route("/mkdir", post(mkdir_handler))
        .route("/rename", post(rename_handler))
        .route("/permissions/*path", get(get_permissions_handler))
        .route("/permissions", put(set_permissions_handler))
        .route("/search", get(search_handler))
        .route("/upload", post(upload_handler))
        .route("/extract", post(extract_handler))
        .with_state(Arc::new(state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use synvoid_static_files::file_manager::{AllowAllSecurityBackend, FileManagerConfig};

    #[tokio::test]
    async fn test_file_manager_creation() {
        let config = FileManagerConfig {
            enabled: true,
            root_path: PathBuf::from("/tmp"),
            max_file_size: 1024 * 1024,
            blocked_extensions: vec!["exe".to_string()],
            allowed_extensions: vec![],
            allowed_mime_types: vec![],
            scan_on_upload: false,
            allow_hidden_files: false,
            allow_symlinks: false,
            archive_max_depth: 3,
            archive_max_size: 100 * 1024 * 1024,
        };

        let fm = FileManager::new(config, Arc::new(AllowAllSecurityBackend));
        assert!(fm.config().enabled);
    }

    #[tokio::test]
    async fn test_upload_backend_reports_yara_version() {
        let backend = UploadFileManagerBackend::new(
            true,
            synvoid_upload::rate_limit::RateLimitConfig::default(),
        );
        // Bundled YARA rules compile to an `init-<hash>` generation.
        assert!(backend.yara_rule_version().is_some());

        let backend_no_scan = UploadFileManagerBackend::new(
            false,
            synvoid_upload::rate_limit::RateLimitConfig::default(),
        );
        assert_eq!(backend_no_scan.yara_rule_version(), None);
    }
}
