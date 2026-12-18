pub mod client;
pub mod directory;
pub mod file_manager;
pub mod image_poisoning;
pub mod image_rights;
pub mod minifier;

pub use image_rights::{apply_image_rights_marking, invalidate_image_rights_cache_for_site};

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use metrics::{counter, histogram};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use synvoid_config::site::{SiteStaticConfig, SiteStaticThemeConfig};
#[cfg(feature = "mesh")]
use synvoid_config::{MeshCompressionConfig, MeshImageProtectionConfig, MeshMinificationConfig};
#[cfg(not(feature = "mesh"))]
pub type MeshCompressionConfig = ();
#[cfg(not(feature = "mesh"))]
pub type MeshImageProtectionConfig = ();
#[cfg(not(feature = "mesh"))]
pub type MeshMinificationConfig = ();
use minifier::MinifierCache;
use synvoid_app_handlers::mime::MIME_REGISTRY;
use synvoid_theme::ThemeConfig;

#[derive(Clone)]
pub struct NormalizedLocation {
    /// Index of this location within the site's configured `locations` list.
    /// The handler passes it to the CPU worker so source lookup and cache
    /// identity use the exact location matched for this request.
    pub identity: usize,
    pub url_prefix: String,
    pub fs_root: PathBuf,
    pub index: Option<String>,
    pub try_files: Vec<String>,
    pub cache_ttl: Option<u64>,
    pub theme: Option<SiteStaticThemeConfig>,
}

/// Effective filesystem root for one configured static location.
///
/// A location with an empty `root` means "under the site's `default_root`",
/// joined with the location's URL prefix. The handler has always resolved it
/// that way; the CPU worker must apply the same rule, or a request served from
/// a default-root location is offloaded against an empty path (the worker's
/// working directory) and either fails or reads different bytes.
///
/// This is the single source of truth for that rule: `StaticFileHandler::new`
/// and the CPU worker both call it.
pub fn effective_location_root(
    location: &synvoid_config::site::StaticLocation,
    default_root: Option<&str>,
) -> Result<PathBuf, String> {
    if !location.root.is_empty() {
        return Ok(PathBuf::from(&location.root));
    }
    let Some(default_root) = default_root else {
        return Err(format!("No root specified for location {}", location.path));
    };
    Ok(PathBuf::from(default_root).join(location.path.trim_start_matches('/')))
}

#[derive(Clone)]
pub struct StaticFileHandler {
    config: Arc<SiteStaticConfig>,
    locations: Vec<NormalizedLocation>,
    gzip_types: Vec<String>,
    max_file_size: u64,
    gzip_level: u32,
    gzip_min_size: usize,
    allow_symlinks: bool,
    block_hidden_files: bool,
    enable_compression: bool,
    gzip_on_the_fly: bool,
    directory_listing: bool,
    default_cache_ttl: Option<u64>,
    site_id: String,
    minified_cache_dir: Option<PathBuf>,
    enable_zero_copy: bool,
    mesh_image_protection: Option<MeshImageProtectionConfig>,
    mesh_compression: Option<MeshCompressionConfig>,
    mesh_minification: Option<MeshMinificationConfig>,
    theme_config: ThemeConfig,
    directory_template_path: Option<String>,
    minifier_client: Option<client::MinifierClient>,
    #[allow(dead_code)]
    image_rights_config: Option<MeshImageProtectionConfig>,
}

#[derive(Debug, thiserror::Error)]
pub enum StaticError {
    #[error("File not found: {0}")]
    NotFound(String),
    #[error("Forbidden: {0}")]
    Forbidden(String),
    #[error("Directory listing disabled")]
    DirectoryListingDisabled,
    #[error("Bad request: {0}")]
    BadRequest(String),
    #[error("File too large: {0}")]
    FileTooLarge(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

impl StaticError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            StaticError::NotFound(_) => StatusCode::NOT_FOUND,
            StaticError::Forbidden(_) => StatusCode::FORBIDDEN,
            StaticError::DirectoryListingDisabled => StatusCode::FORBIDDEN,
            StaticError::BadRequest(_) => StatusCode::BAD_REQUEST,
            StaticError::FileTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            StaticError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

pub enum StaticResponseBody {
    InMemory(Bytes),
    Buffered(Bytes),
}

pub struct StaticResponse {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: StaticResponseBody,
}

impl StaticResponse {
    pub fn into_bytes(self) -> Bytes {
        match self.body {
            StaticResponseBody::InMemory(b) => b,
            StaticResponseBody::Buffered(b) => b,
        }
    }
}

impl StaticFileHandler {
    pub fn new(config: SiteStaticConfig, theme_config: ThemeConfig) -> Result<Self, String> {
        Self::new_with_minifier(
            config,
            String::new(),
            None,
            None,
            None,
            None,
            None,
            None,
            theme_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::clone_on_copy)]
    pub fn new_with_minifier(
        config: SiteStaticConfig,
        site_id: String,
        _minifier_cache: Option<Arc<MinifierCache>>,
        minifier_client: Option<client::MinifierClient>,
        _async_minifier_client: Option<client::AsyncMinifierClient>,
        mesh_image_protection: Option<MeshImageProtectionConfig>,
        mesh_compression: Option<MeshCompressionConfig>,
        mesh_minification: Option<MeshMinificationConfig>,
        theme_config: ThemeConfig,
    ) -> Result<Self, String> {
        let enabled = config.enabled.unwrap_or(false);
        let gzip_level = config.gzip_level.unwrap_or(5);
        let gzip_min_size = config.gzip_min_size.unwrap_or(256);
        let default_cache_ttl = config.default_cache_ttl;
        let allow_symlinks = config.allow_symlinks.unwrap_or(false);
        let block_hidden_files = config.block_hidden_files.unwrap_or(true);
        let enable_compression = config.enable_compression.unwrap_or(true);
        let gzip_on_the_fly = config.gzip_on_the_fly.unwrap_or(true);
        let directory_listing = config.directory_listing.unwrap_or(false);
        let directory_template_path = config
            .theme
            .as_ref()
            .and_then(|t| t.directory_template_path.clone());

        let config_clone = config.clone();

        if !enabled {
            let minified_cache_dir = config.minified_dir.as_ref().map(|_d| {
                let global_cache_dir = std::env::var("SYNVOID_CACHE_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/var/cache/synvoid"));
                global_cache_dir.join("minified").join(&site_id)
            });

            return Ok(Self {
                config: Arc::new(config),
                locations: vec![],
                gzip_types: vec![],
                max_file_size: 100 * 1024 * 1024,
                gzip_level: 5,
                gzip_min_size: 256,
                allow_symlinks: false,
                block_hidden_files: true,
                enable_compression: true,
                gzip_on_the_fly: true,
                directory_listing: false,
                default_cache_ttl: None,
                site_id,
                minified_cache_dir,
                enable_zero_copy: false,
                mesh_image_protection: mesh_image_protection.clone(),
                mesh_compression,
                mesh_minification,
                theme_config,
                directory_template_path: None,
                minifier_client,
                image_rights_config: mesh_image_protection,
            });
        }

        let mut locations = Vec::new();

        for (identity, loc) in config.locations.iter().enumerate() {
            let root = effective_location_root(loc, config.default_root.as_deref())?;

            if !root.exists() {
                tracing::warn!("Static root does not exist: {:?}", root);
                continue;
            }

            locations.push(NormalizedLocation {
                identity,
                url_prefix: loc.path.clone(),
                fs_root: root,
                index: loc.index.clone(),
                try_files: loc
                    .try_files
                    .clone()
                    .unwrap_or_else(|| vec!["$uri".to_string()]),
                cache_ttl: loc.cache_ttl,
                theme: loc.theme.clone(),
            });
        }

        let max_file_size = config
            .max_file_size
            .as_ref()
            .and_then(|s| parse_size(s))
            .unwrap_or(100 * 1024 * 1024);

        let gzip_types = config.gzip_types.clone().unwrap_or_else(default_gzip_types);

        let minified_cache_dir = config.minified_dir.as_ref().map(|_d| {
            let global_cache_dir = std::env::var("SYNVOID_CACHE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/var/cache/synvoid"));
            global_cache_dir.join("minified").join(&site_id)
        });

        Ok(Self {
            config: Arc::new(config_clone),
            locations,
            gzip_types,
            max_file_size,
            gzip_level,
            gzip_min_size,
            allow_symlinks,
            block_hidden_files,
            enable_compression,
            gzip_on_the_fly,
            directory_listing,
            default_cache_ttl,
            site_id,
            minified_cache_dir,
            enable_zero_copy: cfg!(unix),
            mesh_image_protection: mesh_image_protection.clone(),
            mesh_compression,
            mesh_minification,
            theme_config,
            directory_template_path,
            minifier_client,
            image_rights_config: mesh_image_protection,
        })
    }

    pub fn is_enabled(&self) -> bool {
        !self.locations.is_empty()
    }

    pub fn with_mesh_config(
        mut self,
        image_protection: Option<MeshImageProtectionConfig>,
        compression: Option<MeshCompressionConfig>,
        minification: Option<MeshMinificationConfig>,
    ) -> Self {
        self.mesh_image_protection = image_protection;
        self.mesh_compression = compression;
        self.mesh_minification = minification;
        self
    }

    pub fn get_matching_location(&self, path: &str) -> Option<&NormalizedLocation> {
        self.locations
            .iter()
            .filter(|loc| path.starts_with(&loc.url_prefix))
            .max_by_key(|loc| loc.url_prefix.len())
    }

    pub async fn serve(
        &self,
        path: &str,
        method: &Method,
        accept_encoding: Option<&str>,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
        range_header: Option<&str>,
    ) -> Result<StaticResponse, StaticError> {
        counter!("synvoid.static.requests").increment(1);

        let location = self
            .get_matching_location(path)
            .ok_or_else(|| StaticError::NotFound(path.to_string()))?;

        let relative_path = path
            .strip_prefix(&location.url_prefix)
            .unwrap_or(path)
            .trim_start_matches('/');

        // The mount URL has no relative path. Route its configured index
        // through the same confinement and response handling as a direct file.
        let mount_index =
            relative_path.is_empty() && (method == Method::GET || method == Method::HEAD);
        let relative_path = if mount_index {
            location.index.as_deref().ok_or_else(|| {
                StaticError::NotFound("no index configured for static mount".to_string())
            })?
        } else {
            relative_path
        };
        let resolved = self.resolve_path(location, relative_path).await?;
        let metadata = tokio::fs::metadata(&resolved).await.map_err(|e| {
            tracing::debug!("Failed to get metadata for {}: {}", resolved.display(), e);
            StaticError::NotFound(path.to_string())
        })?;

        if mount_index && !metadata.is_file() {
            return Err(StaticError::NotFound(
                "static mount index is not a file".to_string(),
            ));
        }
        if metadata.is_dir() {
            return self
                .serve_directory(path, location, &resolved, accept_encoding)
                .await;
        }

        if metadata.len() > self.max_file_size {
            histogram!("synvoid.static.file_too_large").record(metadata.len() as f64);
            return Err(StaticError::FileTooLarge(format!(
                "File exceeds max size of {} bytes",
                self.max_file_size
            )));
        }

        let mut response = self
            .serve_file(
                &resolved,
                metadata,
                path,
                location,
                accept_encoding,
                if_none_match,
                if_modified_since,
                range_header,
            )
            .await?;

        // HEAD carries the headers a GET would produce, including the length
        // the body *would* have, but no body (RFC 9110 9.3.2). `serve_file`
        // derives `Content-Length` from the body it returns, so only the body
        // is dropped here.
        if method == Method::HEAD {
            response.body = StaticResponseBody::InMemory(Bytes::from_static(&[]));
        }
        Ok(response)
    }

    async fn resolve_path(
        &self,
        location: &NormalizedLocation,
        relative_path: &str,
    ) -> Result<PathBuf, StaticError> {
        if relative_path.is_empty() || relative_path == "/" {
            return Err(StaticError::NotFound("empty path".to_string()));
        }

        let full_path = location.fs_root.join(relative_path);

        let canonical = tokio::fs::canonicalize(&full_path).await.map_err(|e| {
            tracing::debug!(
                path = %full_path.display(),
                allow_symlinks = self.allow_symlinks,
                error = %e,
                "Static file path could not be canonicalized"
            );
            StaticError::NotFound(relative_path.to_string())
        })?;

        let canonical_root = tokio::fs::canonicalize(&location.fs_root)
            .await
            .map_err(|e| {
                StaticError::Internal(format!(
                    "static file root could not be canonicalized: {}",
                    e
                ))
            })?;

        if !canonical.starts_with(&canonical_root) {
            tracing::warn!(
                "Path traversal attempt: {} -> {} (root: {})",
                relative_path,
                canonical.display(),
                canonical_root.display()
            );
            return Err(StaticError::Forbidden(
                "path traversal not allowed".to_string(),
            ));
        }
        let full_path = canonical;

        if self.block_hidden_files {
            for component in full_path.components() {
                let name = component.as_os_str().to_string_lossy();
                if name.starts_with('.') && name != ".htaccess" {
                    return Err(StaticError::Forbidden(format!(
                        "hidden file not allowed: {}",
                        name
                    )));
                }
            }
        }

        Ok(full_path)
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_file(
        &self,
        path: &Path,
        metadata: std::fs::Metadata,
        _url_path: &str,
        location: &NormalizedLocation,
        accept_encoding: Option<&str>,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
        range_header: Option<&str>,
    ) -> Result<StaticResponse, StaticError> {
        let mtime = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let file_size = metadata.len();
        // The handler can return more than one encoding whenever compression or
        // minification is possible, so `Vary` accompanies every response rather
        // than only the compressed ones: emitting it only there lets a shared
        // cache hand a gzip body to a client that asked for identity.
        let vary =
            self.enable_compression || self.gzip_on_the_fly || self.minifier_client.is_some();

        if let Some(range_spec) = range_header {
            if let Some((start, end)) = Self::parse_range(range_spec, file_size) {
                let file = tokio::fs::File::open(path)
                    .await
                    .map_err(|e| StaticError::Internal(e.to_string()))?;

                let mut file = tokio::io::BufReader::new(file);
                let mut buffer = Vec::new();
                let mut remaining = end - start + 1;
                let mut to_skip = start;

                while remaining > 0 {
                    let buf_size = std::cmp::min(8192, remaining as usize);
                    let mut buf = vec![0u8; buf_size];
                    let n = file
                        .read(&mut buf)
                        .await
                        .map_err(|e| StaticError::Internal(e.to_string()))?;
                    if n == 0 {
                        break;
                    }
                    if to_skip > 0 {
                        let skip = std::cmp::min(to_skip as usize, n);
                        buf = buf[skip..].to_vec();
                        to_skip -= skip as u64;
                        if buf.is_empty() {
                            continue;
                        }
                    }
                    let take = std::cmp::min(buf.len(), remaining as usize);
                    buffer.extend_from_slice(&buf[..take]);
                    remaining -= take as u64;
                }

                let body_len = buffer.len() as u64;
                let mut headers = Vec::new();
                headers.push((
                    "Content-Type".to_string(),
                    MIME_REGISTRY
                        .read()
                        .get_mime_for_extension(
                            path.extension().and_then(|e| e.to_str()).unwrap_or(""),
                        )
                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                ));
                headers.push(("Content-Length".to_string(), body_len.to_string()));
                headers.push((
                    "Content-Range".to_string(),
                    format!("bytes {}-{}/{}", start, end, file_size),
                ));
                headers.push(("Accept-Ranges".to_string(), "bytes".to_string()));
                if let Ok(mtime_str) = httpdate_fmt_http_date(mtime) {
                    headers.push(("Last-Modified".to_string(), mtime_str));
                }
                // A 206 identifies the resource, not the slice: its validator
                // would have to be the digest of the whole identity entity, so
                // `ETag` is omitted rather than derived from source metadata.
                if vary {
                    headers.push(("Vary".to_string(), "Accept-Encoding".to_string()));
                }

                return Ok(StaticResponse {
                    status: StatusCode::PARTIAL_CONTENT,
                    headers,
                    body: StaticResponseBody::InMemory(Bytes::from(buffer)),
                });
            }
        }

        let body = tokio::fs::read(path).await.map_err(|e| {
            tracing::error!("Failed to read file {}: {}", path.display(), e);
            StaticError::Internal(e.to_string())
        })?;

        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let mime_type = MIME_REGISTRY
            .read()
            .get_mime_for_extension(extension)
            .unwrap_or_else(|| "application/octet-stream".to_string());

        // `Content-Length` and `ETag` are deliberately absent: they describe a
        // representation, and the representation is not chosen until below.
        // Every branch hands the bytes it will serve to `finish`.
        let mut headers = Vec::new();
        headers.push(("Content-Type".to_string(), mime_type.clone()));

        if let Ok(mtime_str) = httpdate_fmt_http_date(mtime) {
            headers.push(("Last-Modified".to_string(), mtime_str));
        }

        let cache_ttl = location
            .cache_ttl
            .or(self.default_cache_ttl)
            .unwrap_or(3600);
        headers.push((
            "Cache-Control".to_string(),
            format!("public, max-age={}", cache_ttl),
        ));

        let use_precompressed = self.enable_compression;
        let use_gzip_otf = self.gzip_on_the_fly;

        if let Some(encoding) = accept_encoding {
            if use_precompressed {
                let br_path = path.with_extension(format!("{}.br", extension));
                let gz_path = path.with_extension(format!("{}.gz", extension));

                if encoding.contains("br") {
                    if let Some(compressed) = read_fresh_sidecar(&br_path, Some(mtime)).await? {
                        histogram!("synvoid.static.served_compressed").record(1.0);
                        return Ok(Self::finish(
                            &headers,
                            compressed,
                            Some("br"),
                            if_none_match,
                            if_modified_since,
                            mtime,
                            vary,
                            self.enable_zero_copy,
                        ));
                    }
                }

                if encoding.contains("gzip") {
                    if let Some(compressed) = read_fresh_sidecar(&gz_path, Some(mtime)).await? {
                        histogram!("synvoid.static.served_compressed").record(1.0);
                        return Ok(Self::finish(
                            &headers,
                            compressed,
                            Some("gzip"),
                            if_none_match,
                            if_modified_since,
                            mtime,
                            vary,
                            self.enable_zero_copy,
                        ));
                    }
                }

                if let Some(ref cache_dir) = self.minified_cache_dir {
                    let relative_path = path.strip_prefix(&location.fs_root).unwrap_or(path);
                    let minified_br =
                        cache_dir.join(relative_path.with_extension(format!("{}.br", extension)));
                    let minified_gz =
                        cache_dir.join(relative_path.with_extension(format!("{}.gz", extension)));

                    if encoding.contains("br") {
                        if let Some(compressed) =
                            read_fresh_sidecar(&minified_br, Some(mtime)).await?
                        {
                            histogram!("synvoid.static.served_compressed").record(1.0);
                            counter!("synvoid.static.compression_served", "encoding" => "brotli_precompressed", "site" => self.site_id.clone()).increment(1);
                            return Ok(Self::finish(
                                &headers,
                                compressed,
                                Some("br"),
                                if_none_match,
                                if_modified_since,
                                mtime,
                                vary,
                                self.enable_zero_copy,
                            ));
                        }
                    }

                    if encoding.contains("gzip") {
                        if let Some(compressed) =
                            read_fresh_sidecar(&minified_gz, Some(mtime)).await?
                        {
                            histogram!("synvoid.static.served_compressed").record(1.0);
                            counter!("synvoid.static.compression_served", "encoding" => "gzip_precompressed", "site" => self.site_id.clone()).increment(1);
                            return Ok(Self::finish(
                                &headers,
                                compressed,
                                Some("gzip"),
                                if_none_match,
                                if_modified_since,
                                mtime,
                                vary,
                                self.enable_zero_copy,
                            ));
                        }
                    }
                }
            }

            if self.minifier_client.is_some()
                && self.mesh_minification.is_some()
                && is_minifiable_content(&mime_type)
            {
                let relative_path = path.strip_prefix(&location.fs_root).unwrap_or(path);
                let encoding = accept_encoding.unwrap_or("identity");

                if let Some(ref minifier_client) = self.minifier_client {
                    match minifier_client.request_minify(
                        &self.site_id,
                        location.identity,
                        relative_path.to_str().unwrap_or(""),
                        Some(encoding),
                    ) {
                        Ok(result) => {
                            if !result.content.is_empty() {
                                histogram!("synvoid.static.served_minified").record(1.0);
                                counter!("synvoid.static.minification_served", "site" => self.site_id.clone()).increment(1);

                                let body_encoding = match encoding {
                                    "br" => Some("br"),
                                    "gzip" => Some("gzip"),
                                    _ => None,
                                };
                                return Ok(Self::finish(
                                    &headers,
                                    result.content,
                                    body_encoding,
                                    if_none_match,
                                    if_modified_since,
                                    mtime,
                                    vary,
                                    self.enable_zero_copy,
                                ));
                            }
                        }
                        Err(e) => {
                            client::record_cpu_offload_fallback();
                            tracing::debug!(
                                "Minification failed for {}: {}",
                                relative_path.display(),
                                e
                            );
                        }
                    }
                }
            }

            if use_gzip_otf
                && encoding.contains("gzip")
                && body.len() >= self.gzip_min_size
                && self.gzip_types.contains(&mime_type)
            {
                use flate2::write::GzEncoder;
                use flate2::Compression;

                let mut encoder = GzEncoder::new(Vec::new(), Compression::new(self.gzip_level));
                use std::io::Write;
                encoder
                    .write_all(&body)
                    .map_err(|e| StaticError::Internal(e.to_string()))?;
                let compressed = encoder
                    .finish()
                    .map_err(|e| StaticError::Internal(e.to_string()))?;

                if compressed.len() < body.len() {
                    histogram!("synvoid.static.served_gzip_otf").record(1.0);
                    counter!("synvoid.static.compression_served", "encoding" => "gzip_otf", "site" => self.site_id.clone()).increment(1);
                    histogram!("synvoid.static.compression_ratio", "encoding" => "gzip")
                        .record(body.len() as f64 / compressed.len() as f64);
                    return Ok(Self::finish(
                        &headers,
                        Bytes::from(compressed),
                        Some("gzip"),
                        if_none_match,
                        if_modified_since,
                        mtime,
                        vary,
                        self.enable_zero_copy,
                    ));
                }
            }
        }

        counter!("synvoid.static.served").increment(1);

        Ok(Self::finish(
            &headers,
            Bytes::from(body),
            None,
            if_none_match,
            if_modified_since,
            mtime,
            vary,
            self.enable_zero_copy,
        ))
    }

    /// Finish a response from the representation that will actually be sent.
    ///
    /// The single place where `Content-Length` and a validator are derived, so
    /// they describe the body rather than the source file, and the single place
    /// a conditional request can become a 304 — evaluated against the validator
    /// of that same representation, never against the source's.
    #[allow(clippy::too_many_arguments)]
    fn finish(
        base: &[(String, String)],
        body: Bytes,
        encoding: Option<&'static str>,
        if_none_match: Option<&str>,
        if_modified_since: Option<&str>,
        mtime: SystemTime,
        vary: bool,
        zero_copy: bool,
    ) -> StaticResponse {
        let etag = strong_etag(&body);
        let mut headers = base.to_vec();
        headers.push(("ETag".to_string(), etag.clone()));
        if vary {
            headers.push(("Vary".to_string(), "Accept-Encoding".to_string()));
        }
        if let Some(encoding) = encoding {
            headers.push(("Content-Encoding".to_string(), encoding.to_string()));
        }

        // RFC 9110 13.1.3: `If-None-Match` takes precedence over
        // `If-Modified-Since`, so a matching validator decides on its own.
        let not_modified = match if_none_match {
            Some(header) => header
                .split(',')
                .map(str::trim)
                .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == etag),
            None => match if_modified_since {
                Some(value) => httpdate_parse_http_date(value)
                    .map(|since| mtime <= since)
                    .unwrap_or(false),
                None => false,
            },
        };
        if not_modified {
            return StaticResponse {
                status: StatusCode::NOT_MODIFIED,
                headers,
                body: StaticResponseBody::InMemory(Bytes::from_static(&[])),
            };
        }

        headers.push(("Content-Length".to_string(), body.len().to_string()));
        StaticResponse {
            status: StatusCode::OK,
            body: if zero_copy && body.len() > 4096 {
                StaticResponseBody::Buffered(body)
            } else {
                StaticResponseBody::InMemory(body)
            },
            headers,
        }
    }

    fn parse_range(header: &str, file_size: u64) -> Option<(u64, u64)> {
        if file_size == 0 {
            return None;
        }

        let prefix = "bytes=";
        if !header.starts_with(prefix) {
            return None;
        }
        let ranges = header[prefix.len()..].split(',').next()?;
        let range = ranges.trim();
        let parts: Vec<&str> = range.split('-').collect();
        if parts.len() != 2 {
            return None;
        }
        if parts[0].is_empty() {
            if parts[1].is_empty() {
                return None;
            }
            let suffix_len: u64 = parts[1].parse().ok()?;
            if suffix_len == 0 {
                return None;
            }
            if suffix_len >= file_size {
                return Some((0, file_size - 1));
            }
            return Some((file_size - suffix_len, file_size - 1));
        }
        let start = parts[0].parse().ok()?;
        let end = if parts[1].is_empty() {
            file_size.saturating_sub(1)
        } else {
            parts[1].parse().ok()?
        };
        if start > end || end >= file_size {
            return None;
        }
        Some((start, end))
    }

    async fn serve_directory(
        &self,
        url_path: &str,
        location: &NormalizedLocation,
        dir_path: &Path,
        accept_encoding: Option<&str>,
    ) -> Result<StaticResponse, StaticError> {
        if let Some(ref index) = location.index {
            let index_path = dir_path.join(index);
            if index_path.exists() {
                let index_metadata = tokio::fs::metadata(&index_path)
                    .await
                    .map_err(|_| StaticError::NotFound("index not found".to_string()))?;
                return self
                    .serve_file(
                        &index_path,
                        index_metadata,
                        url_path,
                        location,
                        accept_encoding,
                        None,
                        None,
                        None,
                    )
                    .await;
            }
        }

        for try_file in &location.try_files {
            if try_file == "$uri" {
                continue;
            }
            let tf = try_file
                .replace("$uri", url_path)
                .trim_start_matches('/')
                .to_string();
            let tf_path = dir_path.join(&tf);
            if tf_path.exists() {
                let tf_metadata = tokio::fs::metadata(&tf_path)
                    .await
                    .map_err(|_| StaticError::NotFound("try file not found".to_string()))?;
                if tf_metadata.is_file() {
                    return self
                        .serve_file(
                            &tf_path,
                            tf_metadata,
                            url_path,
                            location,
                            accept_encoding,
                            None,
                            None,
                            None,
                        )
                        .await;
                }
            }
        }

        if self.directory_listing {
            let format = self
                .config
                .directory_listing_format
                .as_deref()
                .unwrap_or("html");

            let effective_theme_config = location
                .theme
                .as_ref()
                .map(|t| t.to_theme_config(&self.theme_config))
                .unwrap_or_else(|| self.theme_config.clone());

            let effective_template_path: Option<String> = location
                .theme
                .as_ref()
                .and_then(|t| t.directory_template_path.clone())
                .or_else(|| self.directory_template_path.clone());

            let body = if let Some(template_path) = effective_template_path.as_deref() {
                if format == "html" {
                    let template = directory::load_directory_template(template_path)?;
                    let entries = directory::collect_directory_entries(dir_path, url_path)?;
                    directory::render_custom_template(&template, url_path, &entries)?
                } else {
                    directory::render_directory_listing(
                        dir_path,
                        url_path,
                        format,
                        &effective_theme_config,
                        &directory::DirectoryListingParams::default(),
                    )?
                }
            } else {
                directory::render_directory_listing(
                    dir_path,
                    url_path,
                    format,
                    &effective_theme_config,
                    &directory::DirectoryListingParams::default(),
                )?
            };
            let body = Bytes::from(body);
            // The HTML renderer includes relative modification times (for
            // example, "Just now"), so its body can change on each request.
            // Keep the truthful length but do not expose an unstable ETag.
            return Ok(StaticResponse {
                status: StatusCode::OK,
                headers: vec![
                    ("Content-Type".to_string(), "text/html".to_string()),
                    ("Cache-Control".to_string(), "no-cache".to_string()),
                    ("Content-Length".to_string(), body.len().to_string()),
                ],
                body: StaticResponseBody::InMemory(body),
            });
        }

        Err(StaticError::DirectoryListingDisabled)
    }

    pub fn into_response(
        self,
        result: Result<StaticResponse, StaticError>,
    ) -> Response<Full<Bytes>> {
        match result {
            Ok(resp) => {
                let status = resp.status;
                let headers: Vec<_> = resp.headers.into_iter().collect();
                let body_bytes = match resp.body {
                    StaticResponseBody::InMemory(b) => b,
                    StaticResponseBody::Buffered(b) => b,
                };
                let mut builder = Response::builder().status(status);
                for (key, value) in headers {
                    builder = builder.header(&key, &value);
                }
                builder.body(Full::new(body_bytes)).unwrap_or_else(|_| {
                    Response::builder()
                        .status(500)
                        .body(Full::new(Bytes::from("Internal Server Error")))
                        .unwrap()
                })
            }
            Err(e) => {
                counter!("synvoid.static.errors").increment(1);
                let status = e.status_code();
                let body = match &e {
                    StaticError::NotFound(path) => format!("404 Not Found: {}", path),
                    StaticError::Forbidden(reason) => format!("403 Forbidden: {}", reason),
                    StaticError::DirectoryListingDisabled => {
                        "403 Forbidden: Directory listing disabled".to_string()
                    }
                    StaticError::FileTooLarge(msg) => format!("413 Payload Too Large: {}", msg),
                    StaticError::BadRequest(msg) => format!("400 Bad Request: {}", msg),
                    StaticError::Internal(msg) => format!("500 Internal Error: {}", msg),
                };
                Response::builder()
                    .status(status)
                    .header("Content-Type", "text/plain")
                    .header("Content-Length", body.len())
                    .body(Full::new(Bytes::from(body)))
                    .unwrap()
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    //! Phase 02 (finding F2): a response must describe the bytes it actually
    //! returns, and its validator must identify that representation.
    use super::{StaticFileHandler, StaticResponse, StaticResponseBody};
    use http::StatusCode;
    use std::io::Write;
    use std::path::Path;
    use std::time::{Duration, SystemTime};
    use synvoid_config::site::SiteStaticConfig;
    use synvoid_theme::ThemeConfig;

    fn header<'a>(response: &'a StaticResponse, name: &str) -> Option<&'a str> {
        response
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn body(response: &StaticResponse) -> Vec<u8> {
        match &response.body {
            StaticResponseBody::InMemory(bytes) | StaticResponseBody::Buffered(bytes) => {
                bytes.to_vec()
            }
        }
    }

    fn handler_for(root: &Path, gzip_on_the_fly: bool) -> StaticFileHandler {
        // Locations come only from `config.locations`; `default_root` is just
        // the base for a location whose own `root` is empty.
        let root_string = root.to_string_lossy().into_owned();
        let config = SiteStaticConfig {
            enabled: Some(true),
            default_root: Some(root_string.clone()),
            // On-the-fly gzip would compress the source itself and make a
            // sidecar assertion unable to tell which branch produced the body.
            gzip_on_the_fly: Some(gzip_on_the_fly),
            // `tempfile` names the directory `.tmpXXXXXX`, which the hidden-file
            // guard would otherwise reject for the public `serve` entry point.
            block_hidden_files: Some(false),
            locations: vec![synvoid_config::site::StaticLocation {
                path: "/".to_string(),
                root: root_string,
                index: None,
                try_files: None,
                cache_ttl: None,
                theme: None,
            }],
            ..Default::default()
        };
        StaticFileHandler::new(config, ThemeConfig::default()).expect("handler builds")
    }

    fn set_mtime(path: &Path, when: SystemTime) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open for mtime")
            .set_modified(when)
            .expect("set mtime");
    }

    fn write_gzip_sidecar(source_path: &Path, contents: &[u8]) -> std::path::PathBuf {
        let sidecar = source_path.with_extension("html.gz");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(contents).expect("gzip write");
        std::fs::write(&sidecar, encoder.finish().expect("gzip finish")).expect("write sidecar");
        sidecar
    }

    async fn serve(
        handler: &StaticFileHandler,
        path: &Path,
        accept_encoding: Option<&str>,
        if_none_match: Option<&str>,
        range: Option<&str>,
    ) -> StaticResponse {
        let metadata = std::fs::metadata(path).expect("metadata");
        let location = &handler.locations[0];
        handler
            .serve_file(
                path,
                metadata,
                "/",
                location,
                accept_encoding,
                if_none_match,
                None,
                range,
            )
            .await
            .expect("serve_file")
    }

    fn source_text() -> String {
        "<p>phase 02 representation probe</p>".repeat(32)
    }

    #[test]
    fn empty_files_do_not_panic_when_parsing_ranges() {
        assert_eq!(StaticFileHandler::parse_range("bytes=-0", 0), None);
        assert_eq!(StaticFileHandler::parse_range("bytes=0-", 0), None);
        assert_eq!(StaticFileHandler::parse_range("bytes=-0", 10), None);
    }

    /// Identity: the declared length is the served length and the validator is
    /// a digest of the served bytes, not of the source metadata.
    #[tokio::test]
    async fn identity_response_declares_the_length_it_serves() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source = source_text();
        std::fs::write(&file, source.as_bytes()).expect("write");
        let handler = handler_for(dir.path(), false);

        let response = serve(&handler, &file, None, None, None).await;

        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(
            header(&response, "Content-Length").expect("content-length"),
            body(&response).len().to_string()
        );
        assert!(header(&response, "Content-Encoding").is_none());
        assert_eq!(header(&response, "Vary"), Some("Accept-Encoding"));
        assert!(
            header(&response, "ETag")
                .expect("etag")
                .starts_with("\"sha256-"),
            "validator must be a strong digest of the served bytes"
        );

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().expect("outside root");
            std::fs::write(outside.path().join("secret.txt"), b"secret")
                .expect("write outside file");
            std::os::unix::fs::symlink(outside.path(), dir.path().join("escape"))
                .expect("create escaping symlink");
            assert!(matches!(
                handler
                    .serve(
                        "/escape/secret.txt",
                        &http::Method::GET,
                        None,
                        None,
                        None,
                        None,
                    )
                    .await,
                Err(super::StaticError::Forbidden(reason))
                    if reason == "path traversal not allowed"
            ));
        }
    }

    /// The step-E baseline: a `.gz` sidecar is served with the *compressed*
    /// length and its own validator. Before Phase 02 the response declared the
    /// source length and the source ETag while returning gzip bytes.
    #[tokio::test]
    async fn gzip_sidecar_declares_the_compressed_length() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source = source_text();
        std::fs::write(&file, source.as_bytes()).expect("write");
        let sidecar = write_gzip_sidecar(&file, source.as_bytes());
        set_mtime(&sidecar, SystemTime::now() + Duration::from_secs(5));
        let handler = handler_for(dir.path(), false);

        let identity = serve(&handler, &file, None, None, None).await;
        let compressed = serve(&handler, &file, Some("gzip"), None, None).await;

        assert_eq!(header(&compressed, "Content-Encoding"), Some("gzip"));
        let sidecar_len = std::fs::metadata(&sidecar).expect("sidecar").len();
        assert_eq!(
            header(&compressed, "Content-Length")
                .expect("content-length")
                .parse::<u64>()
                .expect("numeric"),
            sidecar_len,
            "declared length must be the compressed length"
        );
        assert_eq!(body(&compressed).len() as u64, sidecar_len);
        assert_ne!(
            header(&compressed, "ETag"),
            header(&identity, "ETag"),
            "each representation needs its own validator"
        );
        assert_ne!(
            header(&compressed, "Content-Length").expect("length"),
            source.len().to_string(),
            "the source length must never be declared for compressed bytes"
        );
    }

    /// A sidecar older than its source describes a previous revision and must
    /// not be served.
    #[tokio::test]
    async fn stale_sidecar_is_not_served() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source = source_text();
        std::fs::write(&file, source.as_bytes()).expect("write");
        let sidecar = write_gzip_sidecar(&file, b"stale bytes from an older revision");
        set_mtime(&sidecar, SystemTime::now() - Duration::from_secs(120));
        set_mtime(&file, SystemTime::now());
        let handler = handler_for(dir.path(), false);

        let response = serve(&handler, &file, Some("gzip"), None, None).await;

        assert!(
            header(&response, "Content-Encoding").is_none(),
            "a stale sidecar must fall through to identity"
        );
        assert_eq!(body(&response), source.as_bytes());
    }

    /// A conditional request is answered against the validator of the
    /// representation it would receive.
    #[tokio::test]
    async fn conditional_uses_the_served_representation_validator() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source = source_text();
        std::fs::write(&file, source.as_bytes()).expect("write");
        let sidecar = write_gzip_sidecar(&file, source.as_bytes());
        set_mtime(&sidecar, SystemTime::now() + Duration::from_secs(5));
        let handler = handler_for(dir.path(), false);

        let identity_etag = header(&serve(&handler, &file, None, None, None).await, "ETag")
            .expect("identity etag")
            .to_string();
        let gzip_etag = header(
            &serve(&handler, &file, Some("gzip"), None, None).await,
            "ETag",
        )
        .expect("gzip etag")
        .to_string();
        assert_ne!(identity_etag, gzip_etag);

        let revalidated = serve(&handler, &file, Some("gzip"), Some(&identity_etag), None).await;
        assert_eq!(
            revalidated.status,
            StatusCode::OK,
            "an identity validator must not 304 a gzip request"
        );

        let not_modified = serve(&handler, &file, Some("gzip"), Some(&gzip_etag), None).await;
        assert_eq!(not_modified.status, StatusCode::NOT_MODIFIED);
        assert_eq!(header(&not_modified, "ETag"), Some(gzip_etag.as_str()));
    }

    /// HEAD carries the headers a GET would, including the length the body
    /// would have, but sends no body.
    #[tokio::test]
    async fn head_reports_the_length_it_would_send() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source = source_text();
        std::fs::write(&file, source.as_bytes()).expect("write");
        let handler = handler_for(dir.path(), false);

        let get = handler
            .serve("/page.html", &http::Method::GET, None, None, None, None)
            .await
            .expect("get");
        let head = handler
            .serve("/page.html", &http::Method::HEAD, None, None, None, None)
            .await
            .expect("head");

        assert!(body(&head).is_empty(), "HEAD must not carry a body");
        assert_eq!(
            header(&head, "Content-Length"),
            header(&get, "Content-Length"),
            "HEAD declares the length GET would send"
        );
        assert_eq!(header(&head, "ETag"), header(&get, "ETag"));
        assert_eq!(header(&head, "Vary"), Some("Accept-Encoding"));
    }

    /// A range is a range of the resource: never a slice of a compressed body.
    #[tokio::test]
    async fn range_with_accept_encoding_serves_identity_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source = source_text();
        std::fs::write(&file, source.as_bytes()).expect("write");
        let sidecar = write_gzip_sidecar(&file, source.as_bytes());
        set_mtime(&sidecar, SystemTime::now() + Duration::from_secs(5));
        let handler = handler_for(dir.path(), false);

        let response = serve(&handler, &file, Some("gzip"), None, Some("bytes=0-9")).await;

        assert_eq!(response.status, StatusCode::PARTIAL_CONTENT);
        assert!(header(&response, "Content-Encoding").is_none());
        assert_eq!(body(&response), source.as_bytes()[..10].to_vec());
        assert_eq!(header(&response, "Content-Length"), Some("10"));
        assert_eq!(header(&response, "Vary"), Some("Accept-Encoding"));
    }

    #[tokio::test]
    async fn suffix_range_returns_the_last_n_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source: Vec<u8> = (0..100).collect();
        std::fs::write(&file, &source).expect("write");
        let handler = handler_for(dir.path(), false);

        let response = serve(&handler, &file, None, None, Some("bytes=-5")).await;

        assert_eq!(response.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(header(&response, "Content-Range"), Some("bytes 95-99/100"));
        assert_eq!(body(&response), source[95..].to_vec());
        assert!(header(&response, "ETag").is_none());
    }

    #[tokio::test]
    async fn suffix_range_larger_than_the_file_returns_the_whole_body() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source: Vec<u8> = (0..100).collect();
        std::fs::write(&file, &source).expect("write");
        let handler = handler_for(dir.path(), false);

        let response = serve(&handler, &file, None, None, Some("bytes=-500")).await;

        assert_eq!(response.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(header(&response, "Content-Range"), Some("bytes 0-99/100"));
        assert_eq!(body(&response), source);
    }

    #[tokio::test]
    async fn zero_byte_sidecar_is_not_served() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        let source = source_text();
        std::fs::write(&file, source.as_bytes()).expect("write");
        let sidecar = file.with_extension("html.gz");
        std::fs::write(&sidecar, []).expect("write empty sidecar");
        set_mtime(&sidecar, SystemTime::now() + Duration::from_secs(5));
        let handler = handler_for(dir.path(), false);

        let response = serve(&handler, &file, Some("gzip"), None, None).await;

        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(body(&response), source.as_bytes());
        assert!(header(&response, "Content-Encoding").is_none());
    }

    #[tokio::test]
    async fn if_none_match_requires_an_exact_tag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("page.html");
        std::fs::write(&file, source_text()).expect("write");
        let handler = handler_for(dir.path(), false);
        let etag = header(&serve(&handler, &file, None, None, None).await, "ETag")
            .expect("etag")
            .to_string();
        let unquoted_etag = etag.trim_matches('"');
        let prefixed_tag = format!("\"x{unquoted_etag}\"");
        let suffixed_tag = format!("\"{unquoted_etag}x\"");

        let weak_match = serve(&handler, &file, None, Some(&format!("W/{etag}")), None).await;
        let prefixed_match = serve(&handler, &file, None, Some(&prefixed_tag), None).await;
        let suffixed_match = serve(&handler, &file, None, Some(&suffixed_tag), None).await;
        let wildcard_match = serve(&handler, &file, None, Some("*"), None).await;

        assert_eq!(weak_match.status, StatusCode::NOT_MODIFIED);
        assert_eq!(prefixed_match.status, StatusCode::OK);
        assert_eq!(suffixed_match.status, StatusCode::OK);
        assert_eq!(wildcard_match.status, StatusCode::NOT_MODIFIED);
    }

    #[tokio::test]
    async fn directory_listing_declares_its_length() {
        let dir = tempfile::tempdir().expect("tempdir");
        let listing_dir = dir.path().join("listing");
        std::fs::create_dir(&listing_dir).expect("create listing dir");
        std::fs::write(listing_dir.join("page.html"), b"entry").expect("write entry");
        let mut handler = handler_for(dir.path(), false);
        handler.directory_listing = true;

        let response = handler
            .serve("/listing", &http::Method::GET, None, None, None, None)
            .await
            .expect("serve directory listing");

        assert_eq!(response.status, StatusCode::OK);
        let content_length = header(&response, "Content-Length")
            .expect("content-length")
            .parse::<usize>()
            .expect("numeric content-length");
        assert_eq!(content_length, body(&response).len());
        assert_eq!(header(&response, "Cache-Control"), Some("no-cache"));
        assert!(header(&response, "ETag").is_none());
    }
}

fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let num: u64 = s
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()?;
    let suffix = s
        .chars()
        .skip_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .trim()
        .to_lowercase();
    let multiplier = match suffix.as_str() {
        "kb" | "k" => 1024,
        "mb" | "m" => 1024 * 1024,
        "gb" | "g" => 1024 * 1024 * 1024,
        "" => 1,
        _ => return None,
    };
    Some(num * multiplier)
}

fn default_gzip_types() -> Vec<String> {
    vec![
        "text/html".to_string(),
        "text/css".to_string(),
        "text/javascript".to_string(),
        "application/javascript".to_string(),
        "application/json".to_string(),
        "application/xml".to_string(),
        "text/xml".to_string(),
        "application/atom+xml".to_string(),
        "application/rss+xml".to_string(),
        "application/vnd.ms-fontobject".to_string(),
        "application/x-font-ttf".to_string(),
        "application/x-web-app-manifest+json".to_string(),
        "font/opentype".to_string(),
        "font/ttf".to_string(),
        "font/eot".to_string(),
        "font/otf".to_string(),
        "image/svg+xml".to_string(),
        "image/x-icon".to_string(),
        "text/x-component".to_string(),
        "text/x-cross-domain-policy".to_string(),
    ]
}

/// Strong validator for a response body: a digest of the bytes actually served.
///
/// Deliberately independent of the source file's metadata. Two representations
/// of one source (identity, minified, gzip, brotli) are different entities and
/// must not share a validator, or a conditional request can be answered with a
/// 304 for a body the client does not hold.
fn strong_etag(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("\"sha256-{hex}\"")
}

/// Read a precompressed sidecar only when it is not older than its source.
///
/// A sidecar older than the source describes a previous revision; serving it
/// would return stale bytes with a fresh validator. `None` means "treat as
/// absent and fall through to the next representation".
async fn read_fresh_sidecar(
    path: &Path,
    source_mtime: Option<SystemTime>,
) -> Result<Option<Bytes>, StaticError> {
    let metadata = match tokio::fs::metadata(path).await {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StaticError::Internal(e.to_string())),
    };

    if let (Some(source), Ok(sidecar)) = (source_mtime, metadata.modified()) {
        if sidecar < source {
            tracing::debug!(
                "Ignoring stale precompressed sidecar {}: older than its source",
                path.display()
            );
            return Ok(None);
        }
    }

    if metadata.len() == 0 {
        tracing::debug!("Ignoring empty precompressed sidecar {}", path.display());
        return Ok(None);
    }

    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| StaticError::Internal(e.to_string()))?;
    Ok(Some(Bytes::from(bytes)))
}

fn is_minifiable_content(mime_type: &str) -> bool {
    matches!(
        mime_type,
        "text/html"
            | "text/css"
            | "text/javascript"
            | "application/javascript"
            | "application/json"
            | "application/xml"
            | "text/xml"
            | "application/atom+xml"
            | "application/rss+xml"
            | "application/vnd.ms-fontobject"
            | "application/x-font-ttf"
            | "application/x-web-app-manifest+json"
            | "font/opentype"
            | "font/ttf"
            | "font/eot"
            | "font/otf"
            | "image/svg+xml"
            | "text/x-component"
            | "text/x-cross-domain-policy"
    )
}

fn httpdate_parse_http_date(s: &str) -> Result<SystemTime, std::io::Error> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid format",
        ));
    }

    let day: u64 = parts[1]
        .parse()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid day"))?;
    let month = MONTH_NAMES
        .iter()
        .position(|&m| m == parts[2])
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid month"))?;
    let year: u64 = parts[3]
        .parse()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid year"))?;
    let time_parts: Vec<u64> = parts[4].split(':').filter_map(|s| s.parse().ok()).collect();
    if time_parts.len() != 3 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid time",
        ));
    }

    let secs = ymdhms_to_unix(
        year,
        month as u64 + 1,
        day,
        time_parts[0],
        time_parts[1],
        time_parts[2],
    );
    SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(secs))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "time overflow"))
}

fn httpdate_fmt_http_date(time: SystemTime) -> std::io::Result<String> {
    let duration = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "time before epoch"))?;
    let secs = duration.as_secs();

    let (year, month, day, hour, min, sec, weekday) = unix_to_ymdhms(secs);

    Ok(format!(
        "{}, {} {} {} {:02}:{:02}:{:02} GMT",
        DAY_NAMES[weekday as usize],
        day,
        MONTH_NAMES[(month - 1) as usize],
        year,
        hour,
        min,
        sec
    ))
}

const DAY_NAMES: &[&str] = &["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTH_NAMES: &[&str] = &[
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn unix_to_ymdhms(secs: u64) -> (u64, u64, u64, u64, u64, u64, u64) {
    let mut remaining = secs;
    let mut year = 1970;

    loop {
        let days_in_year = if is_leap_year(year) { 366 } else { 365 };
        if remaining < days_in_year * 86400 {
            break;
        }
        remaining -= days_in_year * 86400;
        year += 1;
    }

    let days = remaining / 86400;
    let weekday = (days + 4) % 7;
    remaining %= 86400;

    let hour = remaining / 3600;
    remaining %= 3600;

    let min = remaining / 60;
    let sec = remaining % 60;

    let mut month = 1;
    let mut day = days + 1;

    loop {
        let days_in_month = days_in_month_of(year, month);
        if day <= days_in_month {
            break;
        }
        day -= days_in_month;
        month += 1;
    }

    (year, month, day, hour, min, sec, weekday)
}

fn ymdhms_to_unix(year: u64, month: u64, day: u64, hour: u64, min: u64, sec: u64) -> u64 {
    let mut days = 0u64;

    for y in 1970..year {
        days += if is_leap_year(y) { 366 } else { 365 };
    }

    for m in 1..month {
        days += days_in_month_of(year, m);
    }

    days += day - 1;

    days * 86400 + hour * 3600 + min * 60 + sec
}

fn is_leap_year(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month_of(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}
