use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use bytes::Bytes;
use metrics::counter;
use parking_lot::{Mutex, RwLock};
use thiserror::Error;

use synvoid_config::site::SiteStaticConfig;

#[derive(Error, Debug)]
pub enum MinifierError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CSS minification error: {0}")]
    CssMinify(String),
    #[error("JS minification error: {0}")]
    JsMinify(String),
    #[error("HTML minification error: {0}")]
    HtmlMinify(String),
    #[error("Compression error: {0}")]
    Compression(String),
    #[error("File not found: {0}")]
    NotFound(String),
    #[error("Cache error: {0}")]
    Cache(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ContentType {
    Html,
    Css,
    Js,
    Svg,
    Other,
}

impl ContentType {
    pub fn from_extension(ext: &str) -> Self {
        match ext.to_lowercase().as_str() {
            "html" | "htm" => ContentType::Html,
            "css" => ContentType::Css,
            "js" | "mjs" => ContentType::Js,
            "svg" => ContentType::Svg,
            _ => ContentType::Other,
        }
    }

    pub fn from_mime(mime: &str) -> Self {
        if mime.contains("html") {
            ContentType::Html
        } else if mime.contains("css") {
            ContentType::Css
        } else if mime.contains("javascript") || mime.contains("js") {
            ContentType::Js
        } else if mime.contains("svg") {
            ContentType::Svg
        } else {
            ContentType::Other
        }
    }

    pub fn to_mime(&self) -> &'static str {
        match self {
            ContentType::Html => "text/html",
            ContentType::Css => "text/css",
            ContentType::Js => "application/javascript",
            ContentType::Svg => "image/svg+xml",
            ContentType::Other => "application/octet-stream",
        }
    }
}

pub fn content_type_from_path(path: &str) -> String {
    path.rsplit('.')
        .next()
        .map(|e| {
            let ct = ContentType::from_extension(e);
            ct.to_mime().to_string()
        })
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    Gzip,
    Br,
    None,
}

impl Encoding {
    pub fn extension(&self) -> &str {
        match self {
            Encoding::Gzip => "gz",
            Encoding::Br => "br",
            Encoding::None => "",
        }
    }

    pub fn content_encoding(&self) -> &str {
        match self {
            Encoding::Gzip => "gzip",
            Encoding::Br => "br",
            Encoding::None => "",
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct CacheKey {
    pub site_id: Arc<str>,
    pub path: Arc<str>,
    pub encoding: Encoding,
    pub source_version: u64,
}

#[derive(Clone)]
pub struct CacheEntry {
    pub content: Bytes,
    pub mtime: SystemTime,
    pub generated_at: Instant,
    pub content_type: ContentType,
}

pub struct MinifierConfig {
    pub enabled: bool,
    pub enable_html: bool,
    pub enable_css: bool,
    pub enable_js: bool,
    pub enable_svg: bool,
    pub enable_gzip: bool,
    pub enable_brotli: bool,
    pub gzip_level: u32,
    pub brotli_level: u32,
    pub minified_dir: PathBuf,
    pub enable_cache: bool,
    pub cache_max_entries: usize,
    pub cache_max_bytes: usize,
    pub cache_ttl_secs: u64,
}

impl PartialEq for MinifierConfig {
    fn eq(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.enable_html == other.enable_html
            && self.enable_css == other.enable_css
            && self.enable_js == other.enable_js
            && self.enable_svg == other.enable_svg
            && self.enable_gzip == other.enable_gzip
            && self.enable_brotli == other.enable_brotli
            && self.gzip_level == other.gzip_level
            && self.brotli_level == other.brotli_level
            && self.minified_dir == other.minified_dir
            && self.enable_cache == other.enable_cache
            && self.cache_max_entries == other.cache_max_entries
            && self.cache_max_bytes == other.cache_max_bytes
            && self.cache_ttl_secs == other.cache_ttl_secs
    }
}

impl Eq for MinifierConfig {}

/// Compact source identity used in every representation cache key. It combines
/// nanosecond mtime, file length, configured location identity, and the bytes
/// already read for minification; including content prevents same-size rewrites
/// on filesystems with coarse timestamps from aliasing an earlier revision.
pub fn source_version(
    mtime: SystemTime,
    file_len: u64,
    location_identity: usize,
    content: &[u8],
) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    mtime
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .hash(&mut hasher);
    file_len.hash(&mut hasher);
    location_identity.hash(&mut hasher);
    content.hash(&mut hasher);
    hasher.finish()
}

const SWEEP_MAX_ENTRIES: usize = 4096;
const DEFAULT_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Removes files from the legacy `<minified-site-dir>/<site-id>` subtree left
/// by the old worker writer. The walk is deliberately confined to that known
/// site-specific directory and never follows symlinks.
pub fn remove_legacy_double_nested_tree(
    minified_site_dir: &Path,
    site_id: &str,
) -> std::io::Result<usize> {
    remove_legacy_tree_with_bound(
        minified_site_dir,
        site_id,
        SWEEP_MAX_ENTRIES,
        |path, bound| tracing::warn!(path = %path.display(), bound, "Legacy minifier sweep reached its entry bound"),
    )
}

fn remove_legacy_tree_with_bound<F>(
    minified_site_dir: &Path,
    site_id: &str,
    entry_bound: usize,
    mut on_overflow: F,
) -> std::io::Result<usize>
where
    F: FnMut(&Path, usize),
{
    let legacy_root = minified_site_dir.join(site_id);
    match std::fs::symlink_metadata(&legacy_root) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    }

    let entry_bound = entry_bound.min(SWEEP_MAX_ENTRIES);
    let mut entries = Vec::with_capacity(entry_bound);
    let mut overflow = false;
    for entry in walkdir::WalkDir::new(&legacy_root).follow_links(false) {
        let entry = entry.map_err(|error| std::io::Error::other(error.to_string()))?;
        if entries.len() == entry_bound {
            overflow = true;
            break;
        }
        entries.push(entry.into_path());
    }
    if overflow {
        on_overflow(&legacy_root, entry_bound);
    }

    entries.sort_by_key(|path| {
        std::cmp::Reverse(
            path.strip_prefix(&legacy_root)
                .map_or(0, |p| p.components().count()),
        )
    });

    let mut removed_files = 0;
    for path in entries {
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_dir() {
            if path != legacy_root {
                let _ = std::fs::remove_dir(&path);
            }
        } else {
            std::fs::remove_file(&path)?;
            removed_files += 1;
        }
    }
    let _ = std::fs::remove_dir(&legacy_root);
    Ok(removed_files)
}

impl MinifierConfig {
    pub fn from_site_config(site_id: &str, config: &SiteStaticConfig) -> Self {
        let enabled = config.enable_minification.unwrap_or(true);
        let global_cache_dir = std::env::var("SYNVOID_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/var/cache/synvoid"));

        let minified_dir = global_cache_dir.join("minified").join(site_id);

        Self {
            enabled,
            enable_html: config.enable_html_minification.unwrap_or(true),
            enable_css: config.enable_css_minification.unwrap_or(true),
            enable_js: config.enable_js_minification.unwrap_or(true),
            enable_svg: config.enable_svg_compression.unwrap_or(true),
            enable_gzip: config.enable_compression.unwrap_or(true),
            enable_brotli: config.enable_brotli.unwrap_or(true),
            gzip_level: config.gzip_level.unwrap_or(9),
            brotli_level: config.brotli_level.unwrap_or(11),
            minified_dir,
            enable_cache: config.enable_file_cache.unwrap_or(true),
            cache_max_entries: config.cache_max_entries.unwrap_or(10000),
            cache_max_bytes: config.cache_max_bytes.unwrap_or(DEFAULT_CACHE_MAX_BYTES),
            cache_ttl_secs: config.cache_ttl_seconds.unwrap_or(3600),
        }
    }
}

pub struct MinifierCache {
    entries: RwLock<HashMap<CacheKey, CacheEntry>>,
    lru: Mutex<HashMap<CacheKey, u64>>,
    current_bytes: AtomicUsize,
    next_access: AtomicU64,
    config: MinifierConfig,
    generator: MinifierGenerator,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_evictions: AtomicU64,
    cache_entry_too_large: AtomicU64,
}

impl MinifierCache {
    pub fn new(config: MinifierConfig) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            lru: Mutex::new(HashMap::new()),
            current_bytes: AtomicUsize::new(0),
            next_access: AtomicU64::new(0),
            config,
            generator: MinifierGenerator::new(),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_evictions: AtomicU64::new(0),
            cache_entry_too_large: AtomicU64::new(0),
        }
    }

    pub fn config_from_site(site_id: &str, site_config: &SiteStaticConfig) -> MinifierConfig {
        MinifierConfig::from_site_config(site_id, site_config)
    }

    pub fn config(&self) -> &MinifierConfig {
        &self.config
    }

    pub fn get(&self, key: &CacheKey) -> Option<CacheEntry> {
        if !self.config.enabled || !self.config.enable_cache {
            self.record_miss();
            return None;
        }

        let entry = self.entries.read().get(key).cloned();
        let Some(entry) = entry else {
            self.record_miss();
            return None;
        };

        if entry.generated_at.elapsed().as_secs() > self.config.cache_ttl_secs {
            let mut entries = self.entries.write();
            self.remove_entry(&mut entries, key);
            self.record_miss();
            return None;
        }

        let access = self.next_access.fetch_add(1, Ordering::Relaxed) + 1;
        self.lru.lock().insert(key.clone(), access);
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
        synvoid_metrics::record_static_cache_hit();
        Some(entry)
    }

    fn record_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        synvoid_metrics::record_static_cache_miss();
    }

    fn set_cache_bytes_metric(&self, site_id: &str) {
        metrics::gauge!("minifier_cache_bytes", "site" => site_id.to_string())
            .set(self.cache_bytes() as f64);
    }

    fn remove_entry(
        &self,
        entries: &mut HashMap<CacheKey, CacheEntry>,
        key: &CacheKey,
    ) -> Option<CacheEntry> {
        let removed = entries.remove(key);
        if let Some(entry) = removed.as_ref() {
            self.current_bytes
                .fetch_sub(entry.content.len(), Ordering::Relaxed);
            self.lru.lock().remove(key);
            self.set_cache_bytes_metric(&key.site_id);
        }
        removed
    }

    pub fn insert(&self, key: CacheKey, entry: CacheEntry) {
        if !self.config.enabled || !self.config.enable_cache {
            return;
        }

        let entry_bytes = entry.content.len();
        let mut entries = self.entries.write();
        self.remove_entry(&mut entries, &key);

        if entry_bytes > self.config.cache_max_bytes {
            self.cache_entry_too_large.fetch_add(1, Ordering::Relaxed);
            counter!("minifier_cache_entry_too_large_total").increment(1);
            return;
        }

        while entries.len() >= self.config.cache_max_entries
            || self.cache_bytes().saturating_add(entry_bytes) > self.config.cache_max_bytes
        {
            let reason = if entries.len() >= self.config.cache_max_entries {
                "entries"
            } else {
                "bytes"
            };
            if !self.evict_lru(&mut entries, reason) {
                return;
            }
        }

        entries.insert(key.clone(), entry);
        self.current_bytes.fetch_add(entry_bytes, Ordering::Relaxed);
        let access = self.next_access.fetch_add(1, Ordering::Relaxed) + 1;
        self.lru.lock().insert(key.clone(), access);
        self.set_cache_bytes_metric(&key.site_id);
    }

    pub fn invalidate(&self, site_id: &str, path: &str) {
        let mut entries = self.entries.write();
        let site_id_arc: Arc<str> = site_id.into();
        let path_arc: Arc<str> = path.into();
        let keys: Vec<_> = entries
            .keys()
            .filter(|k| k.site_id == site_id_arc && k.path == path_arc)
            .cloned()
            .collect();

        for key in keys {
            self.remove_entry(&mut entries, &key);
        }
    }

    pub fn clear_site(&self, site_id: &str) {
        let mut entries = self.entries.write();
        let site_id_arc: Arc<str> = site_id.into();
        let keys: Vec<_> = entries
            .keys()
            .filter(|k| k.site_id == site_id_arc)
            .cloned()
            .collect();

        for key in keys {
            self.remove_entry(&mut entries, &key);
        }
    }

    fn evict_lru(&self, entries: &mut HashMap<CacheKey, CacheEntry>, reason: &str) -> bool {
        let oldest_key = self
            .lru
            .lock()
            .iter()
            .min_by_key(|(_, access)| *access)
            .map(|(key, _)| key.clone());

        let Some(key) = oldest_key else {
            return false;
        };
        if self.remove_entry(entries, &key).is_some() {
            self.cache_evictions.fetch_add(1, Ordering::Relaxed);
            counter!("minifier_cache_evictions_total", "reason" => reason.to_string()).increment(1);
            true
        } else {
            false
        }
    }

    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Relaxed)
    }

    pub fn cache_misses(&self) -> u64 {
        self.cache_misses.load(Ordering::Relaxed)
    }

    pub fn cache_hit_rate(&self) -> f64 {
        // Hits / (hits + misses), including cold and expired-entry misses.
        let hits = self.cache_hits.load(Ordering::Relaxed);
        let misses = self.cache_misses.load(Ordering::Relaxed);
        let total = hits + misses;
        if total > 0 {
            (hits as f64 / total as f64) * 100.0
        } else {
            0.0
        }
    }

    pub fn cache_bytes(&self) -> usize {
        self.current_bytes.load(Ordering::Relaxed)
    }

    pub fn cache_evictions(&self) -> u64 {
        self.cache_evictions.load(Ordering::Relaxed)
    }

    pub fn cache_entries_too_large(&self) -> u64 {
        self.cache_entry_too_large.load(Ordering::Relaxed)
    }

    pub fn minify_and_cache(
        &self,
        site_id: &str,
        path: &str,
        original_content: &[u8],
        mtime: SystemTime,
        source_version: u64,
    ) -> Result<CacheEntry, MinifierError> {
        if !self.config.enabled {
            return Err(MinifierError::Cache("Minification disabled".to_string()));
        }

        let extension = Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        let content_type = ContentType::from_extension(extension);

        let should_minify = match content_type {
            ContentType::Html => self.config.enable_html,
            ContentType::Css => self.config.enable_css,
            ContentType::Js => self.config.enable_js,
            ContentType::Svg => self.config.enable_svg,
            ContentType::Other => false,
        };

        let minified = if should_minify {
            match content_type {
                ContentType::Html => {
                    let input = String::from_utf8_lossy(original_content);
                    match self.generator.minify_html(&input) {
                        Ok(m) => m.into_bytes(),
                        Err(e) => {
                            tracing::warn!("HTML minification failed for {}: {}", path, e);
                            original_content.to_vec()
                        }
                    }
                }
                ContentType::Css => {
                    let input = String::from_utf8_lossy(original_content);
                    match self.generator.minify_css(&input) {
                        Ok(m) => m.into_bytes(),
                        Err(e) => {
                            tracing::warn!("CSS minification failed for {}: {}", path, e);
                            original_content.to_vec()
                        }
                    }
                }
                ContentType::Js => {
                    let input = String::from_utf8_lossy(original_content);
                    match self.generator.minify_js(&input) {
                        Ok(m) => m.into_bytes(),
                        Err(e) => {
                            tracing::warn!("JS minification failed for {}: {}", path, e);
                            original_content.to_vec()
                        }
                    }
                }
                ContentType::Svg => original_content.to_vec(),
                ContentType::Other => original_content.to_vec(),
            }
        } else {
            original_content.to_vec()
        };

        let entry = CacheEntry {
            content: Bytes::from(minified),
            mtime,
            generated_at: Instant::now(),
            content_type,
        };

        let key = CacheKey {
            site_id: Arc::from(site_id),
            path: Arc::from(path),
            encoding: Encoding::None,
            source_version,
        };
        self.insert(key, entry.clone());

        Ok(entry)
    }

    pub fn generate_compressed(
        &self,
        site_id: &str,
        path: &str,
        content: &[u8],
        encoding: &Encoding,
        source_version: u64,
    ) -> Result<Bytes, MinifierError> {
        if !self.config.enabled {
            return Err(MinifierError::Cache("Minification disabled".to_string()));
        }

        let compressed = match encoding {
            Encoding::Gzip if self.config.enable_gzip => self
                .generator
                .compress_gzip(content, self.config.gzip_level)?,
            Encoding::Br if self.config.enable_brotli => self
                .generator
                .compress_brotli(content, self.config.brotli_level)?,
            _ => {
                return Err(MinifierError::Compression(
                    "Encoding not enabled".to_string(),
                ))
            }
        };

        let key = CacheKey {
            site_id: Arc::from(site_id),
            path: Arc::from(path),
            encoding: encoding.clone(),
            source_version,
        };

        let entry = CacheEntry {
            content: Bytes::from(compressed),
            mtime: SystemTime::now(),
            generated_at: Instant::now(),
            content_type: ContentType::Other,
        };
        self.insert(key, entry.clone());

        Ok(entry.content)
    }

    pub fn get_or_create_compressed(
        &self,
        site_id: &str,
        path: &str,
        minified_content: &[u8],
        encoding: &str,
        source_version: u64,
    ) -> Result<Bytes, String> {
        let enc = match encoding {
            "gzip" => Encoding::Gzip,
            "br" => Encoding::Br,
            _ => return Ok(Bytes::from(minified_content.to_vec())),
        };

        let key = CacheKey {
            site_id: Arc::from(site_id),
            path: Arc::from(path),
            encoding: enc.clone(),
            source_version,
        };

        if let Some(entry) = self.get(&key) {
            return Ok(entry.content.clone());
        }

        let content = self
            .generate_compressed(site_id, path, minified_content, &enc, source_version)
            .map_err(|e| format!("{} compression failed: {}", encoding, e))?;

        Ok(content)
    }
}

pub struct MinifierGenerator;

impl MinifierGenerator {
    pub fn new() -> Self {
        Self
    }

    pub fn minify_css(&self, input: &str) -> Result<String, MinifierError> {
        use lightningcss::stylesheet::{MinifyOptions, ParserOptions, PrinterOptions};

        let mut stylesheet =
            lightningcss::stylesheet::StyleSheet::parse(input, ParserOptions::default())
                .map_err(|e| MinifierError::CssMinify(e.to_string()))?;

        stylesheet
            .minify(MinifyOptions::default())
            .map_err(|e| MinifierError::CssMinify(e.to_string()))?;

        let output = stylesheet
            .to_css(PrinterOptions {
                minify: true,
                ..Default::default()
            })
            .map_err(|e| MinifierError::CssMinify(e.to_string()))?;

        Ok(output.code)
    }

    pub fn minify_js(&self, input: &str) -> Result<String, MinifierError> {
        use minify_js::{minify, Session, TopLevelMode};

        let code = input.as_bytes();
        let session = Session::new();
        let mut out = Vec::new();

        minify(&session, TopLevelMode::Global, code, &mut out)
            .map_err(|e| MinifierError::JsMinify(e.to_string()))?;

        String::from_utf8(out).map_err(|e| MinifierError::JsMinify(e.to_string()))
    }

    pub fn minify_html(&self, input: &str) -> Result<String, MinifierError> {
        use minify_html::{minify, Cfg};

        let mut cfg = Cfg::new();
        cfg.minify_js = true;
        cfg.minify_css = true;

        let output = minify(input.as_bytes(), &cfg);

        String::from_utf8(output).map_err(|e| MinifierError::HtmlMinify(e.to_string()))
    }

    pub fn compress_gzip(&self, input: &[u8], level: u32) -> Result<Vec<u8>, MinifierError> {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let level = level.min(9);
        let compression = Compression::new(level);
        let mut encoder = GzEncoder::new(Vec::new(), compression);

        use std::io::Write;
        encoder
            .write_all(input)
            .map_err(|e| MinifierError::Compression(e.to_string()))?;

        encoder
            .finish()
            .map_err(|e| MinifierError::Compression(e.to_string()))
    }

    pub fn compress_brotli(&self, input: &[u8], level: u32) -> Result<Vec<u8>, MinifierError> {
        use brotli::CompressorWriter;

        let level = level.min(11);
        let mut output = Vec::new();
        {
            let mut encoder = CompressorWriter::new(&mut output, 4096, level, 22);

            use std::io::Write;
            encoder
                .write_all(input)
                .map_err(|e| MinifierError::Compression(e.to_string()))?;
            encoder
                .flush()
                .map_err(|e| MinifierError::Compression(e.to_string()))?;
        }

        Ok(output)
    }
}

impl Default for MinifierGenerator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::{remove_legacy_tree_with_bound, DEFAULT_CACHE_MAX_BYTES};
    #[test]
    fn sweep_stops_at_the_entry_bound() {
        let root = tempfile::tempdir().expect("sweep root");
        let legacy = root.path().join("site");
        std::fs::create_dir_all(&legacy).expect("legacy root");
        for index in 0..8 {
            std::fs::write(legacy.join(format!("entry-{index}")), b"legacy").expect("legacy entry");
        }
        let mut warning = None;

        let removed = remove_legacy_tree_with_bound(root.path(), "site", 4, |path, bound| {
            warning = Some((path.to_path_buf(), bound));
        })
        .expect("bounded sweep");

        assert_eq!(
            removed, 3,
            "root counts toward the bound, four entries visited"
        );
        assert_eq!(warning, Some((legacy.clone(), 4)));
        let remaining = std::fs::read_dir(&legacy)
            .expect("unvisited residue remains for a future bounded sweep")
            .count();
        assert_eq!(remaining, 5);
    }

    #[cfg(unix)]
    #[test]
    fn sweep_removes_symlink_residue() {
        let root = tempfile::tempdir().expect("sweep root");
        let outside = tempfile::tempdir().expect("outside target");
        let legacy = root.path().join("site");
        std::fs::create_dir_all(&legacy).expect("legacy root");
        std::fs::write(outside.path().join("protected"), b"outside").expect("outside file");
        std::os::unix::fs::symlink(outside.path(), legacy.join("linked-dir"))
            .expect("directory symlink");
        std::os::unix::fs::symlink(outside.path().join("protected"), legacy.join("linked-file"))
            .expect("file symlink");

        let removed =
            remove_legacy_tree_with_bound(root.path(), "site", 8, |_, _| {}).expect("sweep");

        assert_eq!(removed, 2, "both symlinks are removed as files");
        assert!(!legacy.exists());
        assert_eq!(
            std::fs::read(outside.path().join("protected")).expect("outside file survives"),
            b"outside"
        );
    }

    #[test]
    fn default_byte_budget_is_256_mib() {
        let config = synvoid_config::site::SiteStaticConfig::default();
        let minifier = super::MinifierConfig::from_site_config("site", &config);
        assert_eq!(minifier.cache_max_bytes, DEFAULT_CACHE_MAX_BYTES);
    }
}
