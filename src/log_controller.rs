use parking_lot::RwLock;
use std::sync::LazyLock;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

pub static LOG_LEVEL: LazyLock<RwLock<String>> = LazyLock::new(|| RwLock::new("info".to_string()));

pub fn init_logging_with_dynamic_level(level: &str) {
    *LOG_LEVEL.write() = level.to_string();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .init();
}

/// Stderr variant for stdio-framed children: stdout is the IPC frame channel
/// and must carry nothing but length-delimited frames.
pub fn init_logging_with_dynamic_level_stderr(level: &str) {
    *LOG_LEVEL.write() = level.to_string();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr as fn() -> std::io::Stderr),
        )
        .init();
}

pub fn get_log_level() -> String {
    LOG_LEVEL.read().clone()
}

pub fn set_log_level(level: &str) -> Result<String, String> {
    let valid_levels = ["trace", "debug", "info", "warn", "error"];
    let level_lower = level.to_lowercase();

    if !valid_levels.contains(&level_lower.as_str()) {
        return Err(format!(
            "Invalid log level: {}. Valid levels: {:?}",
            level, valid_levels
        ));
    }

    *LOG_LEVEL.write() = level_lower.clone();
    tracing::info!("Log level changed to {}", level_lower);
    Ok(level_lower)
}

// ── Per-site access-log sinks (audit finding M3, design A) ───────────────
//
// One `BufWriter<File>` per site that declares a `[logging] path`, fed by a
// bounded channel and drained by a dedicated writer task. The request path only
// ever calls `try_send`: logging must never block a response, so a full channel
// drops the line and counts it instead. A site with no `path` keeps today's
// behaviour exactly — it has no sink here and the caller falls back to the
// process-wide access-log sink.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::config::site::SiteLogRotation;

/// Lines buffered per site before `try_send` starts dropping.
pub const SITE_LOG_CHANNEL_CAPACITY: usize = 8192;

/// Everything needed to open one site sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteLogSpec {
    pub path: PathBuf,
    pub rotation: SiteLogRotation,
    pub max_size_bytes: u64,
    pub keep: u32,
    pub format: String,
}

/// What the caller should do with a line routed at a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchOutcome {
    /// Written (or dropped after counting) by this site's own sink.
    Owned,
    /// The site declared no `path`; fall through to the global sink.
    Global,
}

struct SinkState {
    writer: Option<BufWriter<File>>,
    bytes: u64,
    day: u64,
}

/// One site's log destination.
pub struct SiteLogSink {
    site_id: String,
    spec: SiteLogSpec,
    state: Mutex<SinkState>,
    tx: mpsc::Sender<String>,
    dropped: AtomicU64,
    write_errors: AtomicU64,
}

fn unix_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn open_append(path: &Path) -> std::io::Result<BufWriter<File>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    Ok(BufWriter::new(file))
}

fn rotated_path(path: &Path, stamp: u64) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{stamp}"));
    PathBuf::from(name)
}

impl SiteLogSink {
    /// Open a sink and start its writer task. The file is opened eagerly so a
    /// bad path fails at startup rather than silently losing lines forever.
    pub fn open(site_id: &str, spec: SiteLogSpec) -> std::io::Result<Arc<Self>> {
        let writer = open_append(&spec.path)?;
        let (tx, rx) = mpsc::channel(SITE_LOG_CHANNEL_CAPACITY);
        let sink = Arc::new(Self {
            site_id: site_id.to_string(),
            spec,
            state: Mutex::new(SinkState {
                writer: Some(writer),
                bytes: 0,
                day: unix_day(),
            }),
            tx,
            dropped: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
        });
        Self::spawn_writer(Arc::clone(&sink), rx);
        Ok(sink)
    }

    fn spawn_writer(sink: Arc<Self>, mut rx: mpsc::Receiver<String>) {
        tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                sink.write_line(&line);
                // Durability without per-line fsync: once the queue drains, push
                // the buffered tail to the OS so a reader sees the line.
                if rx.is_empty() {
                    sink.flush();
                }
            }
            sink.flush();
        });
    }

    pub fn site_id(&self) -> &str {
        &self.site_id
    }

    pub fn spec(&self) -> &SiteLogSpec {
        &self.spec
    }

    pub fn path(&self) -> &Path {
        &self.spec.path
    }

    /// Lines dropped because the channel was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Write failures observed by the writer task.
    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    /// Queue a line. Never blocks: a full or closed channel increments
    /// `synvoid_site_log_dropped_total{site}` and returns false.
    pub fn enqueue(&self, line: &str) -> bool {
        if self.tx.capacity() == 0 {
            self.record_drop();
            return false;
        }
        match self.tx.try_send(line.to_string()) {
            Ok(()) => true,
            Err(_) => {
                self.record_drop();
                false
            }
        }
    }

    fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("synvoid_site_log_dropped_total", "site" => self.site_id.clone())
            .increment(1);
    }

    fn record_write_error(&self) {
        self.write_errors.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("synvoid_site_log_write_errors_total", "site" => self.site_id.clone())
            .increment(1);
    }

    fn write_line(&self, line: &str) {
        let mut state = self.state.lock();
        let written = match state.writer.as_mut() {
            Some(writer) => writer
                .write_all(line.as_bytes())
                .and_then(|_| writer.write_all(b"\n"))
                .is_ok(),
            None => return,
        };
        if !written {
            self.record_write_error();
            state.writer = None;
            return;
        }
        state.bytes += line.len() as u64 + 1;
        let size_due = self.spec.rotation == SiteLogRotation::Size
            && self.spec.max_size_bytes > 0
            && state.bytes >= self.spec.max_size_bytes;
        let day_due = self.spec.rotation == SiteLogRotation::Daily && state.day != unix_day();
        if size_due || day_due {
            self.rotate_locked(&mut state);
        }
    }

    /// Roll the current file aside and start a fresh one.
    ///
    /// The buffered tail is flushed and fsynced before the rename, so a crash
    /// mid-rotation leaves either the whole previous segment or the whole new
    /// one, never a half-written log.
    fn rotate_locked(&self, state: &mut SinkState) {
        if let Some(writer) = state.writer.as_mut() {
            let _ = writer.flush();
            let _ = writer.get_ref().sync_all();
        }
        state.writer = None;
        let rotated = rotated_path(&self.spec.path, unix_secs());
        let _ = std::fs::rename(&self.spec.path, &rotated);
        state.writer = open_append(&self.spec.path).ok();
        state.bytes = 0;
        state.day = unix_day();
        self.prune_rotated();
    }

    fn prune_rotated(&self) {
        let keep = self.spec.keep as usize;
        if keep == 0 {
            return;
        }
        let Some(parent) = self.spec.path.parent() else {
            return;
        };
        let Some(stem) = self.spec.path.file_name().and_then(|n| n.to_str()) else {
            return;
        };
        let prefix = format!("{stem}.");
        let mut rotated: Vec<PathBuf> = match std::fs::read_dir(parent) {
            Ok(entries) => entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|candidate| {
                    candidate
                        .file_name()
                        .and_then(|name| name.to_str())
                        .map(|name| name.starts_with(&prefix))
                        .unwrap_or(false)
                })
                .collect(),
            Err(_) => return,
        };
        if rotated.len() <= keep {
            return;
        }
        rotated.sort();
        let excess = rotated.len() - keep;
        for path in rotated.into_iter().take(excess) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Flush the buffer and open the configured path again.
    ///
    /// This is the SIGHUP path: an external logrotate has moved the file, and
    /// the next line must land in the new inode.
    pub fn reopen(&self) {
        let mut state = self.state.lock();
        if let Some(writer) = state.writer.as_mut() {
            let _ = writer.flush();
            let _ = writer.get_ref().sync_all();
        }
        state.writer = open_append(&self.spec.path).ok();
        state.bytes = match std::fs::metadata(&self.spec.path) {
            Ok(meta) => meta.len(),
            Err(_) => 0,
        };
    }

    /// Flush and fsync without reopening.
    pub fn flush(&self) {
        let mut state = self.state.lock();
        if let Some(writer) = state.writer.as_mut() {
            let _ = writer.flush();
            let _ = writer.get_ref().sync_all();
        }
    }
}

/// The set of per-site sinks owned by the process.
#[derive(Default)]
pub struct SiteLogRegistry {
    sinks: parking_lot::RwLock<HashMap<String, Arc<SiteLogSink>>>,
}

/// What [`SiteLogRegistry::reconcile`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub opened: Vec<String>,
    pub closed: Vec<String>,
    pub kept: usize,
}

impl SiteLogRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.sinks.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of sites with a sink of their own, for `/health` tenancy.
    pub fn sites_with_own_log(&self) -> usize {
        self.len()
    }

    pub fn has_sink(&self, site_id: &str) -> bool {
        self.sinks.read().contains_key(site_id)
    }

    pub fn sink(&self, site_id: &str) -> Option<Arc<SiteLogSink>> {
        self.sinks.read().get(site_id).cloned()
    }

    /// Route a line: write it to the site sink, or report that the caller must
    /// use the global sink.
    pub fn dispatch(&self, site_id: &str, line: &str) -> DispatchOutcome {
        match self.sink(site_id) {
            Some(sink) => {
                sink.enqueue(line);
                DispatchOutcome::Owned
            }
            None => DispatchOutcome::Global,
        }
    }

    /// Open, close and swap sinks so the registry matches `desired`.
    ///
    /// A changed path opens the replacement first and only then swaps, so a
    /// failed open leaves the site on its previous file instead of losing it.
    pub fn reconcile(&self, desired: &HashMap<String, SiteLogSpec>) -> ReconcileOutcome {
        let mut outcome = ReconcileOutcome::default();
        let mut open: HashMap<String, Arc<SiteLogSink>> = HashMap::new();

        for (site_id, spec) in desired {
            let existing = self.sink(site_id);
            match existing {
                Some(existing) if existing.spec() == spec => {
                    outcome.kept += 1;
                    open.insert(site_id.clone(), existing);
                }
                other => match SiteLogSink::open(site_id, spec.clone()) {
                    Ok(sink) => {
                        if let Some(previous) = other {
                            previous.flush();
                        }
                        outcome.opened.push(site_id.clone());
                        open.insert(site_id.clone(), sink);
                    }
                    Err(error) => {
                        tracing::warn!(
                            site = %site_id,
                            path = %spec.path.display(),
                            %error,
                            "site access log could not be opened; keeping the previous sink"
                        );
                        if let Some(previous) = other {
                            outcome.kept += 1;
                            open.insert(site_id.clone(), previous);
                        }
                    }
                },
            }
        }

        for (site_id, sink) in self.sinks.read().iter() {
            if !desired.contains_key(site_id) {
                sink.flush();
                outcome.closed.push(site_id.clone());
            }
        }

        *self.sinks.write() = open;
        outcome.opened.sort();
        outcome.closed.sort();
        outcome
    }

    /// SIGHUP: every sink flushes and reopens its path.
    pub fn reopen_all(&self) -> usize {
        let sinks: Vec<Arc<SiteLogSink>> = self.sinks.read().values().cloned().collect();
        for sink in &sinks {
            sink.reopen();
        }
        sinks.len()
    }

    /// Flush every sink (graceful shutdown).
    pub fn flush_all(&self) {
        let sinks: Vec<Arc<SiteLogSink>> = self.sinks.read().values().cloned().collect();
        for sink in &sinks {
            sink.flush();
        }
    }
}

/// The process-wide per-site access-log registry.
///
/// One process owns one set of open files, so the request path
/// (`AdminState::emit`), the startup reconcile and the reload reconcile must
/// agree on the same instance. Keeping it lazy means a deployment with no
/// site `path` pays for an empty map and nothing else.
pub fn global_site_log_registry() -> Arc<SiteLogRegistry> {
    static REGISTRY: LazyLock<Arc<SiteLogRegistry>> =
        LazyLock::new(|| Arc::new(SiteLogRegistry::new()));
    REGISTRY.clone()
}

/// Build the desired sink map from a site table.
///
/// Sites without a `path` are absent, which is how "keep the global sink" is
/// expressed. Callers pass `&config.sites`.
pub fn desired_site_log_specs(
    sites: &std::collections::HashMap<String, crate::config::site::SiteConfig>,
) -> HashMap<String, SiteLogSpec> {
    let mut specs = HashMap::new();
    for (site_id, site) in sites {
        if let Some(spec) = site_log_spec(site_id, &site.logging) {
            specs.insert(site_id.clone(), spec);
        }
    }
    specs
}

/// The sink spec a site declares, or `None` when it uses the global sink.
pub fn site_log_spec(
    _site_id: &str,
    logging: &crate::config::site::SiteLoggingConfig,
) -> Option<SiteLogSpec> {
    let path = logging.own_path()?;
    Some(SiteLogSpec {
        path: PathBuf::from(path),
        rotation: logging.resolved_rotate(),
        max_size_bytes: logging.resolved_max_size_mb().saturating_mul(1024 * 1024),
        keep: logging.resolved_keep(),
        format: logging.resolved_format().to_string(),
    })
}

#[cfg(test)]
mod site_log_registry_tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    fn spec(path: PathBuf) -> SiteLogSpec {
        SiteLogSpec {
            path,
            rotation: SiteLogRotation::None,
            max_size_bytes: 256 * 1024 * 1024,
            keep: 7,
            format: "combined".to_string(),
        }
    }

    fn desired(entries: &[(&str, PathBuf)]) -> HashMap<String, SiteLogSpec> {
        entries
            .iter()
            .map(|(site, path)| ((*site).to_string(), spec(path.clone())))
            .collect()
    }

    /// The writer task is asynchronous; poll the file rather than sleeping a
    /// fixed interval, so the test is fast on an idle machine and still bounded.
    async fn wait_for(path: &Path, needle: &str) {
        for _ in 0..400 {
            if let Ok(text) = std::fs::read_to_string(path) {
                if text.contains(needle) {
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let seen = std::fs::read_to_string(path).unwrap_or_default();
        panic!(
            "{needle:?} never reached {}; file held: {seen:?}",
            path.display()
        );
    }

    /// M3 design A: two sites with distinct paths produce two files, and neither
    /// contains the other's lines.
    #[tokio::test]
    async fn site_with_a_path_writes_only_its_own_lines() {
        let dir = tempfile::tempdir().expect("temp dir");
        let blog = dir.path().join("blog.access.log");
        let shop = dir.path().join("shop.access.log");
        let registry = SiteLogRegistry::new();
        registry.reconcile(&desired(&[("blog", blog.clone()), ("shop", shop.clone())]));

        assert_eq!(
            registry.dispatch("blog", "blog-only-line"),
            DispatchOutcome::Owned
        );
        assert_eq!(
            registry.dispatch("shop", "shop-only-line"),
            DispatchOutcome::Owned
        );

        wait_for(&blog, "blog-only-line").await;
        wait_for(&shop, "shop-only-line").await;

        let blog_text = std::fs::read_to_string(&blog).expect("read blog log");
        let shop_text = std::fs::read_to_string(&shop).expect("read shop log");
        assert!(blog_text.contains("blog-only-line"), "{blog_text:?}");
        assert!(!blog_text.contains("shop-only-line"), "{blog_text:?}");
        assert!(shop_text.contains("shop-only-line"), "{shop_text:?}");
        assert!(!shop_text.contains("blog-only-line"), "{shop_text:?}");
    }

    /// A site with no `path` keeps today's global sink: no spec, no file, and
    /// `dispatch` tells the caller to fall through.
    #[tokio::test]
    async fn site_without_a_path_uses_the_global_sink() {
        let logging = crate::config::site::SiteLoggingConfig {
            enabled: Some(true),
            format: Some("json".to_string()),
            ..Default::default()
        };
        assert!(!logging.has_own_path());
        assert!(site_log_spec("blog", &logging).is_none());

        let registry = SiteLogRegistry::new();
        assert_eq!(
            registry.dispatch("blog", "goes to the global sink"),
            DispatchOutcome::Global
        );
        assert!(registry.is_empty());
        assert_eq!(registry.sites_with_own_log(), 0);
    }

    /// A full channel drops and counts instead of blocking the caller.
    ///
    /// The test runs on a current-thread runtime and never awaits inside the
    /// loop, so the writer task cannot drain the queue: every line past the
    /// capacity must be dropped by `try_send`.
    #[tokio::test]
    async fn full_log_channel_drops_and_counts_without_blocking() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sink =
            SiteLogSink::open("blog", spec(dir.path().join("blog.access.log"))).expect("open sink");

        let extra = 100usize;
        let mut rejected = 0u64;
        for index in 0..(SITE_LOG_CHANNEL_CAPACITY + extra) {
            if !sink.enqueue(&format!("line-{index}")) {
                rejected += 1;
            }
        }

        assert!(
            rejected >= extra as u64,
            "a full channel must drop, saw {rejected} rejections"
        );
        assert_eq!(sink.dropped(), rejected, "every rejection is counted");
        assert_eq!(sink.write_errors(), 0);
    }

    /// SIGHUP reopens the configured path after an external logrotate moved it.
    #[tokio::test]
    async fn sighup_reopens_site_logs() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("blog.access.log");
        let registry = SiteLogRegistry::new();
        registry.reconcile(&desired(&[("blog", path.clone())]));

        registry.dispatch("blog", "before-rotate");
        wait_for(&path, "before-rotate").await;

        // What logrotate does: move the live file, then signal the process.
        let moved = dir.path().join("blog.access.log.1");
        std::fs::rename(&path, &moved).expect("move the live log aside");
        assert!(!path.exists());

        assert_eq!(registry.reopen_all(), 1);
        assert!(path.exists(), "SIGHUP recreates the configured path");

        registry.dispatch("blog", "after-rotate");
        wait_for(&path, "after-rotate").await;

        let moved_text = std::fs::read_to_string(&moved).expect("read moved log");
        let current_text = std::fs::read_to_string(&path).expect("read current log");
        assert!(moved_text.contains("before-rotate"), "{moved_text:?}");
        assert!(current_text.contains("after-rotate"), "{current_text:?}");
        assert!(!current_text.contains("before-rotate"), "{current_text:?}");
    }

    /// A reload reconciles the registry: open new, keep unchanged, close removed,
    /// and swap on a changed path.
    #[tokio::test]
    async fn reload_adds_and_removes_site_sinks() {
        let dir = tempfile::tempdir().expect("temp dir");
        let registry = SiteLogRegistry::new();

        let first = desired(&[("blog", dir.path().join("blog.log"))]);
        let outcome = registry.reconcile(&first);
        assert_eq!(outcome.opened, vec!["blog".to_string()]);
        assert_eq!(registry.len(), 1);

        let mut second = first.clone();
        second.insert("shop".to_string(), spec(dir.path().join("shop.log")));
        let outcome = registry.reconcile(&second);
        assert_eq!(outcome.opened, vec!["shop".to_string()]);
        assert_eq!(outcome.kept, 1, "the unchanged site keeps its sink");
        assert_eq!(registry.len(), 2);

        let mut third = second.clone();
        third.remove("blog");
        let outcome = registry.reconcile(&third);
        assert_eq!(outcome.closed, vec!["blog".to_string()]);
        assert!(!registry.has_sink("blog"));
        assert_eq!(registry.len(), 1);

        // A changed path opens the replacement before swapping.
        let mut fourth = HashMap::new();
        fourth.insert("shop".to_string(), spec(dir.path().join("shop-2.log")));
        let outcome = registry.reconcile(&fourth);
        assert_eq!(outcome.opened, vec!["shop".to_string()]);
        assert_eq!(outcome.kept, 0);
        let sink = registry.sink("shop").expect("shop sink");
        assert!(sink.path().ends_with("shop-2.log"), "{:?}", sink.path());
    }
}
