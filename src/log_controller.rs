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
    /// `None` once [`SiteLogSink::close`] has taken it.
    ///
    /// The writer task holds an `Arc<Self>`, so while the sink also kept a
    /// sender the task was an owner of the channel it reads from and
    /// `recv()` could never observe closure. Putting the sender behind the
    /// lock is what makes the explicit close possible (audit finding C5).
    tx: Mutex<Option<mpsc::Sender<String>>>,
    dropped: AtomicU64,
    write_errors: AtomicU64,
    rotations: AtomicU64,
    rotation_failures: AtomicU64,
    /// Test-only proof that the writer task drained and left its loop.
    #[cfg(test)]
    writer_finished: std::sync::atomic::AtomicBool,
}

fn unix_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn unix_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Per-process tie-breaker for rotations that land on the same nanosecond
/// (or on a clock whose granularity is coarser than a nanosecond).
fn next_rotation_sequence() -> u64 {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    SEQUENCE.fetch_add(1, Ordering::Relaxed)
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

/// `<path>.<unix_nanos>.<sequence>`.
fn rotated_path(path: &Path, stamp_nanos: u128, sequence: u64) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{stamp_nanos}.{sequence}"));
    PathBuf::from(name)
}

/// The first free name at or after `candidate`.
///
/// `rename(2)` replaces its target on Unix, so a rotation that reused a name
/// would silently destroy the previous segment (audit finding C10). The
/// nanosecond stamp plus the sequence keeps two rotations distinct; this
/// probe keeps them distinct even when that name is already taken on disk.
fn unique_rotated_path(candidate: PathBuf) -> PathBuf {
    if !candidate.exists() {
        return candidate;
    }
    let base = candidate.as_os_str().to_os_string();
    let mut attempt: u32 = 0;
    loop {
        attempt += 1;
        let mut name = base.clone();
        name.push(format!(".{attempt}"));
        let next = PathBuf::from(name);
        if !next.exists() {
            return next;
        }
    }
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
            tx: Mutex::new(Some(tx)),
            dropped: AtomicU64::new(0),
            write_errors: AtomicU64::new(0),
            rotations: AtomicU64::new(0),
            rotation_failures: AtomicU64::new(0),
            #[cfg(test)]
            writer_finished: std::sync::atomic::AtomicBool::new(false),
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
            // The sender is gone and the queue is drained, so this task will
            // never be woken again. Tests observe this flag to prove that a
            // removed or re-pathed site released its task.
            #[cfg(test)]
            sink.writer_finished.store(true, Ordering::SeqCst);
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

    /// Successful rotations: segments created by this process.
    pub fn rotations(&self) -> u64 {
        self.rotations.load(Ordering::Relaxed)
    }

    /// Rotations that could not rename the live file or could not reopen it.
    pub fn rotation_failures(&self) -> u64 {
        self.rotation_failures.load(Ordering::Relaxed)
    }

    /// True once the writer task drained its queue and left the loop.
    ///
    /// Test-only: production proves the same thing through the closed
    /// channel, which is what lets `recv()` return `None`.
    #[cfg(test)]
    pub(crate) fn writer_finished(&self) -> bool {
        self.writer_finished.load(Ordering::SeqCst)
    }

    /// Queue a line. Never blocks: a full or closed channel increments
    /// `synvoid_site_log_dropped_total{site}` and returns false.
    pub fn enqueue(&self, line: &str) -> bool {
        let sender = self.tx.lock();
        let Some(sender) = sender.as_ref() else {
            self.record_drop();
            return false;
        };
        if sender.capacity() == 0 {
            self.record_drop();
            return false;
        }
        match sender.try_send(line.to_string()) {
            Ok(()) => true,
            Err(_) => {
                self.record_drop();
                false
            }
        }
    }

    /// Stop accepting lines and let the writer task end.
    ///
    /// Taking the sender is what unblocks `rx.recv()`: the task holds an
    /// `Arc` of this sink, so while the sink also kept a sender the channel
    /// could never close (audit finding C5) and the task plus its file
    /// descriptor outlived the site. Lines already queued are still drained
    /// and flushed by the task before it exits, so closing right after the
    /// last `enqueue` does not lose them.
    pub fn close(&self) {
        let sender = self.tx.lock().take();
        drop(sender);
        self.flush();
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
        let Some(writer) = state.writer.as_mut() else {
            // Unreachable through `open`/`rotate`: a failed write or reopen
            // now keeps the previous handle. Count rather than discard.
            self.record_write_error();
            return;
        };
        if writer
            .write_all(line.as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .is_err()
        {
            // Keep the handle: the next line retries and counts again. Turning
            // the sink off here discarded every later line with no metric
            // (audit finding C10).
            self.record_write_error();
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
        let candidate = rotated_path(&self.spec.path, unix_nanos(), next_rotation_sequence());
        self.rotate_locked_to(state, candidate);
    }

    /// [`Self::rotate_locked`] with the first segment name supplied, so a
    /// test can reserve that exact name and prove the rotation steps aside
    /// instead of overwriting it.
    fn rotate_locked_to(&self, state: &mut SinkState, candidate: PathBuf) {
        if let Some(writer) = state.writer.as_mut() {
            let _ = writer.flush();
            let _ = writer.get_ref().sync_all();
        }
        match std::fs::rename(&self.spec.path, unique_rotated_path(candidate)) {
            Ok(()) => {
                self.rotations.fetch_add(1, Ordering::Relaxed);
                metrics::counter!("synvoid_site_log_rotations_total", "site" => self.site_id.clone())
                    .increment(1);
                // The rename moved the live file; reopen the configured path
                // so the next line starts a fresh segment.
                match open_append(&self.spec.path) {
                    Ok(writer) => state.writer = Some(writer),
                    Err(error) => {
                        // Keep the handle the rename moved: lines still land
                        // in the rotated segment instead of being discarded.
                        self.record_rotation_failure(
                            &error,
                            "rotated, but the live path could not be reopened",
                        );
                    }
                }
            }
            Err(error) => {
                // Leave the current file open and writable. The sink keeps
                // serving and the failure is counted instead of parking it.
                self.record_rotation_failure(&error, "could not rename the live file");
            }
        }
        state.bytes = 0;
        state.day = unix_day();
        self.prune_rotated();
    }

    /// Count a rotation that did not produce a usable fresh segment.
    ///
    /// The caller resets the size counter so a persistently failing rotation
    /// retries after the next `max_size_mb` of lines instead of emitting one
    /// error per line.
    fn record_rotation_failure(&self, error: &std::io::Error, context: &str) {
        self.rotation_failures.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("synvoid_site_log_rotation_failures_total", "site" => self.site_id.clone())
            .increment(1);
        self.record_write_error();
        tracing::error!(
            site = %self.site_id,
            path = %self.spec.path.display(),
            %error,
            "{context}"
        );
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
        match open_append(&self.spec.path) {
            Ok(writer) => {
                state.writer = Some(writer);
                state.bytes = match std::fs::metadata(&self.spec.path) {
                    Ok(meta) => meta.len(),
                    Err(_) => 0,
                };
            }
            Err(error) => {
                // Keep the previous handle: the lines still land in the file
                // it points at, and the failure is counted. Setting the
                // writer to `None` here turned every later line into a silent
                // discard (audit finding C10).
                self.record_rotation_failure(&error, "site access log could not be reopened");
            }
        }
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
    /// Superseded sinks are closed *after* the swap: removing the map entry
    /// drops one owner and `close` drops the sender, so the writer task can
    /// drain, exit and release its descriptor (audit finding C5).
    pub fn reconcile(&self, desired: &HashMap<String, SiteLogSpec>) -> ReconcileOutcome {
        let mut outcome = ReconcileOutcome::default();
        let mut open: HashMap<String, Arc<SiteLogSink>> = HashMap::new();
        let mut retired: Vec<Arc<SiteLogSink>> = Vec::new();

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
                            retired.push(previous);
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

        {
            let sinks = self.sinks.read();
            for (site_id, sink) in sinks.iter() {
                if !desired.contains_key(site_id) {
                    retired.push(Arc::clone(sink));
                    outcome.closed.push(site_id.clone());
                }
            }
        }

        *self.sinks.write() = open;

        // Closed last: a request that already cloned a retired sink still
        // sees a live channel until the registry points at the replacement.
        for sink in retired {
            sink.close();
        }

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

    /// Segments this process rotated aside, matching `<stem>.*`.
    fn rotated_segments(dir: &Path, stem: &str) -> Vec<PathBuf> {
        let prefix = format!("{stem}.");
        let mut segments: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("read temp dir")
            .flatten()
            .map(|entry| entry.path())
            .filter(|candidate| {
                candidate
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| name.starts_with(&prefix))
                    .unwrap_or(false)
            })
            .collect();
        segments.sort();
        segments
    }

    /// C5: removing a site must end its writer task, not just flush it. The
    /// task holds an `Arc` of the sink, so only dropping the sink's sender can
    /// unblock `recv()` and release the descriptor.
    #[tokio::test]
    async fn removed_site_closes_its_sink_and_the_task_exits() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("blog.access.log");
        let registry = SiteLogRegistry::new();
        registry.reconcile(&desired(&[("blog", path.clone())]));
        let sink = registry.sink("blog").expect("blog sink");
        registry.dispatch("blog", "last-line-of-a-removed-site");

        let outcome = registry.reconcile(&HashMap::new());
        assert_eq!(outcome.closed, vec!["blog".to_string()]);
        assert_eq!(registry.len(), 0, "a removed site leaves no entry behind");
        assert!(!registry.has_sink("blog"));

        for _ in 0..400 {
            if sink.writer_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            sink.writer_finished(),
            "the writer task must exit once the site is gone; it still owns the channel"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read the closed log"),
            "last-line-of-a-removed-site\n",
            "the line queued before the close is drained, not dropped"
        );
    }

    /// C5: a re-pathed site opens the replacement and closes the previous
    /// file; the previous file keeps the lines written before the move.
    #[tokio::test]
    async fn replaced_sink_closes_the_previous_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let first = dir.path().join("blog.access.log");
        let second = dir.path().join("blog.access.log.moved");
        let registry = SiteLogRegistry::new();
        registry.reconcile(&desired(&[("blog", first.clone())]));
        let previous = registry.sink("blog").expect("first sink");
        registry.dispatch("blog", "before-the-path-changed");
        wait_for(&first, "before-the-path-changed").await;

        let outcome = registry.reconcile(&desired(&[("blog", second.clone())]));
        assert_eq!(outcome.opened, vec!["blog".to_string()]);
        assert_eq!(registry.len(), 1);
        let current = registry.sink("blog").expect("second sink");
        assert!(current.path().ends_with("blog.access.log.moved"));
        assert!(
            !Arc::ptr_eq(&previous, &current),
            "the registry must serve the replacement"
        );

        for _ in 0..400 {
            if previous.writer_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            previous.writer_finished(),
            "the replaced sink's writer task must exit, releasing the old file"
        );

        registry.dispatch("blog", "after-the-path-changed");
        wait_for(&second, "after-the-path-changed").await;
        let previous_text = std::fs::read_to_string(&first).expect("read the previous log");
        assert_eq!(previous_text, "before-the-path-changed\n");
    }

    /// C5: reloading a re-pathed site must not accumulate descriptors. Only
    /// descriptors pointing inside this test's temp directory are counted, so
    /// tests that run in parallel in the same binary cannot skew the delta.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reload_loop_does_not_grow_open_descriptors() {
        fn descriptors_under(dir: &Path) -> usize {
            std::fs::read_dir("/proc/self/fd")
                .map(|entries| {
                    entries
                        .flatten()
                        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
                        .filter(|target| target.starts_with(dir))
                        .count()
                })
                .unwrap_or(0)
        }

        let dir = tempfile::tempdir().expect("temp dir");
        let a = dir.path().join("site-a.access.log");
        let b = dir.path().join("site-b.access.log");
        let registry = SiteLogRegistry::new();
        registry.reconcile(&desired(&[("blog", a.clone())]));
        registry.dispatch("blog", "warm-up");
        wait_for(&a, "warm-up").await;

        let before = descriptors_under(dir.path());
        for index in 0..8 {
            let path = if index % 2 == 0 { b.clone() } else { a.clone() };
            registry.reconcile(&desired(&[("blog", path)]));
            registry.dispatch("blog", &format!("line-{index}"));
        }

        let mut after = descriptors_under(dir.path());
        for _ in 0..400 {
            after = descriptors_under(dir.path());
            if after <= before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            after <= before,
            "reloads leaked file descriptors: {before} -> {after}"
        );
    }

    /// C10: two rotations inside one wall-clock second must produce two
    /// segments. The old stamp was `unix_secs`, so the second rename replaced
    /// the first segment.
    #[tokio::test]
    async fn rotation_stamp_is_unique_within_one_second() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("blog.access.log");
        let mut sized = spec(path.clone());
        sized.rotation = SiteLogRotation::Size;
        sized.max_size_bytes = 1;
        let sink = SiteLogSink::open("blog", sized).expect("open sink");

        sink.write_line("first-segment");
        sink.write_line("second-segment");
        sink.flush();

        let segments = rotated_segments(dir.path(), "blog.access.log");
        assert_eq!(
            segments.len(),
            2,
            "two rotations inside one second must keep two segments: {segments:?}"
        );
        let mut contents: Vec<String> = segments
            .iter()
            .map(|segment| std::fs::read_to_string(segment).expect("read segment"))
            .collect();
        contents.sort();
        assert_eq!(contents, vec!["first-segment\n", "second-segment\n"]);
        assert_eq!(sink.rotations(), 2);
    }

    /// C10: a rotation must never rename over an existing segment. The test
    /// reserves the name the rotation would pick first, then checks the live
    /// file landed beside it instead of replacing it.
    #[tokio::test]
    async fn rotation_does_not_overwrite_an_existing_segment() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("blog.access.log");
        let sink = SiteLogSink::open("blog", spec(path.clone())).expect("open sink");
        sink.write_line("live-line");
        sink.flush();

        let candidate = rotated_path(&path, 1, 1);
        std::fs::write(&candidate, "existing-segment\n").expect("write the older segment");

        let mut state = sink.state.lock();
        sink.rotate_locked_to(&mut state, candidate.clone());
        drop(state);

        assert_eq!(
            std::fs::read_to_string(&candidate).expect("read the older segment"),
            "existing-segment\n",
            "rotation must not overwrite a segment that already exists"
        );
        let segments = rotated_segments(dir.path(), "blog.access.log");
        assert_eq!(
            segments.len(),
            2,
            "the older segment and the new one must coexist: {segments:?}"
        );
        let written = segments
            .iter()
            .find(|segment| **segment != candidate)
            .expect("new segment");
        assert_eq!(
            std::fs::read_to_string(written).expect("read the new segment"),
            "live-line\n"
        );
        assert!(path.exists(), "the live path is reopened for the next line");
        assert_eq!(sink.rotations(), 1);
    }

    /// C10: a reopen that fails must keep the previous handle and count the
    /// failure. The old code set `writer = None`, so every later line vanished
    /// with no metric.
    #[tokio::test]
    async fn reopen_failure_keeps_writing_and_counts() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("blog.access.log");
        let moved = dir.path().join("blog.moved.access.log");
        let sink = SiteLogSink::open("blog", spec(path.clone())).expect("open sink");

        // An operator moved the file and something else now occupies the
        // configured path, so reopening it fails.
        std::fs::rename(&path, &moved).expect("move the live file aside");
        std::fs::create_dir(&path).expect("occupy the configured path");

        sink.reopen();
        assert_eq!(sink.write_errors(), 1, "a failed reopen must be counted");

        sink.write_line("after-the-failed-reopen");
        sink.flush();

        let text = std::fs::read_to_string(&moved).expect("read the still-open file");
        assert_eq!(
            text, "after-the-failed-reopen\n",
            "the previous handle keeps writing instead of discarding lines"
        );
    }
}
