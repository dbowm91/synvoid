pub mod baseline;
pub mod collector;
pub mod persistence;
pub mod scorer;

pub use baseline::{BaselineLearner, BaselineStats, LearningStats};
pub use collector::{ThreatMetrics, ThreatMetricsCollector};
pub use persistence::sqlite::{BackupInfo, SqliteBackup, SqliteHistory};
pub use persistence::{BaselinePersistence, ThreatHistory, ThreatHistoryAll, ThreatHistorySample};
pub use scorer::{ThreatLevel, ThreatScore, ThreatScorer, ThreatStatus};

use crate::config::ThreatLevelConfig;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatLevelConfigExtended {
    pub learning_enabled: bool,
    pub learning_duration_secs: u32,
    pub sigma_scale_up: f64,
    pub sigma_scale_down: f64,
    pub attack_weight: f64,
    pub rate_limit_weight: f64,
    pub baseline_persist_path: Option<String>,
    pub history_retention_days: u32,
    pub history_flush_interval_secs: u32,
    pub use_sqlite_history: bool,
    pub violations_before_block: u32,
    pub violation_window_secs: u32,
    pub excluded_ips: Vec<String>,
    pub initial_level: u8,
    pub scale_up_attacks_per_min: u32,
    pub scale_down_window_secs: u32,
    pub scale_down_attacks_per_min: u32,
    pub persist_interval_attack_secs: u32,
    pub auto_scale: bool,
    pub scale_up_window_secs: u32,
    pub auto_deescalate_timeout_mins: u32,
}

impl Default for ThreatLevelConfigExtended {
    fn default() -> Self {
        Self::from(&ThreatLevelConfig::default())
    }
}

#[derive(Debug, Clone)]
pub struct LegacyThreatLevelConfig {
    pub escalation: LegacyEscalationConfig,
    pub auto_scale: bool,
    pub initial: u8,
    pub cooldown_secs: u32,
    pub scale_up_window_secs: u32,
    pub scale_up_attacks_per_min: u32,
    pub scale_down_window_secs: u32,
    pub scale_down_attacks_per_min: u32,
    pub persist_interval_normal_secs: u32,
    pub persist_interval_attack_secs: u32,
}

#[derive(Debug, Clone)]
pub struct LegacyEscalationConfig {
    pub enabled: bool,
    pub violations_before_block: u32,
    pub violation_window_secs: u32,
    pub excluded_ips: Vec<String>,
}

impl From<&ThreatLevelConfig> for ThreatLevelConfigExtended {
    fn from(config: &ThreatLevelConfig) -> Self {
        Self {
            learning_enabled: true,
            learning_duration_secs: 600,
            sigma_scale_up: 2.0,
            sigma_scale_down: 0.5,
            attack_weight: 2.0,
            rate_limit_weight: 1.5,
            baseline_persist_path: None,
            history_retention_days: 365,
            history_flush_interval_secs: config.persist_interval_normal_secs,
            use_sqlite_history: true,
            violations_before_block: config.escalation.violations_before_block,
            violation_window_secs: config.escalation.violation_window_secs,
            excluded_ips: config.escalation.excluded_ips.clone(),
            initial_level: config.initial,
            scale_up_attacks_per_min: config.scale_up_attacks_per_min,
            scale_down_window_secs: config.scale_down_window_secs,
            scale_down_attacks_per_min: config.scale_down_attacks_per_min,
            persist_interval_attack_secs: config.persist_interval_attack_secs,
            auto_scale: config.auto_scale,
            scale_up_window_secs: config.scale_up_window_secs,
            auto_deescalate_timeout_mins: config.auto_deescalate_timeout_mins,
        }
    }
}

pub struct ThreatLevelManager {
    collector: Arc<ThreatMetricsCollector>,
    learner: Arc<BaselineLearner>,
    scorer: Arc<ThreatScorer>,
    history: Arc<ThreatHistory>,
    sql_history: Option<Arc<SqliteHistory>>,
    persistence: Arc<BaselinePersistence>,

    current_level: AtomicU8,
    manual_override: AtomicU8,
    is_manual: AtomicU8,

    config: ThreatLevelConfigExtended,
    toml_config: ThreatLevelConfig,

    auto_scale_enabled: AtomicU8,
    elevated_since: RwLock<Instant>,

    last_evaluation: RwLock<Instant>,
    evaluation_interval: Duration,

    cooldown_until: RwLock<Instant>,
    cooldown_duration: Duration,

    scale_tx: broadcast::Sender<ThreatLevel>,
}

impl ThreatLevelManager {
    pub fn new(
        config: ThreatLevelConfig,
        data_dir: Option<PathBuf>,
        site_id: Option<String>,
    ) -> Arc<Self> {
        let extended_config = ThreatLevelConfigExtended::from(&config);
        let auto_scale_enabled = u8::from(config.auto_scale);
        let (scale_tx, _) = broadcast::channel(100);

        let collector = Arc::new(ThreatMetricsCollector::new());
        let learner = BaselineLearner::new(extended_config.learning_duration_secs);
        let scorer = Arc::new(ThreatScorer::new(
            extended_config.sigma_scale_up,
            extended_config.sigma_scale_down,
            extended_config.attack_weight,
            extended_config.rate_limit_weight,
        ));
        let history = Arc::new(ThreatHistory::new());

        let sql_history = if extended_config.use_sqlite_history {
            let sid = site_id.clone().unwrap_or_else(|| "global".to_string());
            match SqliteHistory::new(
                data_dir.clone(),
                sid,
                extended_config.history_flush_interval_secs,
            ) {
                Ok(h) => {
                    tracing::info!("Using SQLite-backed history storage");
                    Some(h)
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to initialize SQLite history, falling back to in-memory: {}",
                        e
                    );
                    None
                }
            }
        } else {
            None
        };

        let persistence = Arc::new(BaselinePersistence::new(data_dir, site_id.clone()));

        let config_clone = extended_config.clone();

        let now = Instant::now();
        let manager = Arc::new(Self {
            collector,
            learner,
            scorer,
            history,
            sql_history,
            persistence,
            current_level: AtomicU8::new(config.initial),
            manual_override: AtomicU8::new(0),
            is_manual: AtomicU8::new(0),
            config: config_clone,
            toml_config: config.clone(),
            auto_scale_enabled: AtomicU8::new(auto_scale_enabled),
            elevated_since: RwLock::new(now),
            last_evaluation: RwLock::new(now),
            evaluation_interval: Duration::from_secs(config.scale_up_window_secs as u64),
            cooldown_until: RwLock::new(now),
            cooldown_duration: Duration::from_secs(config.cooldown_secs as u64),
            scale_tx,
        });

        if extended_config.learning_enabled {
            manager.load_or_start_learning(site_id.as_deref());
        }

        manager
    }

    fn load_or_start_learning(&self, site_id: Option<&str>) {
        if let Ok(Some(baselines)) = self.persistence.load(site_id) {
            if !baselines.is_empty() {
                tracing::info!("Loaded existing baseline with {} metrics", baselines.len());
                for baseline in &baselines {
                    for _ in 0..baseline.samples {
                        let metric_name = &baseline.metric_name;
                        let value = match metric_name.as_str() {
                            "requests_per_minute" => baseline.mean,
                            "attacks_per_minute" => baseline.mean,
                            "rate_limit_hits_per_minute" => baseline.mean,
                            _ => baseline.mean,
                        };
                        self.learner.record_sample(metric_name, value);
                    }
                }
                return;
            }
        }

        tracing::info!(
            "Starting new baseline learning period ({}s)",
            self.config.learning_duration_secs
        );
        self.learner.start_learning();
    }

    pub fn record_request(&self) {
        self.collector.record_request();
    }

    pub fn record_attack(&self) {
        self.collector.record_attack();
    }

    pub fn record_rate_limit_hit(&self) {
        self.collector.record_rate_limit_hit();
    }

    pub fn record_blocked(&self) {
        self.collector.record_blocked();
    }

    pub fn get_level(&self) -> ThreatLevel {
        if self.is_manual.load(Ordering::Acquire) == 1 {
            return ThreatLevel(self.manual_override.load(Ordering::Acquire));
        }
        ThreatLevel(self.current_level.load(Ordering::Acquire))
    }

    pub fn set_level(&self, level: u8) {
        let new_level = ThreatLevel::new(level);
        self.manual_override.store(new_level.0, Ordering::Release);
        self.is_manual.store(1, Ordering::Release);
        self.current_level.store(new_level.0, Ordering::Release);
        if self.scale_tx.send(new_level).is_err() {
            crate::metrics::record_dropped_threat_level_event();
            tracing::warn!("Failed to send manual threat level change - scaler dropped");
        }
        tracing::info!("ThreatLevel manually set to {}", new_level);
    }

    pub fn reset_to_auto(&self) {
        let auto_level = self.toml_config.initial;
        self.current_level.store(auto_level, Ordering::Release);
        self.is_manual.store(0, Ordering::Release);
        *self.elevated_since.write() = Instant::now();
        if self.scale_tx.send(ThreatLevel(auto_level)).is_err() {
            crate::metrics::record_dropped_threat_level_event();
            tracing::warn!("Failed to send threat level reset - scaler dropped");
        }
        tracing::info!("ThreatLevel reset to auto mode (level {})", auto_level);
    }

    pub fn is_manual(&self) -> bool {
        self.is_manual.load(Ordering::Acquire) == 1
    }

    pub fn auto_scale_enabled(&self) -> bool {
        self.auto_scale_enabled.load(Ordering::Acquire) == 1
    }

    pub fn set_auto_scale_enabled(&self, enabled: bool) {
        self.auto_scale_enabled
            .store(u8::from(enabled), Ordering::Release);
        if enabled {
            self.reset_to_auto();
        }
        tracing::info!(
            "ThreatLevel auto-scale {}",
            if enabled { "enabled" } else { "disabled" }
        );
    }

    pub fn check_and_scale(&self) -> Option<ThreatLevel> {
        if !self.auto_scale_enabled() {
            return None;
        }
        if self.is_manual.load(Ordering::Acquire) == 1 {
            return None;
        }

        let now = Instant::now();

        {
            let cooldown = *self.cooldown_until.read();
            if now < cooldown {
                return None;
            }
        }

        {
            let last_eval = *self.last_evaluation.read();
            if now.duration_since(last_eval) < self.evaluation_interval {
                return None;
            }
        }

        *self.last_evaluation.write() = now;

        let metrics = self.collector.get_current_metrics();

        if self.learner.is_learning() {
            self.learner
                .record_sample("requests_per_minute", metrics.requests_per_minute as f64);
            self.learner
                .record_sample("attacks_per_minute", metrics.attacks_per_minute as f64);
            self.learner.record_sample(
                "rate_limit_hits_per_minute",
                metrics.rate_limit_hits_per_minute as f64,
            );

            if self.learner.is_learning_complete() {
                self.save_baseline();
                tracing::info!("Baseline learning complete");
            }

            return None;
        }

        let baselines = self.learner.get_all_baselines();
        let score = self.scorer.calculate_score(&metrics, &baselines);
        let score_level = if baselines.is_empty() {
            self.scorer.determine_level(&score)
        } else {
            self.scorer
                .determine_level_with_baseline(&score, &baselines)
        };

        let current = self.current_level.load(Ordering::Acquire);
        let mut target = score_level.as_u8();

        if metrics.attacks_per_minute >= self.toml_config.scale_up_attacks_per_min {
            target = target
                .max(current.saturating_add(1))
                .min(ThreatLevel::MAX.0);
        }

        if metrics.attacks_per_minute <= self.toml_config.scale_down_attacks_per_min
            && current > target
        {
            let timeout = Duration::from_secs(
                self.toml_config
                    .auto_deescalate_timeout_mins
                    .saturating_mul(60) as u64,
            );
            let elevated_since = *self.elevated_since.read();
            if now.duration_since(elevated_since) >= timeout {
                target = current.saturating_sub(1).max(target);
            }
        }

        let new_level = ThreatLevel::new(target);
        if new_level.as_u8() != current {
            self.current_level
                .store(new_level.as_u8(), Ordering::Release);
            if new_level.as_u8() > current {
                *self.elevated_since.write() = now;
            }
            *self.cooldown_until.write() = now + self.cooldown_duration;
            if self.scale_tx.send(new_level).is_err() {
                crate::metrics::record_dropped_threat_level_event();
                tracing::warn!("Failed to send auto threat level change - scaler dropped");
            }

            tracing::info!(
                "ThreatLevel auto-scaled: {} -> {} (score: {:.2}, attacks/min: {})",
                current,
                new_level.as_u8(),
                score.aggregate_score,
                metrics.attacks_per_minute
            );

            return Some(new_level);
        }

        None
    }

    pub fn record_history_sample(&self) {
        let metrics = self.collector.get_current_metrics();
        let baselines = self.learner.get_all_baselines();
        let score = self.scorer.calculate_score(&metrics, &baselines);
        let level = self.scorer.determine_level(&score);

        let now = crate::utils::safe_unix_timestamp() as i64;

        let sample = ThreatHistorySample {
            timestamp: now,
            level: level.as_u8(),
            score: score.aggregate_score,
            requests_per_second: metrics.requests_per_second,
            requests_per_minute: metrics.requests_per_minute,
            attacks_per_minute: metrics.attacks_per_minute,
            rate_limit_hits: metrics.rate_limit_hits_per_minute,
            blocked: metrics.blocked_per_minute,
        };

        self.history.add_sample(sample.clone());

        if let Some(ref sql_history) = self.sql_history {
            sql_history.add_sample(sample);
        }
    }

    pub fn get_throttling_multiplier(&self) -> f64 {
        let level = self.get_level();
        self.scorer.get_throttling_multiplier(level)
    }

    pub fn get_rate_limit_multiplier(&self) -> f32 {
        self.get_throttling_multiplier() as f32
    }

    pub fn get_status(&self) -> ThreatStatus {
        let metrics = self.collector.get_current_metrics();
        let baselines = self.learner.get_all_baselines();
        let score = self.scorer.calculate_score(&metrics, &baselines);
        let level = self.scorer.determine_level(&score);

        ThreatStatus {
            level: level.as_u8(),
            enforcement_level: self.get_level().as_u8(),
            score: score.aggregate_score,
            request_score: score.request_z_score,
            attack_score: score.attack_z_score,
            rate_limit_score: score.rate_limit_z_score,
            throttling_multiplier: self.scorer.get_throttling_multiplier(level),
            is_learning: self.learner.is_learning(),
            learning_progress: self.learner.learning_progress(),
            has_baseline: !baselines.is_empty(),
            is_manual: self.is_manual(),
            auto_scale_enabled: self.auto_scale_enabled(),
        }
    }

    pub fn get_metrics(&self) -> ThreatMetrics {
        self.collector.get_current_metrics()
    }

    pub fn get_totals(&self) -> (u64, u64, u64, u64) {
        self.collector.get_total_counts()
    }

    pub fn get_baselines(&self) -> Vec<BaselineStats> {
        self.learner.get_all_baselines()
    }

    pub fn get_learning_stats(&self) -> LearningStats {
        self.learner.get_learning_stats()
    }

    pub fn get_history(&self) -> ThreatHistoryAll {
        if let Some(ref sql_history) = self.sql_history {
            return sql_history.get_all_history();
        }
        self.history.get_all_history()
    }

    pub fn prune_history(&self) -> std::io::Result<usize> {
        if let Some(ref sql_history) = self.sql_history {
            return sql_history.prune(self.config.history_retention_days);
        }
        Ok(0)
    }

    pub fn get_history_sample_count(&self) -> i64 {
        if let Some(ref sql_history) = self.sql_history {
            return sql_history.get_total_sample_count();
        }
        0
    }

    pub fn get_base_ban_duration(&self, violations_count: u32) -> u64 {
        let level = self.get_level().as_u8();

        let base_seconds: u64 = match level {
            1 => 3600,
            2 => 14400,
            3 => 86400,
            4 => 604800,
            5 => 0,
            _ => 3600,
        };

        if base_seconds == 0 {
            return 0;
        }

        let multiplier = 2u64.saturating_pow(violations_count.saturating_sub(1));
        const MAX_BAN_SECS: u64 = 30 * 86400;
        base_seconds.saturating_mul(multiplier).min(MAX_BAN_SECS)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ThreatLevel> {
        self.scale_tx.subscribe()
    }

    pub fn get_legacy_config(&self) -> LegacyThreatLevelConfig {
        LegacyThreatLevelConfig {
            escalation: LegacyEscalationConfig {
                enabled: self.toml_config.escalation.enabled,
                violations_before_block: self.config.violations_before_block,
                violation_window_secs: self.config.violation_window_secs,
                excluded_ips: self.config.excluded_ips.clone(),
            },
            auto_scale: self.auto_scale_enabled(),
            initial: self.toml_config.initial,
            cooldown_secs: self.cooldown_duration.as_secs() as u32,
            scale_up_window_secs: self.toml_config.scale_up_window_secs,
            scale_up_attacks_per_min: self.toml_config.scale_up_attacks_per_min,
            scale_down_window_secs: self.toml_config.scale_down_window_secs,
            scale_down_attacks_per_min: self.toml_config.scale_down_attacks_per_min,
            persist_interval_normal_secs: self.toml_config.persist_interval_normal_secs,
            persist_interval_attack_secs: self.toml_config.persist_interval_attack_secs,
        }
    }

    pub fn history_sample_interval_secs(&self) -> u64 {
        self.toml_config.persist_interval_normal_secs.max(1) as u64
    }

    pub fn save_baseline(&self) {
        let baselines = self.learner.get_all_baselines();
        if baselines.is_empty() {
            return;
        }

        if let Err(e) = self
            .persistence
            .save(&baselines, self.config.learning_duration_secs, None)
        {
            tracing::error!("Failed to save baseline: {}", e);
        }
    }

    pub fn reset_baseline(&self) {
        self.learner.reset();
        self.learner.start_learning();
        tracing::info!("Baseline reset and learning restarted");
    }

    pub fn force_baseline_complete(&self) {
        let baselines = self.learner.get_all_baselines();
        if !baselines.is_empty() {
            self.save_baseline();
        }
        self.learner.complete_learning();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_level_manager_creation() {
        let config = ThreatLevelConfig::default();
        let manager = ThreatLevelManager::new(config, None, None);

        assert_eq!(manager.get_level().as_u8(), 1);
    }

    #[test]
    fn test_record_metrics() {
        let config = ThreatLevelConfig::default();
        let manager = ThreatLevelManager::new(config, None, None);

        manager.record_request();
        manager.record_request();
        manager.record_attack();
        manager.record_rate_limit_hit();

        let metrics = manager.get_metrics();
        assert_eq!(metrics.requests_per_minute, 2);
        assert_eq!(metrics.attacks_per_minute, 1);
    }

    #[test]
    fn test_manual_override() {
        let config = ThreatLevelConfig::default();
        let manager = ThreatLevelManager::new(config, None, None);

        manager.set_level(4);
        assert_eq!(manager.get_level().as_u8(), 4);
        assert!(manager.is_manual());

        manager.reset_to_auto();
        assert_eq!(manager.get_level().as_u8(), 1);
        assert!(!manager.is_manual());
    }

    #[test]
    fn test_threat_status() {
        let config = ThreatLevelConfig::default();
        let manager = ThreatLevelManager::new(config, None, None);

        manager.record_request();
        manager.record_request();

        let status = manager.get_status();
        assert!(status.level >= 1);
        assert_eq!(status.enforcement_level, manager.get_level().as_u8());
    }

    #[test]
    fn auto_scale_gate_blocks_scaling_when_disabled() {
        let mut config = ThreatLevelConfig::default();
        config.auto_scale = true;
        let manager = ThreatLevelManager::new(config, None, None);
        manager.set_auto_scale_enabled(false);
        for _ in 0..5 {
            manager.record_attack();
        }
        assert!(manager.check_and_scale().is_none());
    }

    #[test]
    fn legacy_config_honors_toml_auto_scale_not_learning() {
        let mut config = ThreatLevelConfig::default();
        config.auto_scale = false;
        config.scale_up_window_secs = 42;
        let manager = ThreatLevelManager::new(config, None, None);
        let legacy = manager.get_legacy_config();
        assert!(!legacy.auto_scale);
        assert_eq!(legacy.scale_up_window_secs, 42);
    }
}
