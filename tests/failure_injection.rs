//! Root-test ownership: COMPOSITION
//! Rationale: validates fault injection across supervisor, block-store, and plugin crates
//!
//! Failure-injection tests for SynVoid subsystems.
//!
//! Each test injects a specific failure into a subsystem and verifies
//! that the system fails gracefully: correct error types, correct state,
//! no panics, and appropriate fallback behavior.
//!
//! These are unit/integration tests — no full process spawning required.

use std::net::IpAddr;
use std::time::Duration;

use synvoid_block_store::{
    BlockStore, BlocklistCatchupResult, BlocklistEventCursor, BlocklistEventLog,
};
use synvoid_config::DenyListLimitsConfig;
use synvoid_core::block_store::{BlockProvenance, BlockTargetKind, BlocklistEvent};

#[tokio::test]
async fn supervisor_critical_task_failure_counted_in_shutdown_report() {
    use synvoid::supervisor::task_registry::{
        SupervisorTaskClass, SupervisorTaskOutcome, SupervisorTaskRegistry,
    };

    let mut registry = SupervisorTaskRegistry::new();

    registry.register(
        "failing_task",
        SupervisorTaskClass::CriticalControlPlane,
        tokio::spawn(async { SupervisorTaskOutcome::Failed("injected failure".to_string()) }),
    );

    registry.register(
        "healthy_task",
        SupervisorTaskClass::BestEffortMaintenance,
        tokio::spawn(async { SupervisorTaskOutcome::Completed }),
    );

    // Let spawned tasks actually run.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let report = registry.shutdown_and_join(Duration::from_secs(5)).await;

    assert_eq!(
        report.failed, 1,
        "Expected 1 failed task, got {}",
        report.failed
    );
    assert_eq!(
        report.completed, 1,
        "Expected 1 completed task, got {}",
        report.completed
    );
    assert_eq!(
        registry.active_count(),
        0,
        "Registry should be empty after shutdown"
    );
}

#[test]
fn supervisor_shutdown_cause_task_failed_is_fatal_with_correct_metadata() {
    use synvoid::supervisor::shutdown::SupervisorShutdownCause;

    let cause = SupervisorShutdownCause::TaskFailed {
        task: "mesh_sync",
        reason: "DHT lookup timed out".to_string(),
    };

    // TaskFailed must be fatal (triggers restart/alerting).
    assert!(cause.is_fatal(), "TaskFailed should be fatal");

    // Metric label must be stable for dashboards.
    assert_eq!(cause.metric_label(), "task_failed");

    let display = format!("{}", cause);
    assert!(
        display.contains("mesh_sync"),
        "Display should include task name: {}",
        display
    );
    assert!(
        display.contains("DHT lookup timed out"),
        "Display should include reason: {}",
        display
    );
}

#[test]
fn blocklist_catchup_cursor_beyond_retained_history_requests_snapshot() {
    let mut log = BlocklistEventLog::new(5);

    let now = synvoid_utils::safe_unix_timestamp();
    for i in 0..10 {
        let event = BlocklistEvent::block_ip(
            &format!("10.0.0.{}", i),
            "test",
            "global",
            BlockProvenance::default(),
            now + i,
        );
        log.append(event);
    }

    let cursor = BlocklistEventCursor {
        since_sequence: Some(3),
        max_events: 100,
    };

    let result: BlocklistCatchupResult = log.query_since(&cursor);

    assert!(
        !result.history_complete,
        "History should be incomplete since cursor 3 < oldest retained 5"
    );
    assert!(
        result.snapshot_required,
        "snapshot_required should be true when cursor is before oldest retained event"
    );
    assert_eq!(
        result.events.len(),
        5,
        "Should return all 5 retained events"
    );
}

#[test]
fn blocklist_snapshot_apply_rejects_stale_records_via_target_state() {
    let store = BlockStore::new(true, None, DenyListLimitsConfig::default());
    let now = synvoid_utils::safe_unix_timestamp();

    // This creates target state with operation=Unblock, preventing resurrection.
    let block_event = BlocklistEvent::block_ip(
        "192.168.1.100",
        "initial_block",
        "global",
        BlockProvenance::default(),
        now,
    );
    let block_result = store.apply_blocklist_event(&block_event);
    assert_eq!(
        block_result,
        synvoid_block_store::BlocklistApplyResult::Applied,
        "Initial block should be applied"
    );

    let unblock_event = BlocklistEvent::unblock_ip(
        "192.168.1.100",
        "global",
        BlockProvenance::default(),
        now + 200, // Newer timestamp
    );
    let unblock_result = store.apply_blocklist_event(&unblock_event);
    assert_eq!(
        unblock_result,
        synvoid_block_store::BlocklistApplyResult::Applied,
        " Unblock should be applied"
    );

    // The snapshot should be rejected because the Unblock tombstone is newer.
    let snapshot = synvoid_core::block_store::BlocklistSnapshotChunk {
        ip_blocks: vec![synvoid_core::block_store::BlockRecord {
            target_kind: BlockTargetKind::Ip,
            identifier: "192.168.1.100".to_string(),
            reason: "stale_snapshot_block".to_string(),
            blocked_at: now, // Older than the Unblock at now+200
            ban_expire_seconds: 3600,
            site_scope: "global".to_string(),
            access_count: 0,
            last_access: now,
            provenance: BlockProvenance::default(),
        }],
        mesh_blocks: vec![],
        target_state_records: vec![],
        next_page_token: None,
        has_more: false,
        snapshot_complete: true,
        truncated_reason: None,
    };

    let snapshot_result = store.apply_blocklist_snapshot(&snapshot);

    assert_eq!(
        snapshot_result.stale_records_ignored, 1,
        "Stale snapshot Block should be ignored (Unblock tombstone is newer)"
    );
    assert_eq!(
        snapshot_result.ip_blocks_applied, 0,
        "Stale record should not be applied"
    );

    let ip: IpAddr = "192.168.1.100".parse().unwrap();
    assert!(
        store.is_blocked(&ip, "global").is_none(),
        "IP should remain unblocked after stale snapshot rejection"
    );
}

#[test]
fn plugin_load_failure_returns_error_manager_remains_usable() {
    use synvoid_plugin_runtime::plugin_manager::PluginManager;
    use synvoid_plugin_runtime::wasm_runtime::WasmPluginError;

    let manager = PluginManager::new();

    let result = manager.load_wasm_plugin(std::path::Path::new("/nonexistent/fake_plugin.wasm"));

    match result {
        Err(WasmPluginError::LoadFailed(msg)) => {
            assert!(
                !msg.is_empty(),
                "LoadFailed error message should not be empty"
            );
        }
        Err(other) => {
            panic!("Expected WasmPluginError::LoadFailed, got: {:?}", other);
        }
        Ok(_) => {
            panic!("Loading a nonexistent plugin should fail");
        }
    }

    assert!(
        manager.wasm_manager().list_plugins().is_empty(),
        "Plugin list should be empty after failed load"
    );

    let result2 =
        manager.load_wasm_plugin(std::path::Path::new("/nonexistent/another_plugin.wasm"));
    assert!(
        result2.is_err(),
        "Second load attempt should also fail gracefully"
    );
}

#[tokio::test]
async fn worker_critical_task_panic_classified_as_panic_exit() {
    use synvoid::worker::task_registry::{TaskExitReason, WorkerTaskRegistry};

    let mut registry = WorkerTaskRegistry::new();
    let mut exit_rx = registry.subscribe_exits();

    registry.spawn_critical("critical_panic_test", async {
        panic!("injected critical failure");
    });

    let exit = tokio::time::timeout(Duration::from_secs(2), exit_rx.recv())
        .await
        .expect("Should receive exit notification within timeout")
        .expect("Broadcast channel should be open");

    assert_eq!(exit.name, "critical_panic_test");

    match &exit.reason {
        TaskExitReason::Panic(msg) => {
            assert!(
                msg.contains("injected critical failure"),
                "Panic message should contain the injected text: {}",
                msg
            );
        }
        other => {
            panic!("Expected TaskExitReason::Panic, got: {:?}", other);
        }
    }

    assert!(
        exit.reason.is_abnormal(),
        "Panic should be classified as abnormal"
    );

    let exits = registry
        .shutdown_and_join(Duration::from_secs(2), Duration::from_secs(2))
        .await;
    assert_eq!(registry.active_count(), 0);
    let _ = exits; // Just verify no panic during shutdown.
}

#[test]
fn blocklist_event_log_deduplication_prevents_double_insertion() {
    let mut log = BlocklistEventLog::new(100);
    let now = synvoid_utils::safe_unix_timestamp();

    let event = BlocklistEvent::block_ip(
        "10.0.0.1",
        "duplicate_test",
        "global",
        BlockProvenance::default(),
        now,
    )
    .with_event_id("unique-event-001".to_string());

    let seq1 = log.append(event.clone());
    assert_eq!(seq1, Some(0), "First append should return sequence 0");

    let seq2 = log.append(event);
    assert_eq!(seq2, None, "Duplicate event_id should return None (no-op)");

    assert_eq!(
        log.len(),
        1,
        "Log should contain exactly 1 event after dedup"
    );

    let cursor = BlocklistEventCursor {
        since_sequence: None,
        max_events: 100,
    };
    let result = log.query_since(&cursor);
    assert_eq!(
        result.events.len(),
        1,
        "Query should return exactly 1 event"
    );
}

#[tokio::test]
async fn worker_task_registry_no_task_leak_on_shutdown_timeout() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use synvoid::worker::task_registry::{TaskExitReason, WorkerTaskRegistry};

    let mut registry = WorkerTaskRegistry::new();
    let counter = Arc::new(AtomicU64::new(0));

    for _ in 0..5 {
        let c = counter.clone();
        registry.spawn_background("spinner", async move {
            loop {
                c.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
    }

    assert_eq!(registry.background_count(), 5);

    // Shutdown with a very short timeout — tasks should be aborted.
    let exits = registry
        .shutdown_and_join(Duration::from_millis(100), Duration::from_millis(100))
        .await;

    assert_eq!(
        exits.len(),
        5,
        "All 5 spinning tasks should appear in exits"
    );
    for exit in &exits {
        assert_eq!(
            exit.reason,
            TaskExitReason::Aborted,
            "Spinning task {} should be aborted, got {:?}",
            exit.name,
            exit.reason
        );
    }

    assert_eq!(
        registry.active_count(),
        0,
        "Registry should have 0 active tasks after shutdown"
    );

    let after = counter.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after_wait = counter.load(Ordering::Relaxed);
    assert!(
        after_wait <= after + 2,
        "Tasks should have stopped after abort: after={}, after_wait={}",
        after,
        after_wait
    );
}

#[test]
fn blockstore_disabled_all_operations_are_noop() {
    let store = BlockStore::new(false, None, DenyListLimitsConfig::default());
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    assert!(
        !store.block_ip(ip, "test", 3600, "global"),
        "block_ip should return false when store is disabled"
    );

    assert!(
        store.is_blocked(&ip, "global").is_none(),
        "is_blocked should return None when store is disabled"
    );

    assert!(
        !store.unblock_ip(&ip, "global"),
        "unblock_ip should return false when store is disabled"
    );

    let event = BlocklistEvent::block_ip(
        "10.0.0.1",
        "test",
        "global",
        BlockProvenance::default(),
        synvoid_utils::safe_unix_timestamp(),
    );
    let result = store.apply_blocklist_event(&event);
    assert_eq!(
        result,
        synvoid_block_store::BlocklistApplyResult::StoreDisabled,
        "apply_blocklist_event should return StoreDisabled when disabled"
    );

    let snapshot = synvoid_core::block_store::BlocklistSnapshotChunk {
        ip_blocks: vec![synvoid_core::block_store::BlockRecord {
            target_kind: BlockTargetKind::Ip,
            identifier: "10.0.0.2".to_string(),
            reason: "test".to_string(),
            blocked_at: 0,
            ban_expire_seconds: 3600,
            site_scope: "global".to_string(),
            access_count: 0,
            last_access: 0,
            provenance: BlockProvenance::default(),
        }],
        mesh_blocks: vec![],
        target_state_records: vec![],
        next_page_token: None,
        has_more: false,
        snapshot_complete: true,
        truncated_reason: None,
    };
    let snap_result = store.apply_blocklist_snapshot(&snapshot);
    assert_eq!(
        snap_result.ip_blocks_applied, 0,
        "Snapshot apply should produce 0 applied when disabled"
    );
}

#[test]
fn supervisor_shutdown_cause_fatal_classification_is_complete() {
    use synvoid::supervisor::shutdown::SupervisorShutdownCause;

    let all_causes = vec![
        SupervisorShutdownCause::Requested,
        SupervisorShutdownCause::DrainTimeout,
        SupervisorShutdownCause::IpcListenerFailed("test".into()),
        SupervisorShutdownCause::ControlApiFailed("test".into()),
        SupervisorShutdownCause::WorkerHealthFatal("test".into()),
        SupervisorShutdownCause::ProcessManagerFailed("test".into()),
        SupervisorShutdownCause::TaskFailed {
            task: "test",
            reason: "test".into(),
        },
        SupervisorShutdownCause::InternalInvariant("test".into()),
    ];

    for cause in &all_causes {
        let is_non_fatal = matches!(
            cause,
            SupervisorShutdownCause::Requested | SupervisorShutdownCause::DrainTimeout
        );
        assert_eq!(
            cause.is_fatal(),
            !is_non_fatal,
            "{:?} should have is_fatal={} but got is_fatal={}",
            cause,
            !is_non_fatal,
            cause.is_fatal()
        );
    }
}
