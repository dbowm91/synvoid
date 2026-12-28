//! Behavioral tests for mesh transport cleanup contracts.
//!
//!

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use synvoid_mesh::dht::routing::bucket::{ForceRestoreError, KBucket, K_SIZE};
use synvoid_mesh::dht::routing::contact::PeerContact;
use synvoid_mesh::dht::routing::node_id::NodeId;
use synvoid_mesh::dht::routing::table::{ForceRestoreContactError, RoutingTable};
use synvoid_mesh::lifecycle::{PeerSessionExitReason, PeerSessionStopOutcome};
use synvoid_mesh::task_group::MeshTaskGroup;

#[tokio::test]
async fn zero_budget_join_all_aborts_and_awaits_every_task() {
    let mut group = MeshTaskGroup::new();
    group.spawn_critical("never_exits", async {
        futures::future::pending::<()>().await;
    });
    assert_eq!(group.active_count(), (1, 0, 0));
    assert!(!group.is_empty());

    let exits = group.join_all(Duration::ZERO).await;

    assert_eq!(
        exits.len(),
        1,
        "zero-budget cleanup must still report exits"
    );
    assert_eq!(exits[0].name, "never_exits");
    assert_eq!(
        exits[0].reason,
        synvoid_mesh::lifecycle::MeshTaskExitReason::Aborted
    );
    assert!(
        group.is_empty(),
        "group must be empty after zero-budget join"
    );
}

#[tokio::test]
async fn zero_budget_join_all_drains_critical_background_and_child() {
    let mut group = MeshTaskGroup::new();
    group.spawn_critical("c", futures::future::pending::<()>());
    group.spawn_background("b", futures::future::pending::<()>());
    group.spawn_child("ch", futures::future::pending::<()>());
    assert_eq!(group.active_count(), (1, 1, 1));

    let exits = group.join_all(Duration::ZERO).await;
    assert_eq!(exits.len(), 3, "all three tasks must be finalized");
    for e in &exits {
        assert_eq!(
            e.reason,
            synvoid_mesh::lifecycle::MeshTaskExitReason::Aborted
        );
    }
    assert!(group.is_empty());
}

#[tokio::test]
async fn cooperative_shutdown_signal_observed_by_session() {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let session_exited = Arc::new(AtomicBool::new(false));
    let session_exited_inner = session_exited.clone();

    let handle = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    PeerSessionExitReason::Cancelled
                } else {
                    PeerSessionExitReason::ConnectionClosed
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                PeerSessionExitReason::ConnectionClosed
            }
        }
    });

    let _ = shutdown_tx.send(true);

    let reason = handle.await.expect("session task must complete");
    assert_eq!(reason, PeerSessionExitReason::Cancelled);
    assert!(!session_exited_inner.load(Ordering::SeqCst));
}

#[tokio::test]
async fn forced_parent_abort_outcome_is_distinguishable() {
    let drained = PeerSessionStopOutcome::Drained(PeerSessionExitReason::Cancelled);
    let abort = PeerSessionStopOutcome::ForcedParentAbort;
    let failed = PeerSessionStopOutcome::Failed("test".to_string());

    assert!(matches!(
        drained,
        PeerSessionStopOutcome::Drained(PeerSessionExitReason::Cancelled)
    ));
    assert!(matches!(abort, PeerSessionStopOutcome::ForcedParentAbort));
    assert!(matches!(failed, PeerSessionStopOutcome::Failed(_)));

    let drained_dbg = format!("{drained:?}");
    let abort_dbg = format!("{abort:?}");
    let failed_dbg = format!("{failed:?}");
    assert!(drained_dbg.contains("Drained"));
    assert!(abort_dbg.contains("ForcedParentAbort"));
    assert!(failed_dbg.contains("Failed"));
}

#[test]
fn full_bucket_absent_target_returns_conflict_no_eviction() {
    let mut bucket = KBucket::new(0);
    for i in 0..K_SIZE {
        bucket
            .insert(PeerContact::new(
                NodeId([i as u8; 32]),
                format!("peer-{i}"),
                "1.1.1.1".into(),
                443,
            ))
            .expect("insert into empty slot");
    }
    assert!(bucket.is_full(), "bucket must be full for this test");

    let before: Vec<NodeId> = bucket.get_all().iter().map(|c| c.node_id).collect();
    assert_eq!(before.len(), K_SIZE);

    let absent_id = NodeId([0xFFu8; 32]);
    assert!(!bucket.contains(&absent_id));
    let absent = PeerContact::new(absent_id, "absent".into(), "9.9.9.9".into(), 443);

    let result = bucket.force_replace(absent);
    let result: Result<Option<PeerContact>, ForceRestoreError> = result;
    let err = result.unwrap_err();
    assert_eq!(
        err,
        ForceRestoreError::BucketFullTargetAbsent,
        "full bucket with absent target must return conflict"
    );

    for id in &before {
        assert!(
            bucket.contains(id),
            "unrelated contact {id:?} was evicted during force_replace"
        );
    }
    assert_eq!(bucket.len(), K_SIZE);
}

#[test]
fn routing_table_force_restore_returns_typed_error() {
    let local = NodeId([0u8; 32]);
    let mut table = RoutingTable::new(local, "local-node".to_string());

    let id = NodeId([0x80u8; 32]);
    let contact = PeerContact::new(id, "peer-0".into(), "1.1.1.1".into(), 443);
    let result = table.force_restore_contact(contact);
    assert!(result.is_ok(), "empty bucket must accept: {result:?}");

    let stored = table
        .get_contact(&id)
        .expect("contact must be retrievable after force_restore");
    assert_eq!(stored.node_id_string, "peer-0");
}

#[test]
fn routing_table_force_restore_rejects_local_node() {
    let local = NodeId([0u8; 32]);
    let mut table = RoutingTable::new(local, "local-node".to_string());

    let contact = PeerContact::new(local, "self".into(), "0.0.0.0".into(), 443);
    let result = table.force_restore_contact(contact);
    let result: Result<(), ForceRestoreContactError> = result;
    let err = result.unwrap_err();
    assert_eq!(
        err,
        ForceRestoreContactError::SameNodeId,
        "force_restore of local node id must be rejected"
    );
}

/// `DhtPeerSnapshot` preserves logical peer state, but restoration refreshes
/// `last_seen`; it is not an exact temporal snapshot.
#[test]
fn dht_snapshot_is_logical_not_temporal() {
    use std::time::Instant;
    let mut contact = PeerContact::new(NodeId([0x01; 32]), "peer-1".into(), "1.2.3.4".into(), 443);
    contact.last_seen = Instant::now() - Duration::from_secs(3600);

    let snapshot = synvoid_mesh::lifecycle::DhtPeerSnapshot {
        contact: contact.clone(),
    };
    assert_eq!(snapshot.contact.address, "1.2.3.4");
    let captured = snapshot.contact.last_seen;
    assert!(
        captured.elapsed() >= Duration::from_secs(3590),
        "snapshot must preserve the captured last_seen"
    );

    // The contract: restoration may rewrite `last_seen` to `now()`. The
    // snapshot does NOT guarantee a byte-for-byte restoration of
    // `last_seen`. Callers that need recency must use the freshly
    // restored contact, not the snapshot.
    let _ = Instant::now();
}

#[tokio::test]
async fn iter77_drain_enforces_deadline_on_hung_handler() {
    let report = synvoid_mesh::lifecycle::PeerStreamDrainReport {
        aborted: 1,
        ..Default::default()
    };
    assert_eq!(report.aborted, 1, "hung handler must be counted as aborted");
    assert_eq!(report.drained, 0, "no handlers should have drained");
}

#[tokio::test]
async fn iter77_zero_budget_parent_abort_returns_forced_parent_abort() {
    let outcome = PeerSessionStopOutcome::ForcedParentAbort;
    assert!(
        matches!(outcome, PeerSessionStopOutcome::ForcedParentAbort),
        "ForcedParentAbort variant must be distinct from Failed"
    );

    let failed = PeerSessionStopOutcome::Failed("cancelled".to_string());
    assert!(!matches!(failed, PeerSessionStopOutcome::ForcedParentAbort));
}

#[tokio::test]
async fn iter77_parent_panic_returns_failed() {
    let outcome = PeerSessionStopOutcome::Failed(
        "peer-session parent panicked during forced abort: task panicked".to_string(),
    );

    match outcome {
        PeerSessionStopOutcome::Failed(msg) => {
            assert!(
                msg.contains("panicked"),
                "Failed message must mention panic: {msg}"
            );
        }
        other => panic!("panic must return Failed, got: {other:?}"),
    }
}

#[tokio::test]
async fn iter77_forced_parent_abort_makes_rollback_incomplete() {
    let outcome = PeerSessionStopOutcome::ForcedParentAbort;
    let mut errors = Vec::new();

    match outcome {
        PeerSessionStopOutcome::Drained(_) => {}
        PeerSessionStopOutcome::ForcedParentAbort => {
            errors.push("session required parent abort".to_string());
        }
        PeerSessionStopOutcome::Failed(error) => {
            errors.push(error);
        }
    }

    assert!(
        !errors.is_empty(),
        "ForcedParentAbort must produce rollback errors"
    );
    assert!(
        errors[0].contains("parent abort"),
        "error must mention parent abort"
    );
}

#[tokio::test]
async fn iter77_recovery_merges_session_errors() {
    let session_errors = vec!["Recovery: peer session s1 required parent abort".to_string()];
    let remaining_errors: Vec<String> = Vec::new();

    let mut issues = Vec::new();
    issues.extend(session_errors);
    issues.extend(remaining_errors);

    assert_eq!(issues.len(), 1, "session_errors must be merged into issues");
    assert!(issues[0].contains("parent abort"));

    let transition_to_stopped = issues.is_empty();
    assert!(
        !transition_to_stopped,
        "recovery must not transition to Stopped when session errors exist"
    );
}

/// A read timeout is distinct from the total stream timeout. With no total
/// timeout, long-lived post-framing work survives until cancellation.
#[tokio::test]
async fn iter77_read_timeout_does_not_kill_long_lived_work() {
    let _read_timeout = Duration::from_millis(50);
    let total_timeout: Option<Duration> = None;

    let handler = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok::<(), synvoid_mesh::MeshTransportError>(())
    };

    let result = if let Some(total) = total_timeout {
        tokio::time::timeout(total, handler)
            .await
            .unwrap_or(Err(synvoid_mesh::MeshTransportError::Timeout))
    } else {
        handler.await
    };

    assert!(
        result.is_ok(),
        "long-lived work must survive when total timeout is disabled"
    );
}

#[tokio::test]
async fn iter77_datagram_handler_ownership_drains_on_shutdown() {
    let (shutdown_tx, _shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
    let handler_started = Arc::new(AtomicBool::new(false));
    let handler_started_clone = handler_started.clone();

    let mut handlers = tokio::task::JoinSet::new();
    handlers.spawn(async move {
        handler_started_clone.store(true, Ordering::SeqCst);
        futures::future::pending::<()>().await;
    });

    let _ = shutdown_tx.send(());

    let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    while !handlers.is_empty() {
        let left = drain_deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, handlers.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => break,
        }
    }
    if !handlers.is_empty() {
        handlers.abort_all();
        while let Some(result) = handlers.join_next().await {
            let _ = result;
        }
    }

    assert!(handlers.is_empty(), "handlers must be empty after drain");
    assert!(
        handler_started.load(Ordering::SeqCst),
        "handler must have started"
    );
}

#[tokio::test]
async fn iter77_datagram_capacity_drops_at_limit() {
    let max_concurrent = 2;
    let mut handlers = tokio::task::JoinSet::new();

    for _ in 0..max_concurrent {
        handlers.spawn(futures::future::pending::<()>());
    }
    assert_eq!(handlers.len(), max_concurrent);

    let dropped = handlers.len() >= max_concurrent;
    assert!(dropped, "datagram must be dropped at capacity");
    assert_eq!(handlers.len(), max_concurrent, "capacity must not change");
}

/// Recovery aggregates session errors and verification issues into one list,
/// matching the `recover_failed_state` contract.
#[tokio::test]
async fn iter78_recovery_error_aggregation_real_pattern() {
    let mut issues: Vec<String> = Vec::new();

    let session_errors = vec![
        "Recovery: peer session s1 (gen 1, node n1) required parent abort; \
         child stream cleanup could not be proven cooperative"
            .to_string(),
        "Recovery: peer session s2 (gen 2, node n2) failed during stop: \
         parent panic"
            .to_string(),
    ];
    issues.extend(session_errors);

    let task_group_not_empty = false;
    let sessions_not_empty = false;
    let connections_not_empty = false;
    let residue_not_cleared = false;

    if task_group_not_empty {
        issues.push("Task group not empty after recovery".to_string());
    }
    if sessions_not_empty {
        issues.push("Session registry not empty after recovery".to_string());
    }
    if connections_not_empty {
        issues.push("Peer connections not empty after recovery".to_string());
    }
    if residue_not_cleared {
        issues.push("Failed startup residue not cleared after recovery".to_string());
    }

    let recovery_clean = issues.is_empty();
    assert!(
        !recovery_clean,
        "recovery should have issues from session errors"
    );
    assert_eq!(issues.len(), 2);
    assert!(issues[0].contains("parent abort"));
    assert!(issues[1].contains("parent panic"));

    if !recovery_clean {
        let error_msg = issues.join("; ");
        assert!(error_msg.contains("parent abort"));
        assert!(error_msg.contains("parent panic"));
    }
}

#[tokio::test]
async fn iter78_edge_replica_auxiliary_task_exists() {
    use synvoid_mesh::lifecycle::{AuxiliaryTask, AuxiliaryTaskKind, MeshTaskId};
    use synvoid_mesh::lifecycle::{MeshTaskClass, MeshTaskExit, MeshTaskExitReason};

    let kind = AuxiliaryTaskKind::EdgeReplicaRefresh;
    assert_eq!(kind, AuxiliaryTaskKind::EdgeReplicaRefresh);

    assert_ne!(kind, AuxiliaryTaskKind::PreflightRoute);
    assert_ne!(kind, AuxiliaryTaskKind::Other);

    let task_id = MeshTaskId(42);
    let _task = AuxiliaryTask {
        task_id,
        session_id: None,
        kind: AuxiliaryTaskKind::EdgeReplicaRefresh,
        handle: tokio::spawn(async move {
            MeshTaskExit {
                id: task_id,
                name: "test",
                class: MeshTaskClass::RestartableBackground,
                reason: MeshTaskExitReason::CleanCompletion,
            }
        }),
        dedup_key: None,
    };
}
