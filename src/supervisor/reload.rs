//! Supervisor-mediated configuration reload.
//!
//! The supervisor's own configuration is what a restarted worker loads, and it
//! is the only process that can reach every registered worker. Both supervisor
//! entry points — the `--rehash` / `SIGHUP` command and the gRPC control plane
//! — must therefore reload from disk and broadcast through the same code, or
//! one of them will report a success it did not achieve (the defect the
//! reload-truthfulness audit found on the gRPC `ReloadConfig` route).

use synvoid_ipc::{ConfigReloadDelivery, ProcessManager};

use crate::supervisor::state::SupervisorState;

/// What a supervisor reload actually did.
///
/// `delivery.sent` confirms successful IPC writes, never that a worker applied
/// the configuration. `success()` therefore means "the supervisor re-read its
/// own configuration and no send failed", which is the strongest claim this
/// layer can support without an application acknowledgement.
#[derive(Debug, Clone)]
pub(crate) struct SupervisorReloadReport {
    pub main_reloaded: bool,
    pub reload_error: Option<String>,
    pub failed_sites: Vec<(String, String)>,
    pub delivery: ConfigReloadDelivery,
}

impl SupervisorReloadReport {
    /// Registered workers considered by the broadcast (sent + failed +
    /// unconnected). Pool workers have no reload IPC channel and are excluded.
    pub(crate) fn registered(&self) -> usize {
        self.delivery.sent + self.delivery.failed + self.delivery.unconnected
    }

    /// Delivery-truthful sentence shared by the IPC reply and the gRPC
    /// response, so the two entry points cannot describe the same event
    /// differently.
    pub(crate) fn delivery_message(&self) -> String {
        let mut message = format!(
            "Config reload delivery: {} sent, {} failed, {} unconnected ({} registered worker(s)).",
            self.delivery.sent,
            self.delivery.failed,
            self.delivery.unconnected,
            self.registered(),
        );
        if let Some(error) = self.reload_error.as_deref() {
            message.push_str(&format!(" Supervisor config reload failed: {error}."));
        } else if !self.failed_sites.is_empty() {
            let failures = self
                .failed_sites
                .iter()
                .map(|(site, error)| format!("{site}: {error}"))
                .collect::<Vec<_>>()
                .join("; ");
            message.push_str(&format!(
                " Supervisor config reload had failed sites: {failures}."
            ));
        }
        message
    }

    /// True only when the supervisor re-read its configuration cleanly and
    /// every registered worker with a live IPC accepted the message.
    ///
    /// A failed site file goes through the HTTP route as a partial `Applied`
    /// (the rest applied), but a boolean control-plane response cannot express
    /// "partly applied", so it reports non-success and names the files.
    pub(crate) fn success(&self) -> bool {
        self.reload_error.is_none() && self.failed_sites.is_empty() && self.delivery.failed == 0
    }
}

/// Re-read the supervisor's configuration from disk and fan the reload out to
/// every registered worker.
///
/// A failure to reload the supervisor's own copy does not stop the broadcast:
/// workers re-read the same files independently, and a restart-required worker
/// setting may still be valid. The failure is reported instead of swallowed.
pub(crate) async fn reload_supervisor_and_broadcast(
    pm: &ProcessManager,
    state: &SupervisorState,
) -> SupervisorReloadReport {
    let (reload_error, failed_sites, main_reloaded, config_dir) = {
        let mut config = state.config.write().await;
        let config_dir = config.config_dir.clone();
        match config.reload_from_disk() {
            Ok(report) => {
                let failed_sites = report.failures();
                if !failed_sites.is_empty() {
                    tracing::error!(
                        failed_sites = ?failed_sites,
                        "Supervisor config reload reported failed sites; continuing with worker broadcast"
                    );
                }
                (None, failed_sites, true, config_dir)
            }
            Err(error) => {
                let message = error.to_string();
                // Keep broadcasting: see the function documentation.
                tracing::error!(
                    error = %message,
                    "Supervisor config reload failed; continuing with worker broadcast"
                );
                (Some(message), Vec::new(), false, config_dir)
            }
        }
    };

    let delivery = pm.broadcast_config_reload(config_dir).await;
    SupervisorReloadReport {
        main_reloaded,
        reload_error,
        failed_sites,
        delivery,
    }
}
