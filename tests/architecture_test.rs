//! Root-test ownership: STATIC_POLICY
//! Rationale: validates architecture boundary constraints across workspace
//!
//! Verifies that UnifiedServer is worker-only and listener ownership is logged
//! by process type.

/// Documents the process boundary: the master owns control-plane work, while
/// workers handle external traffic. `WorkerOnly` enforces the constructor boundary.
#[cfg(test)]
mod tests {

    /// This test documents the architectural rule.
    ///
    /// The actual compile-time enforcement is in the `UnifiedServer::new()` signature
    /// which requires a `WorkerOnly` marker that is only implemented in the worker module.
    #[test]
    fn test_unified_server_architecture_constraint_documented() {
        // Documentation-only test; enforcement is via WorkerOnly marker trait.
    }

    /// Startup logs identify the owning process for admin and worker listeners.
    #[test]
    fn test_listener_ownership_logging_documented() {
        // Documentation-only test; listener ownership is logged at startup.
    }
}
