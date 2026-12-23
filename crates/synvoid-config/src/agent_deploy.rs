use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::validation::ConfigValidationError;

/// Operator policy for agent-driven site deploy (proxy upstreams only).
#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct AgentDeployConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Allowed upstream URL prefixes for agent-created sites, e.g.
    /// `http://127.0.0.1:8080` or `http://10.0.0.0/8` is not supported — use host literals.
    #[serde(default)]
    pub upstream_allowlist: Vec<String>,
}

impl AgentDeployConfig {
    pub fn validate(&self) -> Result<(), ConfigValidationError> {
        if !self.enabled {
            return Ok(());
        }
        if self.upstream_allowlist.is_empty() {
            return Err(ConfigValidationError {
                field: "agent_deploy.upstream_allowlist".to_string(),
                message: "upstream_allowlist must be non-empty when agent_deploy.enabled = true"
                    .to_string(),
            });
        }
        for entry in &self.upstream_allowlist {
            if entry.trim().is_empty() {
                return Err(ConfigValidationError {
                    field: "agent_deploy.upstream_allowlist".to_string(),
                    message: "allowlist entries must not be empty".to_string(),
                });
            }
        }
        Ok(())
    }
}

/// On-disk credential registry (`config/agents.toml`).
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct AgentsFile {
    #[serde(default)]
    pub agents: Vec<AgentCredentialRecord>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AgentCredentialRecord {
    pub id: String,
    pub token_hash: String,
    #[serde(default = "default_agent_enabled")]
    pub enabled: bool,
}

fn default_agent_enabled() -> bool {
    true
}
