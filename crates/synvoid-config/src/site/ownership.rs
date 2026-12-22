use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Site ownership metadata for scoped agent APIs.
#[derive(Debug, Deserialize, Serialize, Clone, Default, JsonSchema)]
pub struct SiteOwnershipConfig {
    /// Agent principal that owns this site; absent for operator-managed sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
}
