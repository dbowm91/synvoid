//! Operator CLI: mint agent deploy bearer tokens into `agents.toml`.

use std::path::Path;

use synvoid_admin::agent::AgentCredentialStore;
use synvoid_config::AgentCredentialRecord;

use super::hash_admin_token;

/// Mint a new bearer token for `agent_id`, persist bcrypt hash to `config_dir/agents.toml`,
/// and return the plaintext secret (show once).
pub fn mint_agent_token(agent_id: &str, config_dir: &Path) -> Result<String, String> {
    let agent_id = agent_id.trim();
    if agent_id.is_empty() {
        return Err("agent id must not be empty".to_string());
    }

    let token = generate_token_hex();
    let hash = hash_admin_token(&token).map_err(|e| format!("failed to hash agent token: {e}"))?;
    let mut store = AgentCredentialStore::load_from_dir(config_dir);
    store.upsert_record(AgentCredentialRecord {
        id: agent_id.to_string(),
        token_hash: hash,
        enabled: true,
    });
    store
        .save()
        .map_err(|e| format!("failed to write agents.toml: {e}"))?;
    Ok(token)
}

fn generate_token_hex() -> String {
    use rand::Rng;
    let mut rng = rand::rng();
    let bytes: Vec<u8> = (0..32).map(|_| rng.random()).collect();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
