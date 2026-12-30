//! Agent credential store loaded from `agents.toml`.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use synvoid_config::{AgentCredentialRecord, AgentsFile};

use crate::auth::{verify_admin_token_async, AdminTokenResult};

#[derive(Debug, Clone)]
pub struct AgentCredentialStore {
    path: PathBuf,
    by_id: HashMap<String, AgentCredentialRecord>,
}

impl AgentCredentialStore {
    pub fn load_from_dir(config_dir: &Path) -> Self {
        let path = config_dir.join("agents.toml");
        Self::load(&path)
    }

    pub fn load(path: &Path) -> Self {
        let by_id = if path.exists() {
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    let file: AgentsFile = toml::from_str(&content).unwrap_or_default();
                    file.agents
                        .into_iter()
                        .map(|rec| (rec.id.clone(), rec))
                        .collect()
                }
                Err(e) => {
                    tracing::warn!("Failed to read {}: {}", path.display(), e);
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };
        Self {
            path: path.to_path_buf(),
            by_id,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn reload(&mut self) {
        *self = Self::load(&self.path);
    }

    pub fn list_ids(&self) -> Vec<String> {
        let mut ids: Vec<_> = self.by_id.keys().cloned().collect();
        ids.sort();
        ids
    }

    pub fn enabled_token_hashes(&self) -> Vec<(String, String)> {
        self.by_id
            .values()
            .filter(|r| r.enabled)
            .map(|r| (r.id.clone(), r.token_hash.clone()))
            .collect()
    }

    pub fn upsert_record(&mut self, record: AgentCredentialRecord) {
        self.by_id.insert(record.id.clone(), record);
    }

    pub fn save(&self) -> std::io::Result<()> {
        let mut agents: Vec<_> = self.by_id.values().cloned().collect();
        agents.sort_by(|a, b| a.id.cmp(&b.id));
        let file = AgentsFile { agents };
        let content = toml::to_string_pretty(&file)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.path, content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Bounded bcrypt verify against any enabled agent credential.
    pub async fn verify_token_async(&self, token: &str) -> Option<String> {
        for record in self.by_id.values() {
            if !record.enabled {
                continue;
            }
            match verify_admin_token_async(token, &record.token_hash).await {
                AdminTokenResult::Valid { .. } => return Some(record.id.clone()),
                AdminTokenResult::Busy => return None,
                AdminTokenResult::Invalid => {}
            }
        }
        None
    }
}

/// Shared handle for reload after CLI mint.
#[derive(Clone)]
pub struct SharedAgentCredentials {
    inner: std::sync::Arc<RwLock<AgentCredentialStore>>,
}

impl Default for SharedAgentCredentials {
    fn default() -> Self {
        Self::new(AgentCredentialStore::load(Path::new("/nonexistent")))
    }
}

impl SharedAgentCredentials {
    pub fn new(store: AgentCredentialStore) -> Self {
        Self {
            inner: std::sync::Arc::new(RwLock::new(store)),
        }
    }

    pub fn read(&self) -> parking_lot::RwLockReadGuard<'_, AgentCredentialStore> {
        self.inner.read()
    }

    pub fn write(&self) -> parking_lot::RwLockWriteGuard<'_, AgentCredentialStore> {
        self.inner.write()
    }

    pub async fn verify_token_async(&self, token: &str) -> Option<String> {
        let hashes = self.read().enabled_token_hashes();
        for (id, hash) in hashes {
            match verify_admin_token_async(token, &hash).await {
                AdminTokenResult::Valid { .. } => return Some(id),
                AdminTokenResult::Busy => return None,
                AdminTokenResult::Invalid => {}
            }
        }
        None
    }
}
