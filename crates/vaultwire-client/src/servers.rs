// SPDX-License-Identifier: MPL-2.0

//! Saved server list persistence and validation in the OS config directory.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A saved Vaultwire server entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedServer {
    /// Unique identifier for this saved server entry.
    pub id: Uuid,
    /// Human-friendly name shown in the Server Switcher.
    pub name: String,
    /// Server address (`wss://...` or `ws://...`).
    pub address: String,
}

/// Persisted list of saved servers and the currently selected server ID.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Currently selected server ID, if any.
    pub selected_server_id: Option<Uuid>,
    /// All saved servers.
    pub servers: Vec<SavedServer>,
}

/// Returns the default OS config file path for saved servers.
pub fn default_config_path() -> anyhow::Result<PathBuf> {
    let dirs = ProjectDirs::from("io", "vaultwire", "vaultwire-client")
        .context("determine OS configuration directory")?;
    Ok(dirs.config_dir().join("servers.json"))
}

impl ServerConfig {
    /// Loads saved servers from `path`, returning an empty config if the file does not exist.
    pub fn load_from(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw)
                .with_context(|| format!("parse saved servers file {}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
        }
    }

    /// Persists saved servers to `path`, creating parent directories if needed.
    pub fn save_to(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create config directory {}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self).context("serialize saved servers")?;
        std::fs::write(path, json)
            .with_context(|| format!("write saved servers to {}", path.display()))
    }

    /// Validates and adds a new saved server, selecting it automatically.
    pub fn add_server(&mut self, name: &str, address: &str) -> anyhow::Result<SavedServer> {
        let name = name.trim();
        let address = normalize_server_address(address)?;
        if name.is_empty() {
            bail!("Please enter a friendly name for this server.");
        }

        let server = SavedServer {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            address,
        };
        self.selected_server_id = Some(server.id);
        self.servers.push(server.clone());
        Ok(server)
    }

    /// Removes a saved server by ID, updating `selected_server_id` if needed.
    pub fn remove_server(&mut self, id: Uuid) -> bool {
        let before = self.servers.len();
        self.servers.retain(|s| s.id != id);
        let removed = self.servers.len() != before;
        if removed && self.selected_server_id == Some(id) {
            self.selected_server_id = self.servers.first().map(|s| s.id);
        }
        removed
    }

    /// Selects a saved server by ID if it exists.
    pub fn select_server(&mut self, id: Uuid) -> bool {
        if self.servers.iter().any(|s| s.id == id) {
            self.selected_server_id = Some(id);
            true
        } else {
            false
        }
    }

    /// Returns the currently selected [`SavedServer`], if any.
    #[must_use]
    pub fn selected_server(&self) -> Option<&SavedServer> {
        let id = self.selected_server_id?;
        self.servers.iter().find(|s| s.id == id)
    }
}

fn normalize_server_address(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = if let Some(r) = trimmed.strip_prefix("wss://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        r
    } else {
        bail!("Server address must start with wss:// or ws://");
    };

    if rest.is_empty() || rest.starts_with('/') {
        bail!("Please enter a valid server host address.");
    }

    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn saved_servers_persist_reload_and_switch() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("nested/servers.json");

        let mut cfg = ServerConfig::load_from(&path).unwrap();
        assert!(cfg.servers.is_empty());
        assert!(cfg.selected_server().is_none());

        let studio = cfg
            .add_server("Studio Main", "wss://files.example.com/ws/")
            .unwrap();
        assert_eq!(studio.address, "wss://files.example.com/ws");
        let backup = cfg
            .add_server("Local Backup", "ws://127.0.0.1:4722")
            .unwrap();
        assert_eq!(cfg.selected_server().unwrap().id, backup.id);

        assert!(cfg.select_server(studio.id));
        cfg.save_to(&path).unwrap();

        let reloaded = ServerConfig::load_from(&path).unwrap();
        assert_eq!(reloaded.servers.len(), 2);
        assert_eq!(reloaded.selected_server().unwrap().id, studio.id);

        let mut updated = reloaded;
        assert!(updated.remove_server(studio.id));
        assert_eq!(updated.selected_server().unwrap().id, backup.id);
    }

    #[test]
    fn rejects_invalid_server_addresses_and_empty_names() {
        let mut cfg = ServerConfig::default();
        assert!(cfg.add_server("", "wss://files.example.com").is_err());
        assert!(cfg.add_server("Studio", "https://files.example.com").is_err());
        assert!(cfg.add_server("Studio", "wss://").is_err());
    }
}
