// SPDX-License-Identifier: MPL-2.0

//! Explicit connection lifecycle state machine for the Vaultwire desktop client.

use std::path::PathBuf;

use uuid::Uuid;

use crate::keyring_store::DeviceIdentity;
use crate::servers::{SavedServer, ServerConfig};
use crate::transport::ClientSession;

/// Top-level workspace tab available only when connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExplorerTab {
    /// Files and folders owned by the current user.
    YourFiles,
    /// Folders and standalone files shared with the current user.
    SharedWithYou,
    /// Teams the current user belongs to.
    Teams,
}

/// Explorer state that exists exclusively inside [`ClientState::Connected`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerState {
    /// Currently selected top-level view.
    pub active_tab: ExplorerTab,
}

impl Default for ExplorerState {
    fn default() -> Self {
        Self {
            active_tab: ExplorerTab::YourFiles,
        }
    }
}

/// Explicit connection lifecycle state machine.
///
/// File explorer, team, and sharing actions are structurally unreachable outside
/// [`ClientState::Connected`].
#[derive(Debug)]
pub enum ClientState {
    /// First-run state after generating a new device key into the OS keyring.
    NeedsKeySetup {
        /// Newly generated device identity.
        identity: DeviceIdentity,
        /// Whether the user has clicked "Copy Key to Send to Admin".
        copied_feedback: bool,
    },
    /// Server selection and management screen before connecting.
    ServerSelect {
        /// Loaded device identity.
        identity: DeviceIdentity,
        /// Saved server list.
        servers: ServerConfig,
        /// Draft friendly name for adding a server.
        new_name: String,
        /// Draft `wss://` or `ws://` address for adding a server.
        new_address: String,
        /// Whether the "Your Device Key" panel is expanded.
        show_key_panel: bool,
    },
    /// Connecting and authenticating to the chosen server.
    Connecting {
        /// Loaded device identity.
        identity: DeviceIdentity,
        /// Saved server list.
        servers: ServerConfig,
        /// Server currently being connected to.
        target_server: SavedServer,
    },
    /// Authenticated session; the only state where explorer actions exist.
    Connected {
        /// Loaded device identity.
        identity: DeviceIdentity,
        /// Saved server list.
        servers: ServerConfig,
        /// Currently connected server.
        active_server: SavedServer,
        /// Live authenticated transport session.
        session: ClientSession,
        /// Explorer view state.
        explorer: ExplorerState,
    },
    /// Fatal or connection-level error screen with retry/back actions.
    Error {
        /// Device identity if already loaded.
        identity: Option<DeviceIdentity>,
        /// Saved server list.
        servers: ServerConfig,
        /// Plain-English error message.
        message: String,
    },
}

/// Messages scoped strictly to [`ClientState::Connected`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExplorerMessage {
    /// Switches between Your Files, Shared With You, and Teams.
    SelectTab(ExplorerTab),
}

/// Application-wide state container holding the lifecycle enum, config path, and toast.
pub struct AppModel {
    /// Current connection lifecycle state.
    pub state: ClientState,
    /// Path where saved servers are persisted.
    pub config_path: PathBuf,
    /// Optional dismissible plain-English toast message.
    pub toast: Option<String>,
}

impl AppModel {
    /// Builds an [`AppModel`] from preloaded identity and server configuration.
    #[must_use]
    pub fn from_parts(
        identity: Option<DeviceIdentity>,
        servers: ServerConfig,
        config_path: PathBuf,
        first_run: bool,
    ) -> Self {
        let state = match identity {
            Some(id) if first_run => ClientState::NeedsKeySetup {
                identity: id,
                copied_feedback: false,
            },
            Some(id) => ClientState::ServerSelect {
                identity: id,
                servers,
                new_name: String::new(),
                new_address: String::new(),
                show_key_panel: false,
            },
            None => ClientState::Error {
                identity: None,
                servers,
                message: "Could not access your computer's secure key storage.".to_owned(),
            },
        };

        Self {
            state,
            config_path,
            toast: None,
        }
    }

    /// Transitions from `NeedsKeySetup` into `ServerSelect`.
    pub fn finish_key_setup(&mut self, servers: ServerConfig) {
        if let ClientState::NeedsKeySetup { identity, .. } = &self.state {
            self.state = ClientState::ServerSelect {
                identity: identity.clone(),
                servers,
                new_name: String::new(),
                new_address: String::new(),
                show_key_panel: false,
            };
        }
    }

    /// Transitions to `Connecting` for the currently selected server.
    ///
    /// Returns `(DeviceIdentity, SavedServer)` if a server is selected and ready.
    pub fn begin_connect(&mut self) -> Option<(DeviceIdentity, SavedServer)> {
        let (identity, servers) = match &self.state {
            ClientState::ServerSelect {
                identity, servers, ..
            } => (identity.clone(), servers.clone()),
            _ => return None,
        };

        let Some(target_server) = servers.selected_server().cloned() else {
            self.toast = Some("Please add and select a server first.".to_owned());
            return None;
        };

        self.toast = None;
        self.state = ClientState::Connecting {
            identity: identity.clone(),
            servers,
            target_server: target_server.clone(),
        };
        Some((identity, target_server))
    }

    /// Transitions from `Connecting` to `Connected` or `Error`.
    pub fn finish_connect(&mut self, result: Result<ClientSession, String>) {
        let (identity, servers, active_server) = match &self.state {
            ClientState::Connecting {
                identity,
                servers,
                target_server,
            } => (identity.clone(), servers.clone(), target_server.clone()),
            _ => return,
        };

        match result {
            Ok(session) => {
                self.toast = None;
                self.state = ClientState::Connected {
                    identity,
                    servers,
                    active_server,
                    session,
                    explorer: ExplorerState::default(),
                };
            }
            Err(message) => {
                self.state = ClientState::Error {
                    identity: Some(identity),
                    servers,
                    message,
                };
            }
        }
    }

    /// Returns from `Error` or `Connected` back to `ServerSelect`.
    pub fn return_to_server_select(&mut self) {
        match &self.state {
            ClientState::Error {
                identity: Some(identity),
                servers,
                ..
            }
            | ClientState::Connected {
                identity, servers, ..
            } => {
                self.state = ClientState::ServerSelect {
                    identity: identity.clone(),
                    servers: servers.clone(),
                    new_name: String::new(),
                    new_address: String::new(),
                    show_key_panel: false,
                };
            }
            _ => {}
        }
    }

    /// Adds a server when in `ServerSelect` and persists the updated list.
    pub fn add_server_in_select(&mut self) {
        let ClientState::ServerSelect {
            servers,
            new_name,
            new_address,
            ..
        } = &mut self.state
        else {
            return;
        };

        match servers.add_server(new_name, new_address) {
            Ok(_) => {
                new_name.clear();
                new_address.clear();
                if let Err(err) = servers.save_to(&self.config_path) {
                    self.toast = Some(format!("Could not save server list: {err}"));
                } else {
                    self.toast = None;
                }
            }
            Err(err) => {
                self.toast = Some(err.to_string());
            }
        }
    }

    /// Selects a server by ID when in `ServerSelect`.
    pub fn select_server(&mut self, id: Uuid) {
        if let ClientState::ServerSelect { servers, .. } = &mut self.state
            && servers.select_server(id)
        {
            let _ = servers.save_to(&self.config_path);
        }
    }

    /// Removes a server by ID when in `ServerSelect`.
    pub fn remove_server(&mut self, id: Uuid) {
        if let ClientState::ServerSelect { servers, .. } = &mut self.state
            && servers.remove_server(id)
        {
            let _ = servers.save_to(&self.config_path);
        }
    }

    /// Applies an [`ExplorerMessage`] if and only if the client is [`ClientState::Connected`].
    ///
    /// Returns `true` if the message was handled, or `false` if rejected because the
    /// client is not connected.
    pub fn apply_explorer_message(&mut self, msg: ExplorerMessage) -> bool {
        let ClientState::Connected { explorer, .. } = &mut self.state else {
            return false;
        };

        match msg {
            ExplorerMessage::SelectTab(tab) => {
                explorer.active_tab = tab;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn explorer_messages_are_rejected_outside_connected_state() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("servers.json");
        let id = DeviceIdentity::generate_ephemeral().unwrap();

        let mut model = AppModel::from_parts(Some(id), ServerConfig::default(), cfg_path, true);
        assert!(matches!(model.state, ClientState::NeedsKeySetup { .. }));

        // Cannot dispatch explorer actions during key setup.
        assert!(!model.apply_explorer_message(ExplorerMessage::SelectTab(ExplorerTab::SharedWithYou)));

        // Transition to ServerSelect.
        model.finish_key_setup(ServerConfig::default());
        assert!(matches!(model.state, ClientState::ServerSelect { .. }));
        assert!(!model.apply_explorer_message(ExplorerMessage::SelectTab(ExplorerTab::Teams)));

        // Attempting to connect with no servers shows a plain-English toast and stays in ServerSelect.
        assert!(model.begin_connect().is_none());
        assert!(model.toast.is_some());
        assert!(matches!(model.state, ClientState::ServerSelect { .. }));
    }

    #[test]
    fn connection_error_transitions_to_error_and_back_to_server_select() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("servers.json");
        let id = DeviceIdentity::generate_ephemeral().unwrap();
        let mut servers = ServerConfig::default();
        servers
            .add_server("Studio", "wss://files.example.com")
            .unwrap();

        let mut model = AppModel::from_parts(Some(id), servers, cfg_path, false);
        assert!(matches!(model.state, ClientState::ServerSelect { .. }));

        assert!(model.begin_connect().is_some());
        assert!(matches!(model.state, ClientState::Connecting { .. }));

        model.finish_connect(Err("Could not reach this server.".to_owned()));
        assert!(matches!(model.state, ClientState::Error { .. }));
        assert!(!model.apply_explorer_message(ExplorerMessage::SelectTab(ExplorerTab::SharedWithYou)));

        model.return_to_server_select();
        assert!(matches!(model.state, ClientState::ServerSelect { .. }));
    }
}
