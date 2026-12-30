// SPDX-License-Identifier: MPL-2.0

//! Explicit connection lifecycle state machine for the Vaultwire desktop client.

use std::path::PathBuf;

use uuid::Uuid;
use vaultwire_core::models::{NodeId, Permission, TeamId, UserId};
use vaultwire_core::protocol::messages::{
    NodeAccessList, NodeKind, NodeSummary, ShareTarget, TeamMember, TeamSummary,
};

use crate::keyring_store::DeviceIdentity;
use crate::servers::{SavedServer, ServerConfig};
use crate::transfers::{TransferDirection, TransferItem, TransferProgress, TransferStatus};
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

/// Active inline item action in the file explorer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InlineAction {
    /// Renaming a file or folder.
    Rename {
        /// Target node identifier.
        node_id: NodeId,
        /// Draft new name.
        draft_name: String,
    },
    /// Moving a file or folder to another folder.
    Move {
        /// Target node identifier.
        node_id: NodeId,
        /// Name of the item being moved.
        item_name: String,
        /// Selected destination folder ID (`None` for root).
        target_parent_id: Option<NodeId>,
    },
}

/// Principal type selected in the sharing modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareTargetKind {
    /// Share with an individual user by ID.
    User,
    /// Share with a team.
    Team,
}

/// State for the per-item Access & Sharing modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharingModalState {
    /// Node being inspected or shared.
    pub node_id: NodeId,
    /// Display name of the node.
    pub node_name: String,
    /// Whether the current user has `Share` permission on this node.
    pub can_share: bool,
    /// Loaded access list from the server, if available.
    pub access_list: Option<NodeAccessList>,
    /// Whether the access list is currently loading.
    pub loading: bool,
    /// Whether adding a user or a team.
    pub target_kind: ShareTargetKind,
    /// Draft user or team ID string.
    pub target_id_input: String,
    /// Selected permission flags for a new grant.
    pub grant_permissions: Permission,
}

/// Explorer state that exists exclusively inside [`ClientState::Connected`].
#[derive(Clone, Debug)]
pub struct ExplorerState {
    /// Currently selected top-level view.
    pub active_tab: ExplorerTab,
    /// Breadcrumb trail `(folder_id, folder_name)` from root to current folder.
    pub breadcrumbs: Vec<(NodeId, String)>,
    /// Items in the current folder/view.
    pub nodes: Vec<NodeSummary>,
    /// Whether the current folder/view is loading.
    pub loading_nodes: bool,
    /// Draft name for creating a new folder.
    pub new_folder_name: String,
    /// Active inline rename or move action.
    pub inline_action: Option<InlineAction>,
    /// Active and recent file transfers.
    pub transfers: Vec<TransferItem>,
    /// Teams the user belongs to.
    pub teams: Vec<TeamSummary>,
    /// Currently selected team in the Teams view.
    pub selected_team_id: Option<TeamId>,
    /// Members of the currently selected team.
    pub selected_team_members: Vec<TeamMember>,
    /// Open Access & Sharing modal, if any.
    pub sharing_modal: Option<SharingModalState>,
}

impl Default for ExplorerState {
    fn default() -> Self {
        Self {
            active_tab: ExplorerTab::YourFiles,
            breadcrumbs: Vec::new(),
            nodes: Vec::new(),
            loading_nodes: true,
            new_folder_name: String::new(),
            inline_action: None,
            transfers: Vec::new(),
            teams: Vec::new(),
            selected_team_id: None,
            selected_team_members: Vec::new(),
            sharing_modal: None,
        }
    }
}

impl ExplorerState {
    /// Returns the current folder ID, or `None` when at the top level.
    #[must_use]
    pub fn current_parent_id(&self) -> Option<NodeId> {
        self.breadcrumbs.last().map(|(id, _)| *id)
    }

    /// Returns all folders currently visible (used as move destinations).
    #[must_use]
    pub fn visible_folders(&self) -> Vec<&NodeSummary> {
        self.nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Folder)
            .collect()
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
        explorer: Box<ExplorerState>,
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
#[derive(Clone, Debug)]
pub enum ExplorerMessage {
    /// Switches between Your Files, Shared With You, and Teams.
    SelectTab(ExplorerTab),
    /// Enters a folder and pushes it onto the breadcrumb trail.
    OpenFolder(NodeId, String),
    /// Jumps to root (`None`) or a specific breadcrumb index (`Some(idx)`).
    NavigateBreadcrumb(Option<usize>),
    /// Refreshes the current view from the server.
    Refresh,
    /// Applies fetched nodes for the current view.
    NodesLoaded(Result<Vec<NodeSummary>, String>),
    /// Updates the new folder name input.
    NewFolderNameChanged(String),
    /// Creates a new folder in the current directory.
    CreateFolder,
    /// Begins renaming a node inline.
    StartRename(NodeId, String),
    /// Updates the inline rename input.
    RenameInputChanged(String),
    /// Submits the inline rename.
    ConfirmRename,
    /// Begins moving a node inline.
    StartMove(NodeId, String),
    /// Selects the destination folder for a move.
    MoveTargetChanged(Option<NodeId>),
    /// Submits the inline move.
    ConfirmMove,
    /// Cancels any active inline rename/move action.
    CancelInlineAction,
    /// Deletes a node.
    DeleteNode(NodeId),
    /// Applies the result of a node mutation (create/rename/move/delete).
    MutationFinished(Result<(), String>),
    /// Opens a file picker to upload into the current folder.
    PickUpload,
    /// Opens a save dialog to download a file node.
    PickDownload(NodeId, String, u64),
    /// Applies a progress update from a background transfer.
    TransferUpdated(TransferProgress),
    /// Cancels an active transfer by ID.
    CancelTransfer(Uuid),
    /// Removes completed/cancelled/failed transfers from the queue.
    ClearFinishedTransfers,
    /// Applies fetched team summaries.
    TeamsLoaded(Result<Vec<TeamSummary>, String>),
    /// Selects a team to view its members.
    SelectTeam(TeamId),
    /// Applies fetched team members.
    TeamMembersLoaded(TeamId, Result<Vec<TeamMember>, String>),
    /// Opens the Access & Sharing modal for a node.
    OpenSharing(NodeId),
    /// Applies fetched access list for the open sharing modal.
    AccessListLoaded(Result<NodeAccessList, String>),
    /// Closes the Access & Sharing modal.
    CloseSharing,
    /// Switches between User and Team target in the sharing modal.
    ShareTargetKindChanged(ShareTargetKind),
    /// Updates the target user/team ID input in the sharing modal.
    ShareTargetIdChanged(String),
    /// Toggles a permission bitflag in the sharing modal.
    ToggleSharePermission(Permission),
    /// Submits a new share grant (only allowed when `can_share` is true).
    GrantAccess,
    /// Revokes an existing share grant (only allowed when `can_share` is true).
    RevokeAccess(ShareTarget),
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
                    explorer: Box::new(ExplorerState::default()),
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

    /// Applies an [`ExplorerMessage`] state transition if and only if [`ClientState::Connected`].
    ///
    /// Returns `false` if rejected because the client is not connected or the action
    /// is not permitted (such as sharing without `Permission::SHARE`).
    pub fn apply_explorer_message(&mut self, msg: ExplorerMessage) -> bool {
        let ClientState::Connected { explorer, .. } = &mut self.state else {
            return false;
        };

        match msg {
            ExplorerMessage::SelectTab(tab) => {
                explorer.active_tab = tab;
                explorer.breadcrumbs.clear();
                explorer.inline_action = None;
                explorer.nodes.clear();
                explorer.loading_nodes = tab != ExplorerTab::Teams;
            }
            ExplorerMessage::OpenFolder(id, name) => {
                explorer.breadcrumbs.push((id, name));
                explorer.inline_action = None;
                explorer.nodes.clear();
                explorer.loading_nodes = true;
            }
            ExplorerMessage::NavigateBreadcrumb(idx) => {
                match idx {
                    None => explorer.breadcrumbs.clear(),
                    Some(i) if i < explorer.breadcrumbs.len() => {
                        explorer.breadcrumbs.truncate(i + 1);
                    }
                    Some(_) => return false,
                }
                explorer.inline_action = None;
                explorer.nodes.clear();
                explorer.loading_nodes = true;
            }
            ExplorerMessage::Refresh => {
                explorer.loading_nodes = explorer.active_tab != ExplorerTab::Teams;
            }
            ExplorerMessage::NodesLoaded(Ok(nodes)) => {
                explorer.nodes = nodes;
                explorer.loading_nodes = false;
            }
            ExplorerMessage::NodesLoaded(Err(err)) => {
                explorer.loading_nodes = false;
                self.toast = Some(err);
            }
            ExplorerMessage::NewFolderNameChanged(name) => {
                explorer.new_folder_name = name;
            }
            ExplorerMessage::StartRename(node_id, current_name) => {
                explorer.inline_action = Some(InlineAction::Rename {
                    node_id,
                    draft_name: current_name,
                });
            }
            ExplorerMessage::RenameInputChanged(name) => {
                if let Some(InlineAction::Rename { draft_name, .. }) = &mut explorer.inline_action {
                    *draft_name = name;
                }
            }
            ExplorerMessage::StartMove(node_id, item_name) => {
                explorer.inline_action = Some(InlineAction::Move {
                    node_id,
                    item_name,
                    target_parent_id: None,
                });
            }
            ExplorerMessage::MoveTargetChanged(target) => {
                if let Some(InlineAction::Move {
                    target_parent_id, ..
                }) = &mut explorer.inline_action
                {
                    *target_parent_id = target;
                }
            }
            ExplorerMessage::CancelInlineAction => {
                explorer.inline_action = None;
            }
            ExplorerMessage::MutationFinished(Ok(())) => {
                explorer.inline_action = None;
                explorer.new_folder_name.clear();
            }
            ExplorerMessage::MutationFinished(Err(err)) => {
                self.toast = Some(err);
            }
            ExplorerMessage::TransferUpdated(progress) => {
                if let Some(item) = explorer
                    .transfers
                    .iter_mut()
                    .find(|t| t.id == progress.id)
                {
                    item.bytes_done = progress.bytes_done;
                    if progress.total_bytes.is_some() {
                        item.total_bytes = progress.total_bytes;
                    }
                    item.status = progress.status.clone();
                }
                if let TransferStatus::Failed(err) = progress.status {
                    self.toast = Some(err);
                }
            }
            ExplorerMessage::CancelTransfer(id) => {
                if let Some(item) = explorer.transfers.iter().find(|t| t.id == id) {
                    let _ = item.cancel_tx.send(true);
                }
            }
            ExplorerMessage::ClearFinishedTransfers => {
                explorer
                    .transfers
                    .retain(|t| matches!(t.status, TransferStatus::InProgress));
            }
            ExplorerMessage::TeamsLoaded(Ok(teams)) => {
                explorer.teams = teams;
            }
            ExplorerMessage::TeamsLoaded(Err(err)) => {
                self.toast = Some(err);
            }
            ExplorerMessage::SelectTeam(team_id) => {
                explorer.selected_team_id = Some(team_id);
                explorer.selected_team_members.clear();
            }
            ExplorerMessage::TeamMembersLoaded(team_id, Ok(members)) => {
                if explorer.selected_team_id == Some(team_id) {
                    explorer.selected_team_members = members;
                }
            }
            ExplorerMessage::TeamMembersLoaded(_, Err(err)) => {
                self.toast = Some(err);
            }
            ExplorerMessage::OpenSharing(node_id) => {
                let Some(node) = explorer.nodes.iter().find(|n| n.node_id == node_id) else {
                    return false;
                };
                explorer.sharing_modal = Some(SharingModalState {
                    node_id,
                    node_name: node.name.clone(),
                    can_share: node.effective_permissions.can_share(),
                    access_list: None,
                    loading: true,
                    target_kind: ShareTargetKind::User,
                    target_id_input: String::new(),
                    grant_permissions: Permission::READ,
                });
            }
            ExplorerMessage::AccessListLoaded(Ok(list)) => {
                if let Some(modal) = &mut explorer.sharing_modal
                    && modal.node_id == list.node_id
                {
                    modal.access_list = Some(list);
                    modal.loading = false;
                }
            }
            ExplorerMessage::AccessListLoaded(Err(err)) => {
                if let Some(modal) = &mut explorer.sharing_modal {
                    modal.loading = false;
                }
                self.toast = Some(err);
            }
            ExplorerMessage::CloseSharing => {
                explorer.sharing_modal = None;
            }
            ExplorerMessage::ShareTargetKindChanged(kind) => {
                if let Some(modal) = &mut explorer.sharing_modal {
                    modal.target_kind = kind;
                    modal.target_id_input.clear();
                }
            }
            ExplorerMessage::ShareTargetIdChanged(val) => {
                if let Some(modal) = &mut explorer.sharing_modal {
                    modal.target_id_input = val;
                }
            }
            ExplorerMessage::ToggleSharePermission(flag) => {
                if let Some(modal) = &mut explorer.sharing_modal {
                    if !modal.can_share {
                        return false;
                    }
                    modal.grant_permissions.toggle(flag);
                }
            }
            ExplorerMessage::GrantAccess | ExplorerMessage::RevokeAccess(_) => {
                let Some(modal) = &explorer.sharing_modal else {
                    return false;
                };
                if !modal.can_share {
                    self.toast = Some("Permission denied for this item.".to_owned());
                    return false;
                }
            }
            ExplorerMessage::CreateFolder
            | ExplorerMessage::ConfirmRename
            | ExplorerMessage::ConfirmMove
            | ExplorerMessage::DeleteNode(_)
            | ExplorerMessage::PickUpload
            | ExplorerMessage::PickDownload(_, _, _) => {}
        }
        true
    }

    /// Parses the sharing modal's target input into a [`ShareTarget`], if valid and permitted.
    pub fn build_share_grant(&mut self) -> Option<(NodeId, ShareTarget, Permission)> {
        let ClientState::Connected { explorer, .. } = &self.state else {
            return None;
        };
        let modal = explorer.sharing_modal.as_ref()?;
        if !modal.can_share {
            self.toast = Some("Permission denied for this item.".to_owned());
            return None;
        }
        if modal.grant_permissions.is_empty() {
            self.toast = Some("Select at least one permission to grant.".to_owned());
            return None;
        }
        let Ok(uuid) = Uuid::parse_str(modal.target_id_input.trim()) else {
            self.toast = Some("Please enter a valid user or team ID.".to_owned());
            return None;
        };
        let target = match modal.target_kind {
            ShareTargetKind::User => ShareTarget::User(UserId::from_uuid(uuid)),
            ShareTargetKind::Team => ShareTarget::Team(TeamId::from_uuid(uuid)),
        };
        Some((modal.node_id, target, modal.grant_permissions))
    }

    /// Registers a new transfer item in `ExplorerState` and returns `(id, cancel_rx)`.
    pub fn register_transfer(
        &mut self,
        file_name: String,
        direction: TransferDirection,
        total_bytes: Option<u64>,
    ) -> Option<(Uuid, tokio::sync::watch::Receiver<bool>)> {
        let ClientState::Connected { explorer, .. } = &mut self.state else {
            return None;
        };
        let id = Uuid::new_v4();
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        explorer.transfers.push(TransferItem {
            id,
            file_name,
            direction,
            bytes_done: 0,
            total_bytes,
            status: TransferStatus::InProgress,
            cancel_tx,
        });
        Some((id, cancel_rx))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tempfile::TempDir;
    use tokio::sync::Mutex;

    use super::*;

    fn sample_node(name: &str, kind: NodeKind, perms: Permission) -> NodeSummary {
        NodeSummary {
            node_id: NodeId::new(),
            parent_id: None,
            owner_id: UserId::new(),
            name: name.to_owned(),
            kind,
            size_bytes: 128,
            effective_permissions: perms,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[tokio::test]
    async fn explorer_messages_are_rejected_outside_connected_state() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("servers.json");
        let id = DeviceIdentity::generate_ephemeral().unwrap();

        let mut model = AppModel::from_parts(Some(id), ServerConfig::default(), cfg_path, true);
        assert!(matches!(model.state, ClientState::NeedsKeySetup { .. }));
        assert!(!model.apply_explorer_message(ExplorerMessage::SelectTab(ExplorerTab::SharedWithYou)));

        model.finish_key_setup(ServerConfig::default());
        assert!(matches!(model.state, ClientState::ServerSelect { .. }));
        assert!(!model.apply_explorer_message(ExplorerMessage::SelectTab(ExplorerTab::Teams)));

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
        assert!(model.begin_connect().is_some());
        model.finish_connect(Err("Could not reach this server.".to_owned()));
        assert!(matches!(model.state, ClientState::Error { .. }));
        assert!(!model.apply_explorer_message(ExplorerMessage::SelectTab(ExplorerTab::SharedWithYou)));

        model.return_to_server_select();
        assert!(matches!(model.state, ClientState::ServerSelect { .. }));
    }

    #[tokio::test]
    async fn your_files_shared_with_you_breadcrumbs_and_sharing_gating_work() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("servers.json");
        let id = DeviceIdentity::generate_ephemeral().unwrap();
        let mut servers = ServerConfig::default();
        let srv = servers.add_server("Studio", "ws://127.0.0.1:4722").unwrap();

        // Build a Connected state using a mock/in-memory ClientSession?
        // Instead, test ExplorerState transitions directly by spawning an in-process server.
        let host_key = vaultwire_server::ws_ssh::load_or_generate_host_key(tmp.path())
            .await
            .unwrap();
        let blobs = vaultwire_server::blobs::BlobStore::init(tmp.path())
            .await
            .unwrap();
        let db = Arc::new(std::sync::Mutex::new(
            vaultwire_db::Connection::open_in_memory().unwrap(),
        ));
        {
            let mut conn = db.lock().unwrap();
            let u = vaultwire_db::create_user(&mut conn, "Alice").unwrap();
            vaultwire_db::attach_key(&mut conn, u.id, id.public_key_openssh(), "Mac").unwrap();
        }
        let ws_state = vaultwire_server::ws_ssh::WsSshState::new(
            db,
            blobs,
            vaultwire_server::ws_ssh::registry::SessionRegistry::new(),
            host_key,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, vaultwire_server::ws_ssh::router(ws_state)).await;
        });

        let session = crate::transport::connect_and_authenticate(&format!("ws://{addr}"), &id)
            .await
            .unwrap();

        let mut model = AppModel {
            state: ClientState::Connected {
                identity: id,
                servers,
                active_server: srv,
                session,
                explorer: Box::new(ExplorerState::default()),
            },
            config_path: cfg_path,
            toast: None,
        };

        // Breadcrumb navigation
        let f1 = NodeId::new();
        let f2 = NodeId::new();
        assert!(model.apply_explorer_message(ExplorerMessage::OpenFolder(f1, "Projects".into())));
        assert!(model.apply_explorer_message(ExplorerMessage::OpenFolder(f2, "Renders".into())));
        if let ClientState::Connected { explorer, .. } = &model.state {
            assert_eq!(explorer.breadcrumbs.len(), 2);
            assert_eq!(explorer.current_parent_id(), Some(f2));
        }
        assert!(model.apply_explorer_message(ExplorerMessage::NavigateBreadcrumb(Some(0))));
        if let ClientState::Connected { explorer, .. } = &model.state {
            assert_eq!(explorer.breadcrumbs.len(), 1);
            assert_eq!(explorer.current_parent_id(), Some(f1));
        }

        // Switching to Shared With You clears breadcrumbs
        assert!(model.apply_explorer_message(ExplorerMessage::SelectTab(ExplorerTab::SharedWithYou)));
        if let ClientState::Connected { explorer, .. } = &model.state {
            assert!(explorer.breadcrumbs.is_empty());
            assert_eq!(explorer.active_tab, ExplorerTab::SharedWithYou);
        }

        // Sharing actions are disabled when user lacks Permission::SHARE
        let read_only_file = sample_node("brief.pdf", NodeKind::File, Permission::READ);
        let read_only_id = read_only_file.node_id;
        assert!(model.apply_explorer_message(ExplorerMessage::NodesLoaded(Ok(vec![read_only_file]))));
        assert!(model.apply_explorer_message(ExplorerMessage::OpenSharing(read_only_id)));
        assert!(!model.apply_explorer_message(ExplorerMessage::ToggleSharePermission(Permission::WRITE)));
        assert!(!model.apply_explorer_message(ExplorerMessage::GrantAccess));
        assert!(model.toast.is_some());

        // Transfer progress and error states surface dismissible toasts without crashing
        let (tid, _rx) = model
            .register_transfer("shot.exr".into(), TransferDirection::Upload, Some(1000))
            .unwrap();
        assert!(model.apply_explorer_message(ExplorerMessage::TransferUpdated(TransferProgress {
            id: tid,
            bytes_done: 0,
            total_bytes: Some(1000),
            status: TransferStatus::Failed("Upload interrupted while sending data.".into()),
        })));
        assert_eq!(
            model.toast.as_deref(),
            Some("Upload interrupted while sending data.")
        );

        let _ = Mutex::new(());
        server.abort();
    }
}
