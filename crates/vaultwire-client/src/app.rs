// SPDX-License-Identifier: MPL-2.0

//! Iced desktop GUI application for Vaultwire.

use std::path::PathBuf;

use iced::futures::SinkExt;
use iced::widget::{
    button, checkbox, column, container, horizontal_space, progress_bar, row, scrollable, text,
    text_input,
};
use iced::{clipboard, Element, Length, Task};
use tokio::sync::mpsc;
use uuid::Uuid;
use vaultwire_core::models::{NodeId, Permission};
use vaultwire_core::protocol::messages::{
    ControlRequest, ControlResponse, NodeKind, NodeSummary, ShareTarget,
};

use crate::control_client::send_control_request;
use crate::keyring_store::{generate_and_save_to_keyring, load_from_keyring};
use crate::servers::{default_config_path, ServerConfig};
use crate::state::{
    AppModel, ClientState, ExplorerMessage, ExplorerState, ExplorerTab, InlineAction,
    ShareTargetKind, SharingModalState,
};
use crate::transfers::{
    run_download, run_upload, TransferDirection, TransferProgress, TransferStatus,
};
use crate::transport::{connect_and_authenticate, ClientSession};

/// Top-level UI messages for the Vaultwire desktop client.
#[derive(Clone, Debug)]
pub enum Message {
    /// Copies the user's device public key to the system clipboard.
    CopyDeviceKey,
    /// Marks key setup complete and proceeds to Server Selection.
    ContinueFromKeySetup,
    /// Toggles the "Your Device Key" panel in Server Selection.
    ToggleKeyPanel,
    /// Updates the new server friendly name input.
    NewServerNameChanged(String),
    /// Updates the new server address input.
    NewServerAddressChanged(String),
    /// Validates and saves a new server entry.
    AddServer,
    /// Selects a saved server from the Server Switcher.
    SelectServer(Uuid),
    /// Removes a saved server entry.
    RemoveServer(Uuid),
    /// Initiates connection to the selected server.
    ConnectSelected,
    /// Handles completion of the async connection attempt.
    ConnectFinished(Result<ClientSession, String>),
    /// Disconnects the current session and returns to Server Selection.
    Disconnect,
    /// Returns from an Error screen to Server Selection.
    BackToServers,
    /// Dismisses the active notification toast.
    DismissToast,
    /// Result of picking a local file to upload.
    UploadPathPicked(Option<PathBuf>),
    /// Result of picking a local save path for download.
    DownloadPathPicked(NodeId, String, u64, Option<PathBuf>),
    /// Explorer actions (only processed when `ClientState::Connected`).
    Explorer(ExplorerMessage),
}

/// Launches the Iced desktop application.
pub fn run() -> iced::Result {
    iced::application("Vaultwire", update, view)
        .window_size((1080.0, 720.0))
        .run_with(boot)
}

fn boot() -> (AppModel, Task<Message>) {
    let config_path = default_config_path().unwrap_or_else(|_| "servers.json".into());
    let servers = ServerConfig::load_from(&config_path).unwrap_or_default();

    let model = match load_from_keyring() {
        Ok(Some(identity)) => AppModel::from_parts(Some(identity), servers, config_path, false),
        Ok(None) => match generate_and_save_to_keyring() {
            Ok(identity) => AppModel::from_parts(Some(identity), servers, config_path, true),
            Err(err) => {
                let mut m = AppModel::from_parts(None, servers, config_path, false);
                m.state = ClientState::Error {
                    identity: None,
                    servers: ServerConfig::default(),
                    message: format!("Could not create your device key: {err}"),
                };
                m
            }
        },
        Err(err) => {
            let mut m = AppModel::from_parts(None, servers, config_path, false);
            m.state = ClientState::Error {
                identity: None,
                servers: ServerConfig::default(),
                message: format!("Could not open your device key: {err}"),
            };
            m
        }
    };

    (model, Task::none())
}

fn update(model: &mut AppModel, message: Message) -> Task<Message> {
    match message {
        Message::CopyDeviceKey => {
            let key = match &model.state {
                ClientState::NeedsKeySetup { identity, .. }
                | ClientState::ServerSelect { identity, .. }
                | ClientState::Connected { identity, .. } => {
                    Some(identity.public_key_openssh().to_owned())
                }
                _ => None,
            };

            if let ClientState::NeedsKeySetup {
                copied_feedback, ..
            } = &mut model.state
            {
                *copied_feedback = true;
            }

            if let Some(key_str) = key {
                model.toast = Some("Device key copied to your clipboard.".to_owned());
                return clipboard::write(key_str);
            }
        }
        Message::ContinueFromKeySetup => {
            let servers = ServerConfig::load_from(&model.config_path).unwrap_or_default();
            model.finish_key_setup(servers);
        }
        Message::ToggleKeyPanel => {
            if let ClientState::ServerSelect { show_key_panel, .. } = &mut model.state {
                *show_key_panel = !*show_key_panel;
            }
        }
        Message::NewServerNameChanged(val) => {
            if let ClientState::ServerSelect { new_name, .. } = &mut model.state {
                *new_name = val;
            }
        }
        Message::NewServerAddressChanged(val) => {
            if let ClientState::ServerSelect { new_address, .. } = &mut model.state {
                *new_address = val;
            }
        }
        Message::AddServer => model.add_server_in_select(),
        Message::SelectServer(id) => model.select_server(id),
        Message::RemoveServer(id) => model.remove_server(id),
        Message::ConnectSelected => {
            if let Some((identity, target)) = model.begin_connect() {
                return Task::perform(
                    async move { connect_and_authenticate(&target.address, &identity).await },
                    Message::ConnectFinished,
                );
            }
        }
        Message::ConnectFinished(result) => {
            model.finish_connect(result);
            if let ClientState::Connected {
                session, explorer, ..
            } = &model.state
            {
                return load_current_view_task(session.clone(), explorer);
            }
        }
        Message::Disconnect => {
            if let ClientState::Connected { session, .. } = &model.state {
                let session = session.clone();
                model.return_to_server_select();
                return Task::perform(async move { session.disconnect().await }, |_| {
                    Message::DismissToast
                });
            }
        }
        Message::BackToServers => model.return_to_server_select(),
        Message::DismissToast => model.toast = None,
        Message::UploadPathPicked(Some(path)) => {
            return start_upload_task(model, path);
        }
        Message::UploadPathPicked(None) => {}
        Message::DownloadPathPicked(node_id, name, total_bytes, Some(path)) => {
            return start_download_task(model, node_id, name, total_bytes, path);
        }
        Message::DownloadPathPicked(_, _, _, None) => {}
        Message::Explorer(explorer_msg) => {
            return handle_connected_explorer(model, explorer_msg);
        }
    }

    Task::none()
}

fn handle_connected_explorer(model: &mut AppModel, msg: ExplorerMessage) -> Task<Message> {
    if !model.apply_explorer_message(msg.clone()) {
        return Task::none();
    }

    let ClientState::Connected {
        session, explorer, ..
    } = &model.state
    else {
        return Task::none();
    };

    let session = session.clone();

    match msg {
        ExplorerMessage::SelectTab(_)
        | ExplorerMessage::OpenFolder(_, _)
        | ExplorerMessage::NavigateBreadcrumb(_)
        | ExplorerMessage::Refresh => load_current_view_task(session, explorer),

        ExplorerMessage::CreateFolder => {
            let name = explorer.new_folder_name.trim().to_owned();
            if name.is_empty() {
                model.toast = Some("Please enter a folder name.".to_owned());
                return Task::none();
            }
            let parent_id = explorer.current_parent_id();
            mutation_task(
                session,
                ControlRequest::CreateFolder { parent_id, name },
            )
        }
        ExplorerMessage::ConfirmRename => {
            let Some(InlineAction::Rename {
                node_id,
                draft_name,
            }) = &explorer.inline_action
            else {
                return Task::none();
            };
            let new_name = draft_name.trim().to_owned();
            if new_name.is_empty() {
                model.toast = Some("Please enter a new name.".to_owned());
                return Task::none();
            }
            mutation_task(
                session,
                ControlRequest::RenameNode {
                    node_id: *node_id,
                    new_name,
                },
            )
        }
        ExplorerMessage::ConfirmMove => {
            let Some(InlineAction::Move {
                node_id,
                target_parent_id,
                ..
            }) = &explorer.inline_action
            else {
                return Task::none();
            };
            mutation_task(
                session,
                ControlRequest::MoveNode {
                    node_id: *node_id,
                    new_parent_id: *target_parent_id,
                },
            )
        }
        ExplorerMessage::DeleteNode(node_id) => {
            mutation_task(session, ControlRequest::DeleteNode { node_id })
        }
        ExplorerMessage::MutationFinished(Ok(())) => load_current_view_task(session, explorer),
        ExplorerMessage::PickUpload => Task::perform(
            async {
                rfd::AsyncFileDialog::new()
                    .set_title("Choose a File to Upload")
                    .pick_file()
                    .await
                    .map(|h| h.path().to_path_buf())
            },
            Message::UploadPathPicked,
        ),
        ExplorerMessage::PickDownload(node_id, name, total_bytes) => {
            let default_name = name.clone();
            Task::perform(
                async move {
                    rfd::AsyncFileDialog::new()
                        .set_title("Save Downloaded File")
                        .set_file_name(&default_name)
                        .save_file()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                move |path| Message::DownloadPathPicked(node_id, name.clone(), total_bytes, path),
            )
        }
        ExplorerMessage::TransferUpdated(progress) => {
            if progress.status == TransferStatus::Completed {
                load_current_view_task(session, explorer)
            } else {
                Task::none()
            }
        }
        ExplorerMessage::SelectTeam(team_id) => Task::perform(
            async move {
                let res = send_control_request(&session, ControlRequest::ListTeamMembers { team_id })
                    .await
                    .and_then(|resp| match resp {
                        ControlResponse::TeamMembers { members, .. } => Ok(members),
                        _ => Err("Unexpected response from server.".to_owned()),
                    });
                (team_id, res)
            },
            |(tid, res)| Message::Explorer(ExplorerMessage::TeamMembersLoaded(tid, res)),
        ),
        ExplorerMessage::OpenSharing(node_id) => Task::perform(
            async move {
                send_control_request(&session, ControlRequest::GetNodeAccessList { node_id })
                    .await
                    .and_then(|resp| match resp {
                        ControlResponse::NodeAccessList(list) => Ok(list),
                        _ => Err("Unexpected response from server.".to_owned()),
                    })
            },
            |res| Message::Explorer(ExplorerMessage::AccessListLoaded(res)),
        ),
        ExplorerMessage::GrantAccess => {
            let Some((node_id, target, permissions)) = model.build_share_grant() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    send_control_request(
                        &session,
                        ControlRequest::GrantAccess {
                            node_id,
                            target,
                            permissions,
                        },
                    )
                    .await?;
                    send_control_request(&session, ControlRequest::GetNodeAccessList { node_id })
                        .await
                        .and_then(|resp| match resp {
                            ControlResponse::NodeAccessList(list) => Ok(list),
                            _ => Err("Unexpected response from server.".to_owned()),
                        })
                },
                |res| Message::Explorer(ExplorerMessage::AccessListLoaded(res)),
            )
        }
        ExplorerMessage::RevokeAccess(target) => {
            let Some(modal) = &explorer.sharing_modal else {
                return Task::none();
            };
            let node_id = modal.node_id;
            Task::perform(
                async move {
                    send_control_request(
                        &session,
                        ControlRequest::RevokeAccess { node_id, target },
                    )
                    .await?;
                    send_control_request(&session, ControlRequest::GetNodeAccessList { node_id })
                        .await
                        .and_then(|resp| match resp {
                            ControlResponse::NodeAccessList(list) => Ok(list),
                            _ => Err("Unexpected response from server.".to_owned()),
                        })
                },
                |res| Message::Explorer(ExplorerMessage::AccessListLoaded(res)),
            )
        }
        _ => Task::none(),
    }
}

fn load_current_view_task(session: ClientSession, explorer: &ExplorerState) -> Task<Message> {
    match explorer.active_tab {
        ExplorerTab::YourFiles => {
            let parent_id = explorer.current_parent_id();
            Task::perform(
                async move {
                    send_control_request(&session, ControlRequest::ListYourFiles { parent_id })
                        .await
                        .and_then(|resp| match resp {
                            ControlResponse::NodeList { nodes } => Ok(nodes),
                            _ => Err("Unexpected response from server.".to_owned()),
                        })
                },
                |res| Message::Explorer(ExplorerMessage::NodesLoaded(res)),
            )
        }
        ExplorerTab::SharedWithYou => {
            let parent_id = explorer.current_parent_id();
            Task::perform(
                async move {
                    send_control_request(
                        &session,
                        ControlRequest::ListSharedWithYou { parent_id },
                    )
                    .await
                    .and_then(|resp| match resp {
                        ControlResponse::NodeList { nodes } => Ok(nodes),
                        _ => Err("Unexpected response from server.".to_owned()),
                    })
                },
                |res| Message::Explorer(ExplorerMessage::NodesLoaded(res)),
            )
        }
        ExplorerTab::Teams => Task::perform(
            async move {
                send_control_request(&session, ControlRequest::ListMyTeams)
                    .await
                    .and_then(|resp| match resp {
                        ControlResponse::TeamsList { teams } => Ok(teams),
                        _ => Err("Unexpected response from server.".to_owned()),
                    })
            },
            |res| Message::Explorer(ExplorerMessage::TeamsLoaded(res)),
        ),
    }
}

fn mutation_task(session: ClientSession, req: ControlRequest) -> Task<Message> {
    Task::perform(
        async move { send_control_request(&session, req).await.map(|_| ()) },
        |res| Message::Explorer(ExplorerMessage::MutationFinished(res)),
    )
}

fn start_upload_task(model: &mut AppModel, local_path: PathBuf) -> Task<Message> {
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("upload.bin")
        .to_owned();
    let total_bytes = std::fs::metadata(&local_path).ok().map(|m| m.len());

    let (session, parent_id) = match &model.state {
        ClientState::Connected {
            session, explorer, ..
        } => (session.clone(), explorer.current_parent_id()),
        _ => return Task::none(),
    };

    let Some((transfer_id, cancel_rx)) =
        model.register_transfer(file_name.clone(), TransferDirection::Upload, total_bytes)
    else {
        return Task::none();
    };

    spawn_transfer_stream(move |tx| async move {
        run_upload(
            session,
            parent_id,
            local_path,
            file_name,
            transfer_id,
            cancel_rx,
            tx,
        )
        .await;
    })
}

fn start_download_task(
    model: &mut AppModel,
    node_id: NodeId,
    file_name: String,
    total_bytes: u64,
    local_path: PathBuf,
) -> Task<Message> {
    let session = match &model.state {
        ClientState::Connected { session, .. } => session.clone(),
        _ => return Task::none(),
    };

    let Some((transfer_id, cancel_rx)) = model.register_transfer(
        file_name,
        TransferDirection::Download,
        Some(total_bytes),
    ) else {
        return Task::none();
    };

    spawn_transfer_stream(move |tx| async move {
        run_download(
            session,
            node_id,
            local_path,
            Some(total_bytes),
            transfer_id,
            cancel_rx,
            tx,
        )
        .await;
    })
}

fn spawn_transfer_stream<F, Fut>(worker: F) -> Task<Message>
where
    F: FnOnce(mpsc::UnboundedSender<TransferProgress>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let stream = iced::stream::channel(64, move |mut output| async move {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tokio::spawn(worker(tx));
        while let Some(progress) = rx.recv().await {
            if output.send(progress).await.is_err() {
                break;
            }
        }
    });

    Task::run(stream, |p| {
        Message::Explorer(ExplorerMessage::TransferUpdated(p))
    })
}

fn view(model: &AppModel) -> Element<'_, Message> {
    let body: Element<'_, Message> = match &model.state {
        ClientState::NeedsKeySetup {
            identity,
            copied_feedback,
        } => view_key_setup(
            identity.public_key_openssh(),
            identity.fingerprint(),
            *copied_feedback,
        ),
        ClientState::ServerSelect {
            identity,
            servers,
            new_name,
            new_address,
            show_key_panel,
        } => view_server_select(
            identity.public_key_openssh(),
            identity.fingerprint(),
            servers,
            new_name,
            new_address,
            *show_key_panel,
        ),
        ClientState::Connecting { target_server, .. } => container(
            column![
                text("Connecting...").size(24),
                text(format!(
                    "Signing in to {} ({})",
                    target_server.name, target_server.address
                )),
            ]
            .spacing(12),
        )
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .into(),
        ClientState::Connected {
            servers,
            active_server,
            explorer,
            ..
        } => view_connected(servers, active_server.id, &active_server.name, explorer),
        ClientState::Error {
            identity, message, ..
        } => {
            let mut col = column![text("Could Not Connect").size(24), text(message)].spacing(14);
            if identity.is_some() {
                col = col.push(button("Back to Servers").on_press(Message::BackToServers));
            }
            container(col)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .padding(24)
                .into()
        }
    };

    if let Some(toast) = &model.toast {
        let banner = container(
            row![
                text(toast).width(Length::Fill),
                button("Dismiss").on_press(Message::DismissToast),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center),
        )
        .padding(12);

        column![banner, container(body).height(Length::Fill).width(Length::Fill)]
            .height(Length::Fill)
            .width(Length::Fill)
            .into()
    } else {
        container(body)
            .height(Length::Fill)
            .width(Length::Fill)
            .into()
    }
}

fn view_key_setup<'a>(
    public_key: &'a str,
    fingerprint: &'a str,
    copied: bool,
) -> Element<'a, Message> {
    let copy_label = if copied {
        "Key Copied"
    } else {
        "Copy Key to Send to Admin"
    };

    container(
        column![
            text("Welcome to Vaultwire").size(28),
            text("Your Device Key has been created and saved securely on this computer."),
            text("Send this key to your administrator so they can grant you access:"),
            container(text(public_key).size(13)).padding(10),
            text(format!("Key ID: {fingerprint}")).size(12),
            row![
                button(copy_label).on_press(Message::CopyDeviceKey),
                button("Continue to Servers").on_press(Message::ContinueFromKeySetup),
            ]
            .spacing(12),
        ]
        .spacing(14)
        .max_width(640),
    )
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .padding(24)
    .into()
}

fn view_server_select<'a>(
    public_key: &'a str,
    fingerprint: &'a str,
    servers: &'a ServerConfig,
    new_name: &'a str,
    new_address: &'a str,
    show_key_panel: bool,
) -> Element<'a, Message> {
    let mut sidebar = column![text("Saved Servers").size(20)].spacing(10);

    if servers.servers.is_empty() {
        sidebar = sidebar.push(text("No servers saved yet.").size(14));
    } else {
        for srv in &servers.servers {
            let is_selected = servers.selected_server_id == Some(srv.id);
            let label = if is_selected {
                format!("> {}", srv.name)
            } else {
                srv.name.clone()
            };
            sidebar = sidebar.push(
                row![
                    button(text(label))
                        .on_press(Message::SelectServer(srv.id))
                        .width(Length::Fill),
                    button("Remove").on_press(Message::RemoveServer(srv.id)),
                ]
                .spacing(6),
            );
        }
    }

    let selected_panel: Element<'a, Message> = if let Some(selected) = servers.selected_server() {
        column![
            text(&selected.name).size(24),
            text(format!("Server Address: {}", selected.address)),
            button("Connect").on_press(Message::ConnectSelected),
        ]
        .spacing(12)
        .into()
    } else {
        column![
            text("Choose or Add a Server").size(24),
            text("Add a server on the right to get started."),
        ]
        .spacing(10)
        .into()
    };

    let add_form = column![
        text("Add a Server").size(18),
        text_input("Friendly Name (e.g. Studio Main)", new_name)
            .on_input(Message::NewServerNameChanged),
        text_input("Server Address (wss://files.example.com)", new_address)
            .on_input(Message::NewServerAddressChanged),
        button("Save Server").on_press(Message::AddServer),
    ]
    .spacing(8);

    let key_toggle_label = if show_key_panel {
        "Hide Your Device Key"
    } else {
        "Show Your Device Key"
    };

    let mut right_pane = column![
        selected_panel,
        add_form,
        button(key_toggle_label).on_press(Message::ToggleKeyPanel),
    ]
    .spacing(20);

    if show_key_panel {
        right_pane = right_pane.push(
            column![
                text("Your Device Key").size(16),
                container(text(public_key).size(12)).padding(8),
                text(format!("Key ID: {fingerprint}")).size(12),
                button("Copy Key to Send to Admin").on_press(Message::CopyDeviceKey),
            ]
            .spacing(8),
        );
    }

    row![
        container(scrollable(sidebar)).width(260).padding(16),
        container(scrollable(right_pane))
            .width(Length::Fill)
            .padding(24),
    ]
    .height(Length::Fill)
    .into()
}

fn view_connected<'a>(
    servers: &'a ServerConfig,
    active_server_id: Uuid,
    active_server_name: &'a str,
    explorer: &'a ExplorerState,
) -> Element<'a, Message> {
    let mut switcher = column![
        text("Server Switcher").size(18),
        text(format!("Connected: {active_server_name}")).size(13),
    ]
    .spacing(8);

    for srv in &servers.servers {
        let marker = if srv.id == active_server_id {
            format!("* {}", srv.name)
        } else {
            srv.name.clone()
        };
        switcher = switcher.push(text(marker).size(14));
    }
    switcher = switcher.push(button("Disconnect").on_press(Message::Disconnect));

    let tabs = row![
        button("Your Files").on_press(Message::Explorer(ExplorerMessage::SelectTab(
            ExplorerTab::YourFiles
        ))),
        button("Shared With You").on_press(Message::Explorer(ExplorerMessage::SelectTab(
            ExplorerTab::SharedWithYou
        ))),
        button("Teams").on_press(Message::Explorer(ExplorerMessage::SelectTab(
            ExplorerTab::Teams
        ))),
        horizontal_space(),
        button("Refresh").on_press(Message::Explorer(ExplorerMessage::Refresh)),
        button("Copy Key").on_press(Message::CopyDeviceKey),
    ]
    .spacing(8);

    let center_pane: Element<'a, Message> = match explorer.active_tab {
        ExplorerTab::YourFiles | ExplorerTab::SharedWithYou => view_file_explorer(explorer),
        ExplorerTab::Teams => view_teams(explorer),
    };

    let mut main_col = column![tabs, center_pane].spacing(14);

    if let Some(modal) = &explorer.sharing_modal {
        main_col = main_col.push(view_sharing_modal(modal));
    }

    if !explorer.transfers.is_empty() {
        main_col = main_col.push(view_transfer_queue(explorer));
    }

    row![
        container(switcher).width(220).padding(16),
        container(main_col).width(Length::Fill).padding(20),
    ]
    .height(Length::Fill)
    .into()
}

fn view_file_explorer<'a>(explorer: &'a ExplorerState) -> Element<'a, Message> {
    let root_label = match explorer.active_tab {
        ExplorerTab::YourFiles => "Your Files",
        ExplorerTab::SharedWithYou => "Shared With You",
        ExplorerTab::Teams => "Teams",
    };

    let mut breadcrumbs = row![button(root_label).on_press(Message::Explorer(
        ExplorerMessage::NavigateBreadcrumb(None)
    ))]
    .spacing(6);

    for (idx, (_, name)) in explorer.breadcrumbs.iter().enumerate() {
        breadcrumbs = breadcrumbs.push(text("/"));
        breadcrumbs = breadcrumbs.push(button(text(name)).on_press(Message::Explorer(
            ExplorerMessage::NavigateBreadcrumb(Some(idx)),
        )));
    }

    let toolbar = row![
        text_input("New folder name", &explorer.new_folder_name)
            .on_input(|s| Message::Explorer(ExplorerMessage::NewFolderNameChanged(s)))
            .width(220),
        button("New Folder").on_press(Message::Explorer(ExplorerMessage::CreateFolder)),
        button("Upload File").on_press(Message::Explorer(ExplorerMessage::PickUpload)),
    ]
    .spacing(8);

    let mut list_col = column![].spacing(8);

    if let Some(inline) = &explorer.inline_action {
        list_col = list_col.push(view_inline_action(inline, explorer));
    }

    if explorer.loading_nodes {
        list_col = list_col.push(text("Loading items..."));
    } else if explorer.nodes.is_empty() {
        let empty_msg = if explorer.active_tab == ExplorerTab::SharedWithYou
            && explorer.breadcrumbs.is_empty()
        {
            "No shared folders or files yet."
        } else {
            "This folder is empty."
        };
        list_col = list_col.push(text(empty_msg));
    } else {
        for node in &explorer.nodes {
            list_col = list_col.push(view_node_row(node, explorer.active_tab));
        }
    }

    column![breadcrumbs, toolbar, scrollable(list_col).height(Length::Fill)]
        .spacing(12)
        .height(Length::Fill)
        .into()
}

fn view_node_row<'a>(node: &'a NodeSummary, tab: ExplorerTab) -> Element<'a, Message> {
    let kind_badge = match (tab, node.kind) {
        (ExplorerTab::SharedWithYou, NodeKind::Folder) if node.parent_id.is_none() => {
            "Shared Folder"
        }
        (ExplorerTab::SharedWithYou, NodeKind::File) if node.parent_id.is_none() => {
            "Shared File"
        }
        (_, NodeKind::Folder) => "Folder",
        (_, NodeKind::File) => "File",
    };

    let size_label = if node.kind == NodeKind::Folder {
        String::new()
    } else {
        format!("({} bytes)", node.size_bytes)
    };

    let mut r = row![
        text(format!("[{kind_badge}]")),
        if node.kind == NodeKind::Folder {
            Element::from(
                button(text(&node.name))
                    .on_press(Message::Explorer(ExplorerMessage::OpenFolder(
                        node.node_id,
                        node.name.clone(),
                    )))
                    .width(Length::Fill),
            )
        } else {
            Element::from(text(format!("{} {size_label}", node.name)).width(Length::Fill))
        },
    ]
    .spacing(8)
    .align_y(iced::Alignment::Center);

    if node.kind == NodeKind::File && node.effective_permissions.can_read() {
        r = r.push(button("Download").on_press(Message::Explorer(
            ExplorerMessage::PickDownload(node.node_id, node.name.clone(), node.size_bytes),
        )));
    }

    if node.effective_permissions.can_write() {
        r = r.push(button("Rename").on_press(Message::Explorer(
            ExplorerMessage::StartRename(node.node_id, node.name.clone()),
        )));
        r = r.push(button("Move").on_press(Message::Explorer(
            ExplorerMessage::StartMove(node.node_id, node.name.clone()),
        )));
    }

    if node.effective_permissions.can_delete() {
        r = r.push(
            button("Delete").on_press(Message::Explorer(ExplorerMessage::DeleteNode(node.node_id))),
        );
    }

    r = r.push(
        button("Share").on_press(Message::Explorer(ExplorerMessage::OpenSharing(node.node_id))),
    );

    container(r).padding(6).into()
}

fn view_inline_action<'a>(
    inline: &'a InlineAction,
    explorer: &'a ExplorerState,
) -> Element<'a, Message> {
    match inline {
        InlineAction::Rename { draft_name, .. } => container(
            row![
                text("Rename to:"),
                text_input("New name", draft_name)
                    .on_input(|s| Message::Explorer(ExplorerMessage::RenameInputChanged(s)))
                    .width(220),
                button("Save").on_press(Message::Explorer(ExplorerMessage::ConfirmRename)),
                button("Cancel").on_press(Message::Explorer(ExplorerMessage::CancelInlineAction)),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center),
        )
        .padding(8)
        .into(),
        InlineAction::Move {
            node_id,
            item_name,
            target_parent_id,
        } => {
            let mut dest_row = row![
                text(format!("Move '{item_name}' to:")),
                button(if target_parent_id.is_none() {
                    "* Top Level"
                } else {
                    "Top Level"
                })
                .on_press(Message::Explorer(ExplorerMessage::MoveTargetChanged(None))),
            ]
            .spacing(6);

            for folder in explorer.visible_folders() {
                if folder.node_id == *node_id {
                    continue;
                }
                let selected = *target_parent_id == Some(folder.node_id);
                let label = if selected {
                    format!("* {}", folder.name)
                } else {
                    folder.name.clone()
                };
                dest_row = dest_row.push(button(text(label)).on_press(Message::Explorer(
                    ExplorerMessage::MoveTargetChanged(Some(folder.node_id)),
                )));
            }

            dest_row = dest_row
                .push(button("Move Here").on_press(Message::Explorer(ExplorerMessage::ConfirmMove)))
                .push(
                    button("Cancel")
                        .on_press(Message::Explorer(ExplorerMessage::CancelInlineAction)),
                );

            container(dest_row).padding(8).into()
        }
    }
}

fn view_teams<'a>(explorer: &'a ExplorerState) -> Element<'a, Message> {
    let mut team_list = column![text("Your Teams").size(20)].spacing(8);

    if explorer.teams.is_empty() {
        team_list = team_list.push(text("You are not a member of any teams yet."));
    } else {
        for team in &explorer.teams {
            let marker = if explorer.selected_team_id == Some(team.team_id) {
                format!("> {} ({} members)", team.name, team.member_count)
            } else {
                format!("{} ({} members)", team.name, team.member_count)
            };
            team_list = team_list.push(button(text(marker)).on_press(Message::Explorer(
                ExplorerMessage::SelectTeam(team.team_id),
            )));
        }
    }

    let mut members_col = column![text("Team Members").size(20)].spacing(8);
    if explorer.selected_team_id.is_none() {
        members_col = members_col.push(text("Select a team to see its members."));
    } else if explorer.selected_team_members.is_empty() {
        members_col = members_col.push(text("No members found."));
    } else {
        for member in &explorer.selected_team_members {
            members_col = members_col.push(text(format!(
                "{} (ID: {})",
                member.display_name, member.user_id
            )));
        }
    }

    row![
        container(scrollable(team_list)).width(280).padding(10),
        container(scrollable(members_col))
            .width(Length::Fill)
            .padding(10),
    ]
    .height(Length::Fill)
    .into()
}

fn view_sharing_modal<'a>(modal: &'a SharingModalState) -> Element<'a, Message> {
    let mut col = column![
        row![
            text(format!("Access & Sharing: {}", modal.node_name)).size(18),
            horizontal_space(),
            button("Close").on_press(Message::Explorer(ExplorerMessage::CloseSharing)),
        ]
        .align_y(iced::Alignment::Center),
    ]
    .spacing(10);

    if modal.loading {
        col = col.push(text("Loading access list..."));
    } else if let Some(list) = &modal.access_list {
        col = col.push(text(format!("Owner: {}", list.owner_name)));
        if list.entries.is_empty() {
            col = col.push(text("Not shared with any other users or teams yet."));
        } else {
            for entry in &list.entries {
                let kind_label = match entry.target {
                    ShareTarget::User(_) => "User",
                    ShareTarget::Team(_) => "Team",
                };
                let perms_label = format_permissions(entry.permissions);
                let mut entry_row = row![
                    text(format!(
                        "[{kind_label}] {} — {perms_label}",
                        entry.display_name
                    ))
                    .width(Length::Fill),
                ]
                .spacing(8);

                if modal.can_share {
                    entry_row = entry_row.push(button("Revoke").on_press(Message::Explorer(
                        ExplorerMessage::RevokeAccess(entry.target),
                    )));
                }
                col = col.push(entry_row);
            }
        }
    }

    if modal.can_share {
        let kind_row = row![
            button(if modal.target_kind == ShareTargetKind::User {
                "* User"
            } else {
                "User"
            })
            .on_press(Message::Explorer(ExplorerMessage::ShareTargetKindChanged(
                ShareTargetKind::User
            ))),
            button(if modal.target_kind == ShareTargetKind::Team {
                "* Team"
            } else {
                "Team"
            })
            .on_press(Message::Explorer(ExplorerMessage::ShareTargetKindChanged(
                ShareTargetKind::Team
            ))),
            text_input("Paste User or Team ID", &modal.target_id_input)
                .on_input(|s| Message::Explorer(ExplorerMessage::ShareTargetIdChanged(s)))
                .width(260),
        ]
        .spacing(8);

        let perms_row = row![
            checkbox("Read", modal.grant_permissions.can_read()).on_toggle(|_| {
                Message::Explorer(ExplorerMessage::ToggleSharePermission(Permission::READ))
            }),
            checkbox("Write", modal.grant_permissions.can_write()).on_toggle(|_| {
                Message::Explorer(ExplorerMessage::ToggleSharePermission(Permission::WRITE))
            }),
            checkbox("Delete", modal.grant_permissions.can_delete()).on_toggle(|_| {
                Message::Explorer(ExplorerMessage::ToggleSharePermission(Permission::DELETE))
            }),
            checkbox("Share", modal.grant_permissions.can_share()).on_toggle(|_| {
                Message::Explorer(ExplorerMessage::ToggleSharePermission(Permission::SHARE))
            }),
            button("Grant Access").on_press(Message::Explorer(ExplorerMessage::GrantAccess)),
        ]
        .spacing(12)
        .align_y(iced::Alignment::Center);

        col = col.push(kind_row).push(perms_row);
    } else {
        col = col.push(text("You have view-only access to this sharing list."));
    }

    container(col).padding(12).into()
}

fn view_transfer_queue<'a>(explorer: &'a ExplorerState) -> Element<'a, Message> {
    let mut col = column![
        row![
            text("Transfers").size(16),
            horizontal_space(),
            button("Clear Finished")
                .on_press(Message::Explorer(ExplorerMessage::ClearFinishedTransfers)),
        ]
        .align_y(iced::Alignment::Center),
    ]
    .spacing(6);

    for item in &explorer.transfers {
        let dir = match item.direction {
            TransferDirection::Upload => "Uploading",
            TransferDirection::Download => "Downloading",
        };
        let status_text = match &item.status {
            TransferStatus::InProgress => match item.total_bytes {
                Some(total) => format!("{dir}: {} ({} / {} bytes)", item.file_name, item.bytes_done, total),
                None => format!("{dir}: {} ({} bytes)", item.file_name, item.bytes_done),
            },
            TransferStatus::Completed => format!("Done: {}", item.file_name),
            TransferStatus::Cancelled => format!("Cancelled: {}", item.file_name),
            TransferStatus::Failed(err) => format!("Failed: {} ({err})", item.file_name),
        };

        let mut r = row![
            text(status_text).width(Length::Fill),
            progress_bar(0.0..=1.0, item.progress_fraction()).width(180),
        ]
        .spacing(10)
        .align_y(iced::Alignment::Center);

        if item.status == TransferStatus::InProgress {
            r = r.push(
                button("Cancel").on_press(Message::Explorer(ExplorerMessage::CancelTransfer(item.id))),
            );
        }

        col = col.push(r);
    }

    container(col).padding(10).into()
}

fn format_permissions(perms: Permission) -> String {
    let mut parts = Vec::new();
    if perms.can_read() {
        parts.push("Read");
    }
    if perms.can_write() {
        parts.push("Write");
    }
    if perms.can_delete() {
        parts.push("Delete");
    }
    if perms.can_share() {
        parts.push("Share");
    }
    if parts.is_empty() {
        "None".to_owned()
    } else {
        parts.join(", ")
    }
}
