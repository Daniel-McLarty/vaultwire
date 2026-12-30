// SPDX-License-Identifier: MPL-2.0

//! Iced desktop GUI application for Vaultwire.

use iced::widget::{
    button, column, container, horizontal_space, row, scrollable, text, text_input,
};
use iced::{clipboard, Element, Length, Task};
use uuid::Uuid;

use crate::keyring_store::{generate_and_save_to_keyring, load_from_keyring};
use crate::servers::{default_config_path, ServerConfig};
use crate::state::{AppModel, ClientState, ExplorerMessage, ExplorerTab};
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
    /// Explorer actions (only processed when `ClientState::Connected`).
    Explorer(ExplorerMessage),
}

/// Launches the Iced desktop application.
pub fn run() -> iced::Result {
    iced::application("Vaultwire", update, view)
        .window_size((960.0, 640.0))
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
                ClientState::NeedsKeySetup {
                    identity,
                    copied_feedback,
                } => {
                    let _ = copied_feedback;
                    Some(identity.public_key_openssh().to_owned())
                }
                ClientState::ServerSelect { identity, .. }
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
        Message::AddServer => {
            model.add_server_in_select();
        }
        Message::SelectServer(id) => {
            model.select_server(id);
        }
        Message::RemoveServer(id) => {
            model.remove_server(id);
        }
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
        Message::BackToServers => {
            model.return_to_server_select();
        }
        Message::DismissToast => {
            model.toast = None;
        }
        Message::Explorer(explorer_msg) => {
            let _ = model.apply_explorer_message(explorer_msg);
        }
    }

    Task::none()
}

fn view(model: &AppModel) -> Element<'_, Message> {
    let body: Element<'_, Message> = match &model.state {
        ClientState::NeedsKeySetup {
            identity,
            copied_feedback,
        } => view_key_setup(identity.public_key_openssh(), identity.fingerprint(), *copied_feedback),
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
                text(format!("Signing in to {} ({})", target_server.name, target_server.address)),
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
        } => view_connected(servers, active_server.id, &active_server.name, explorer.active_tab),
        ClientState::Error {
            identity, message, ..
        } => {
            let mut col = column![
                text("Could Not Connect").size(24),
                text(message),
            ]
            .spacing(14);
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
    active_tab: ExplorerTab,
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
        button("Copy Key").on_press(Message::CopyDeviceKey),
    ]
    .spacing(8);

    let tab_title = match active_tab {
        ExplorerTab::YourFiles => "Your Files",
        ExplorerTab::SharedWithYou => "Shared With You",
        ExplorerTab::Teams => "Teams",
    };

    let main_content = column![
        tabs,
        text(tab_title).size(22),
        text("Connected and ready. File explorer and sharing views arrive in the next update."),
    ]
    .spacing(16);

    row![
        container(switcher).width(240).padding(16),
        container(main_content).width(Length::Fill).padding(24),
    ]
    .height(Length::Fill)
    .into()
}
