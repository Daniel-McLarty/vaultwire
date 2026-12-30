// SPDX-License-Identifier: MPL-2.0

//! Async client for the encrypted `vaultwire-control` subsystem.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vaultwire_core::protocol::framing::{decode_frame, encode_frame, MAX_CONTROL_FRAME_BYTES};
use vaultwire_core::protocol::messages::{ControlError, ControlErrorCode, ControlRequest, ControlResponse};
use crate::transport::ClientSession;

const CONTROL_SUBSYSTEM_NAME: &str = "vaultwire-control";

/// Sends a single [`ControlRequest`] over `session` and returns the decoded [`ControlResponse`].
///
/// Server-side `ControlResponse::Error` payloads and transport failures are mapped to
/// plain-English error strings suitable for display in UI toasts.
pub async fn send_control_request(
    session: &ClientSession,
    request: ControlRequest,
) -> Result<ControlResponse, String> {
    let frame = encode_frame(&request)
        .map_err(|_| "Could not prepare this request.".to_owned())?;

    let handle = session.handle();
    let channel = {
        let guard = handle.lock().await;
        guard
            .channel_open_session()
            .await
            .map_err(|_| "Could not reach the server. Please reconnect.".to_owned())?
    };

    channel
        .request_subsystem(true, CONTROL_SUBSYSTEM_NAME)
        .await
        .map_err(|_| "The server could not start the file management channel.".to_owned())?;

    let mut stream = channel.into_stream();
    stream
        .write_all(&frame)
        .await
        .map_err(|_| "Failed to send request to the server.".to_owned())?;
    stream
        .flush()
        .await
        .map_err(|_| "Failed to send request to the server.".to_owned())?;

    let mut len_buf = [0_u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|_| "Lost connection while waiting for the server.".to_owned())?;

    let payload_len = u32::from_be_bytes(len_buf) as usize;
    if payload_len > MAX_CONTROL_FRAME_BYTES {
        return Err("Server response was too large to process.".to_owned());
    }

    let mut full_frame = Vec::with_capacity(4 + payload_len);
    full_frame.extend_from_slice(&len_buf);
    full_frame.resize(4 + payload_len, 0);
    stream
        .read_exact(&mut full_frame[4..])
        .await
        .map_err(|_| "Lost connection while reading the server response.".to_owned())?;

    let response: ControlResponse = decode_frame(&full_frame)
        .map_err(|_| "Received an unreadable response from the server.".to_owned())?;

    if let ControlResponse::Error(err) = response {
        return Err(format_control_error(&err));
    }

    Ok(response)
}

fn format_control_error(err: &ControlError) -> String {
    match err.code {
        ControlErrorCode::PermissionDenied => "Permission denied for this item.".to_owned(),
        ControlErrorCode::NotFound => "This item could not be found.".to_owned(),
        ControlErrorCode::AlreadyExists => "An item with that name already exists.".to_owned(),
        ControlErrorCode::InvalidInput => {
            if err.message.trim().is_empty() {
                "Please check your input and try again.".to_owned()
            } else {
                err.message.clone()
            }
        }
        ControlErrorCode::Unauthorized => "Your session is no longer active. Please reconnect.".to_owned(),
        ControlErrorCode::Internal => {
            "Something went wrong on the server. Please try again.".to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use vaultwire_core::models::{NodeId, Permission, UserId};
    use vaultwire_core::protocol::messages::ShareTarget;
    use vaultwire_db::{attach_key, create_user, Connection};
    use vaultwire_server::blobs::BlobStore;
    use vaultwire_server::ws_ssh::registry::SessionRegistry;
    use vaultwire_server::ws_ssh::{load_or_generate_host_key, router, WsSshState};

    use super::*;
    use crate::keyring_store::DeviceIdentity;
    use crate::transport::connect_and_authenticate;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_client_creates_lists_and_shares_nodes() {
        timeout(Duration::from_secs(5), async {
            let tmp = TempDir::new().unwrap();
            let host_key = load_or_generate_host_key(tmp.path()).await.unwrap();
            let blobs = BlobStore::init(tmp.path()).await.unwrap();
            let db = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));

            let alice_id = DeviceIdentity::generate_ephemeral().unwrap();
            let bob_uid;
            {
                let mut conn = db.lock().unwrap();
                let alice = create_user(&mut conn, "Alice").unwrap();
                attach_key(&mut conn, alice.id, alice_id.public_key_openssh(), "Mac").unwrap();
                let bob = create_user(&mut conn, "Bob").unwrap();
                bob_uid = UserId::from_uuid(bob.id);
            }

            let state = WsSshState::new(db, blobs, SessionRegistry::new(), host_key);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, router(state)).await;
            });

            let session = connect_and_authenticate(&format!("ws://{addr}"), &alice_id)
                .await
                .unwrap();

            let created = send_control_request(
                &session,
                ControlRequest::CreateFolder {
                    parent_id: None,
                    name: "Shots".to_owned(),
                },
            )
            .await
            .unwrap();
            let folder_id: NodeId = match created {
                ControlResponse::NodeCreated { node } => node.node_id,
                other => panic!("expected NodeCreated, got {other:?}"),
            };

            let listed = send_control_request(
                &session,
                ControlRequest::ListYourFiles { parent_id: None },
            )
            .await
            .unwrap();
            match listed {
                ControlResponse::NodeList { nodes } => {
                    assert_eq!(nodes.len(), 1);
                    assert_eq!(nodes[0].name, "Shots");
                }
                other => panic!("expected NodeList, got {other:?}"),
            }

            let granted = send_control_request(
                &session,
                ControlRequest::GrantAccess {
                    node_id: folder_id,
                    target: ShareTarget::User(bob_uid),
                    permissions: Permission::READ | Permission::WRITE,
                },
            )
            .await
            .unwrap();
            assert!(matches!(granted, ControlResponse::AccessUpdated));

            session.disconnect().await;
            server.abort();
        })
        .await
        .unwrap();
    }
}
