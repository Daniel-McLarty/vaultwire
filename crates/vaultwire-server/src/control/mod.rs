// SPDX-License-Identifier: MPL-2.0

//! Encrypted SSH control subsystem (`vaultwire-control`) dispatching
//! length-prefixed `vaultwire-core` [`ControlRequest`] frames.

use std::sync::{Arc, Mutex};

use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vaultwire_core::models::{NodeId, Permission, UserId};
use vaultwire_core::protocol::framing::{decode_frame, encode_frame, MAX_CONTROL_FRAME_BYTES};
use vaultwire_core::protocol::{
    ControlError, ControlErrorCode, ControlRequest, ControlResponse, NodeKind, NodeSummary,
};
use vaultwire_db::{
    create_folder, delete_node, get_node_access_list, get_node_summary, grant_access,
    list_shared_with_you, list_team_members_for_user, list_team_summaries_for_user,
    list_your_files, move_node, rename_node, revoke_access, Connection, DbError, NodeRecord,
};

/// SSH subsystem name for the encrypted Vaultwire control channel.
pub const CONTROL_SUBSYSTEM_NAME: &str = "vaultwire-control";

/// Reads a single length-prefixed control frame asynchronously.
pub async fn read_async_frame<R, T>(reader: &mut R) -> anyhow::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let payload_len = u32::from_be_bytes(header) as usize;
    if payload_len > MAX_CONTROL_FRAME_BYTES {
        anyhow::bail!(
            "control frame too large: {payload_len} > {MAX_CONTROL_FRAME_BYTES}"
        );
    }
    let mut frame = vec![0u8; 4 + payload_len];
    frame[..4].copy_from_slice(&header);
    reader.read_exact(&mut frame[4..]).await?;
    Ok(decode_frame(&frame)?)
}

/// Writes a single length-prefixed control frame asynchronously and flushes it.
pub async fn write_async_frame<W, T>(writer: &mut W, payload: &T) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let encoded = encode_frame(payload)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Runs the `vaultwire-control` request/response loop over an SSH channel stream.
pub async fn run_control_subsystem<S>(
    mut stream: S,
    user_id: UserId,
    db: Arc<Mutex<Connection>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let mut header = [0u8; 4];
        if stream.read_exact(&mut header).await.is_err() {
            break;
        }
        let payload_len = u32::from_be_bytes(header) as usize;
        let response = if payload_len > MAX_CONTROL_FRAME_BYTES {
            error_response(
                ControlErrorCode::InvalidInput,
                "Control request exceeded maximum frame size.",
            )
        } else {
            let mut frame = vec![0u8; 4 + payload_len];
            frame[..4].copy_from_slice(&header);
            if stream.read_exact(&mut frame[4..]).await.is_err() {
                break;
            }
            match decode_frame::<ControlRequest>(&frame) {
                Ok(req) => dispatch_request(user_id, &db, req),
                Err(err) => error_response(ControlErrorCode::InvalidInput, err.to_string()),
            }
        };

        if write_async_frame(&mut stream, &response).await.is_err() {
            break;
        }
    }
}

fn dispatch_request(
    user_id: UserId,
    db: &Arc<Mutex<Connection>>,
    req: ControlRequest,
) -> ControlResponse {
    let Ok(mut conn) = db.lock() else {
        return error_response(
            ControlErrorCode::Internal,
            "Unable to access storage right now.",
        );
    };

    let result: Result<ControlResponse, DbError> = match req {
        ControlRequest::ListYourFiles { parent_id } => {
            list_your_files(&conn, user_id, parent_id).map(|nodes| ControlResponse::NodeList { nodes })
        }
        ControlRequest::ListSharedWithYou { parent_id } => {
            list_shared_with_you(&conn, user_id, parent_id)
                .map(|nodes| ControlResponse::NodeList { nodes })
        }
        ControlRequest::GetNodeInfo { node_id } => {
            get_node_summary(&conn, user_id, node_id).map(|node| ControlResponse::NodeInfo { node })
        }
        ControlRequest::CreateFolder { parent_id, name } => {
            create_folder(&mut conn, user_id, parent_id, &name)
                .map(|rec| ControlResponse::NodeCreated {
                    node: record_to_owner_summary(rec),
                })
        }
        ControlRequest::RenameNode { node_id, new_name } => {
            rename_node(&mut conn, user_id, node_id, &new_name).and_then(|_| {
                get_node_summary(&conn, user_id, node_id)
                    .map(|node| ControlResponse::NodeUpdated { node })
            })
        }
        ControlRequest::MoveNode {
            node_id,
            new_parent_id,
        } => move_node(&mut conn, user_id, node_id, new_parent_id).and_then(|_| {
            get_node_summary(&conn, user_id, node_id)
                .map(|node| ControlResponse::NodeUpdated { node })
        }),
        ControlRequest::DeleteNode { node_id } => {
            delete_node(&mut conn, user_id, node_id).map(|()| ControlResponse::NodeDeleted { node_id })
        }
        ControlRequest::ListMyTeams => {
            list_team_summaries_for_user(&conn, user_id).map(|teams| ControlResponse::TeamsList { teams })
        }
        ControlRequest::ListTeamMembers { team_id } => {
            list_team_members_for_user(&conn, user_id, team_id)
                .map(|members| ControlResponse::TeamMembers { team_id, members })
        }
        ControlRequest::GetNodeAccessList { node_id } => {
            get_node_access_list(&conn, user_id, node_id).map(ControlResponse::NodeAccessList)
        }
        ControlRequest::GrantAccess {
            node_id,
            target,
            permissions,
        } => grant_access(&mut conn, user_id, node_id, target, permissions)
            .map(|()| ControlResponse::AccessUpdated),
        ControlRequest::RevokeAccess { node_id, target } => {
            revoke_access(&mut conn, user_id, node_id, target)
                .map(|()| ControlResponse::AccessUpdated)
        }
    };

    match result {
        Ok(resp) => resp,
        Err(err) => map_db_error(err),
    }
}

fn record_to_owner_summary(rec: NodeRecord) -> NodeSummary {
    NodeSummary {
        node_id: NodeId::from_uuid(rec.node_id),
        parent_id: rec.parent_id.map(NodeId::from_uuid),
        owner_id: UserId::from_uuid(rec.owner_id),
        name: rec.name,
        kind: rec.kind,
        size_bytes: match rec.kind {
            NodeKind::Folder => 0,
            NodeKind::File => rec.size_bytes,
        },
        effective_permissions: Permission::all(),
        created_at: rec.created_at,
        updated_at: rec.updated_at,
    }
}

fn error_response(code: ControlErrorCode, message: impl Into<String>) -> ControlResponse {
    ControlResponse::Error(ControlError {
        code,
        message: message.into(),
    })
}

fn map_db_error(err: DbError) -> ControlResponse {
    match err {
        DbError::PermissionDenied(_) => error_response(
            ControlErrorCode::PermissionDenied,
            "Permission denied for this item.",
        ),
        DbError::NodeNotFound(_) | DbError::UserNotFound(_) | DbError::TeamNotFound(_) => {
            error_response(ControlErrorCode::NotFound, "The requested item was not found.")
        }
        DbError::DuplicateNodeName(_) | DbError::DuplicateKey(_) => error_response(
            ControlErrorCode::AlreadyExists,
            "An item with that name already exists here.",
        ),
        DbError::InvalidParent(_) => error_response(
            ControlErrorCode::InvalidInput,
            "The destination folder or name is not valid.",
        ),
        DbError::TeamMemberNotFound { .. } | DbError::KeyNotFound(_) => {
            error_response(ControlErrorCode::NotFound, "The requested item was not found.")
        }
        DbError::Database(_) | DbError::Migration(_) => error_response(
            ControlErrorCode::Internal,
            "A server storage error occurred.",
        ),
    }
}
