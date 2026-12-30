// SPDX-License-Identifier: MPL-2.0

//! Length-prefixed framing helpers for the encrypted SSH control subsystem.

use std::io::{Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::CoreError;
use crate::protocol::messages::ControlEnvelope;

/// Maximum permitted byte length for a single control-channel JSON payload (1 MiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 1024 * 1024;

/// Encodes `payload` inside a versioned [`ControlEnvelope`] with a 4-byte big-endian
/// length prefix.
pub fn encode_frame<T: Serialize>(payload: &T) -> Result<Vec<u8>, CoreError> {
    let envelope = ControlEnvelope::new(payload);
    let json = serde_json::to_vec(&envelope)
        .map_err(|e| CoreError::ProtocolCodec(e.to_string()))?;

    if json.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge {
            size: json.len(),
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }

    let len_u32 = u32::try_from(json.len()).map_err(|_| CoreError::FrameTooLarge {
        size: json.len(),
        max: MAX_CONTROL_FRAME_BYTES,
    })?;

    let mut frame = Vec::with_capacity(4 + json.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&json);
    Ok(frame)
}

/// Decodes a complete length-prefixed frame slice, validating frame bounds and
/// protocol version.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, CoreError> {
    if frame.len() < 4 {
        return Err(CoreError::InvalidFrame(
            "frame shorter than 4-byte length prefix".to_owned(),
        ));
    }

    let payload_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    validate_payload_len(payload_len)?;

    let body = &frame[4..];
    if body.len() != payload_len {
        return Err(CoreError::InvalidFrame(format!(
            "frame length mismatch: header declares {payload_len} bytes, got {}",
            body.len()
        )));
    }

    decode_envelope_bytes(body)
}

/// Writes a length-prefixed control message to `writer` and flushes it.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, payload: &T) -> Result<(), CoreError> {
    let frame = encode_frame(payload)?;
    writer
        .write_all(&frame)
        .map_err(|e| CoreError::InvalidFrame(format!("failed to write control frame: {e}")))?;
    writer
        .flush()
        .map_err(|e| CoreError::InvalidFrame(format!("failed to flush control frame: {e}")))?;
    Ok(())
}

/// Reads a single length-prefixed control message from `reader`, validating bounds
/// and protocol version.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, CoreError> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|e| CoreError::InvalidFrame(format!("failed to read frame header: {e}")))?;

    let payload_len = u32::from_be_bytes(header) as usize;
    validate_payload_len(payload_len)?;

    let mut body = vec![0u8; payload_len];
    reader
        .read_exact(&mut body)
        .map_err(|e| CoreError::InvalidFrame(format!("failed to read frame body: {e}")))?;

    decode_envelope_bytes(&body)
}

fn validate_payload_len(payload_len: usize) -> Result<(), CoreError> {
    if payload_len == 0 {
        return Err(CoreError::InvalidFrame(
            "control frame payload length must be greater than zero".to_owned(),
        ));
    }
    if payload_len > MAX_CONTROL_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge {
            size: payload_len,
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    Ok(())
}

fn decode_envelope_bytes<T: DeserializeOwned>(body: &[u8]) -> Result<T, CoreError> {
    let envelope: ControlEnvelope<T> = serde_json::from_slice(body)
        .map_err(|e| CoreError::ProtocolCodec(e.to_string()))?;
    envelope.into_payload()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{
        MAX_CONTROL_FRAME_BYTES, decode_frame, encode_frame, read_frame, write_frame,
    };
    use crate::error::CoreError;
    use crate::models::{NodeId, Permission, TeamId, UserId};
    use crate::protocol::messages::{
        AccessEntry, ControlEnvelope, ControlError, ControlErrorCode, ControlRequest,
        ControlResponse, NodeAccessList, NodeKind, NodeSummary, PROTOCOL_VERSION, ShareTarget,
        TeamMember, TeamSummary,
    };

    fn sample_node(kind: NodeKind) -> NodeSummary {
        NodeSummary {
            node_id: NodeId::new(),
            parent_id: Some(NodeId::new()),
            owner_id: UserId::new(),
            name: "render_v3.mov".to_owned(),
            kind,
            size_bytes: 1_048_576,
            effective_permissions: Permission::READ | Permission::WRITE,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_100,
        }
    }

    #[test]
    fn round_trips_all_control_request_variants() {
        let requests = vec![
            ControlRequest::ListYourFiles { parent_id: None },
            ControlRequest::ListYourFiles {
                parent_id: Some(NodeId::new()),
            },
            ControlRequest::ListSharedWithYou {
                parent_id: Some(NodeId::new()),
            },
            ControlRequest::GetNodeInfo {
                node_id: NodeId::new(),
            },
            ControlRequest::CreateFolder {
                parent_id: None,
                name: "Shots".to_owned(),
            },
            ControlRequest::RenameNode {
                node_id: NodeId::new(),
                new_name: "Final Shots".to_owned(),
            },
            ControlRequest::MoveNode {
                node_id: NodeId::new(),
                new_parent_id: Some(NodeId::new()),
            },
            ControlRequest::DeleteNode {
                node_id: NodeId::new(),
            },
            ControlRequest::ListMyTeams,
            ControlRequest::ListTeamMembers {
                team_id: TeamId::new(),
            },
            ControlRequest::GetNodeAccessList {
                node_id: NodeId::new(),
            },
            ControlRequest::GrantAccess {
                node_id: NodeId::new(),
                target: ShareTarget::Team(TeamId::new()),
                permissions: Permission::READ | Permission::SHARE,
            },
            ControlRequest::RevokeAccess {
                node_id: NodeId::new(),
                target: ShareTarget::User(UserId::new()),
            },
        ];

        for req in &requests {
            let encoded = encode_frame(req).unwrap();
            let decoded: ControlRequest = decode_frame(&encoded).unwrap();
            assert_eq!(&decoded, req);

            let mut buf = Vec::new();
            write_frame(&mut buf, req).unwrap();
            let streamed: ControlRequest = read_frame(&mut Cursor::new(buf)).unwrap();
            assert_eq!(&streamed, req);
        }
    }

    #[test]
    fn round_trips_all_control_response_variants() {
        let responses = vec![
            ControlResponse::NodeList {
                nodes: vec![sample_node(NodeKind::Folder), sample_node(NodeKind::File)],
            },
            ControlResponse::NodeInfo {
                node: sample_node(NodeKind::File),
            },
            ControlResponse::NodeCreated {
                node: sample_node(NodeKind::Folder),
            },
            ControlResponse::NodeUpdated {
                node: sample_node(NodeKind::File),
            },
            ControlResponse::NodeDeleted {
                node_id: NodeId::new(),
            },
            ControlResponse::TeamsList {
                teams: vec![TeamSummary {
                    team_id: TeamId::new(),
                    name: "Compositing".to_owned(),
                    member_count: 4,
                }],
            },
            ControlResponse::TeamMembers {
                team_id: TeamId::new(),
                members: vec![TeamMember {
                    user_id: UserId::new(),
                    display_name: "Alex".to_owned(),
                }],
            },
            ControlResponse::NodeAccessList(NodeAccessList {
                node_id: NodeId::new(),
                owner_id: UserId::new(),
                owner_name: "Studio Lead".to_owned(),
                entries: vec![AccessEntry {
                    target: ShareTarget::User(UserId::new()),
                    display_name: "Contractor".to_owned(),
                    permissions: Permission::READ,
                }],
            }),
            ControlResponse::AccessUpdated,
            ControlResponse::Error(ControlError {
                code: ControlErrorCode::PermissionDenied,
                message: "Permission denied for this item".to_owned(),
            }),
        ];

        for resp in &responses {
            let encoded = encode_frame(resp).unwrap();
            let decoded: ControlResponse = decode_frame(&encoded).unwrap();
            assert_eq!(&decoded, resp);
        }
    }

    #[test]
    fn rejects_oversized_frames_on_encode_and_decode() {
        let oversized_name = "a".repeat(MAX_CONTROL_FRAME_BYTES + 64);
        let req = ControlRequest::CreateFolder {
            parent_id: None,
            name: oversized_name,
        };
        assert!(matches!(
            encode_frame(&req),
            Err(CoreError::FrameTooLarge { .. })
        ));

        let mut bad_header = Vec::new();
        let too_big = u32::try_from(MAX_CONTROL_FRAME_BYTES + 1).unwrap();
        bad_header.extend_from_slice(&too_big.to_be_bytes());
        assert!(matches!(
            decode_frame::<ControlRequest>(&bad_header),
            Err(CoreError::FrameTooLarge { .. })
        ));
        assert!(matches!(
            read_frame::<_, ControlRequest>(&mut Cursor::new(bad_header)),
            Err(CoreError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_unknown_protocol_version() {
        let future_envelope = ControlEnvelope {
            version: PROTOCOL_VERSION + 99,
            payload: ControlRequest::ListMyTeams,
        };
        let json = serde_json::to_vec(&future_envelope).unwrap();
        let len_u32 = u32::try_from(json.len()).unwrap();
        let mut frame = Vec::with_capacity(4 + json.len());
        frame.extend_from_slice(&len_u32.to_be_bytes());
        frame.extend_from_slice(&json);

        assert!(matches!(
            decode_frame::<ControlRequest>(&frame),
            Err(CoreError::UnsupportedProtocolVersion { version, expected })
                if version == PROTOCOL_VERSION + 99 && expected == PROTOCOL_VERSION
        ));
    }
}
