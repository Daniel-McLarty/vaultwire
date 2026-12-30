// SPDX-License-Identifier: MPL-2.0

//! Core domain types, permissions, virtual path validation, `ed25519` key
//! primitives, and the encrypted control-channel protocol for Vaultwire.

pub mod error;
pub mod keys;
pub mod models;
pub mod path;
pub mod protocol;

pub use error::CoreError;
pub use keys::Ed25519PublicKey;
pub use models::{KeyId, NodeId, Permission, TeamId, UserId};
pub use path::VirtualPath;
pub use protocol::{
    AccessEntry, ControlEnvelope, ControlError, ControlErrorCode, ControlRequest,
    ControlResponse, MAX_CONTROL_FRAME_BYTES, NodeAccessList, NodeKind, NodeSummary,
    PROTOCOL_VERSION, ShareTarget, TeamMember, TeamSummary, decode_frame, encode_frame,
    read_frame, write_frame,
};
