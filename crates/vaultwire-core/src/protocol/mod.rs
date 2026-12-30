// SPDX-License-Identifier: MPL-2.0

//! Encrypted SSH control-channel protocol messages and length-prefixed framing.

pub mod framing;
pub mod messages;

pub use framing::{
    MAX_CONTROL_FRAME_BYTES, decode_frame, encode_frame, read_frame, write_frame,
};
pub use messages::{
    AccessEntry, ControlEnvelope, ControlError, ControlErrorCode, ControlRequest,
    ControlResponse, NodeAccessList, NodeKind, NodeSummary, PROTOCOL_VERSION, ShareTarget,
    TeamMember, TeamSummary,
};
