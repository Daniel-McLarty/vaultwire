// SPDX-License-Identifier: MPL-2.0

//! Versioned control-channel request, response, and error types.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::models::{NodeId, Permission, TeamId, UserId};

/// Current wire version for the encrypted Vaultwire control subsystem.
pub const PROTOCOL_VERSION: u16 = 1;

/// Versioned envelope wrapping every control-channel request or response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlEnvelope<T> {
    /// Protocol version number.
    pub version: u16,
    /// Typed request or response payload.
    pub payload: T,
}

impl<T> ControlEnvelope<T> {
    /// Wraps `payload` in an envelope stamped with [`PROTOCOL_VERSION`].
    #[must_use]
    pub const fn new(payload: T) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            payload,
        }
    }

    /// Validates the envelope version and extracts the inner payload.
    pub fn into_payload(self) -> Result<T, CoreError> {
        if self.version != PROTOCOL_VERSION {
            return Err(CoreError::UnsupportedProtocolVersion {
                version: self.version,
                expected: PROTOCOL_VERSION,
            });
        }
        Ok(self.payload)
    }
}

/// Discriminator for virtual filesystem nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    /// A file backed by an immutable UUID blob.
    File,
    /// A virtual folder containing child nodes.
    Folder,
}

/// Metadata summary for a file or folder returned by control queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSummary {
    /// Unique identifier of the node.
    pub node_id: NodeId,
    /// Parent folder identifier, or `None` when surfaced at the view root.
    pub parent_id: Option<NodeId>,
    /// Owner of the node.
    pub owner_id: UserId,
    /// Display name of the file or folder.
    pub name: String,
    /// Whether this node is a file or folder.
    pub kind: NodeKind,
    /// File size in bytes (`0` for folders).
    pub size_bytes: u64,
    /// Effective permissions for the requesting user on this node.
    pub effective_permissions: Permission,
    /// Unix timestamp (seconds) when the node was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) when the node was last updated.
    pub updated_at: i64,
}

/// Principal targeted by a share grant or revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum ShareTarget {
    /// Share directly with an individual user.
    User(UserId),
    /// Share with all members of a team.
    Team(TeamId),
}

/// A single access-control entry on a shared node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEntry {
    /// User or team granted access.
    pub target: ShareTarget,
    /// Human-readable display name of the user or team.
    pub display_name: String,
    /// Granted permission bitflags.
    pub permissions: Permission,
}

/// Full access list for a VFS node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAccessList {
    /// Node whose access list is described.
    pub node_id: NodeId,
    /// Owner user identifier.
    pub owner_id: UserId,
    /// Human-readable display name of the owner.
    pub owner_name: String,
    /// Direct user and team permission grants.
    pub entries: Vec<AccessEntry>,
}

/// Summary of a team the authenticated user belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamSummary {
    /// Unique identifier of the team.
    pub team_id: TeamId,
    /// Team display name.
    pub name: String,
    /// Total number of users in the team.
    pub member_count: u64,
}

/// Member entry returned when inspecting a team.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamMember {
    /// User identifier of the team member.
    pub user_id: UserId,
    /// Human-readable display name of the member.
    pub display_name: String,
}

/// Requests sent by `vaultwire-client` over the encrypted SSH control subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Lists folders and files owned by the user under `parent_id` (or root when `None`).
    ListYourFiles {
        /// Parent folder ID, or `None` for the top level of `Your Files`.
        parent_id: Option<NodeId>,
    },
    /// Lists shared folders and standalone shared files under `parent_id` (or top level when `None`).
    ListSharedWithYou {
        /// Shared folder ID, or `None` for the top level of `Shared With You`.
        parent_id: Option<NodeId>,
    },
    /// Fetches metadata and effective permissions for a single node.
    GetNodeInfo {
        /// Target node identifier.
        node_id: NodeId,
    },
    /// Creates a new virtual folder.
    CreateFolder {
        /// Parent folder ID, or `None` for the user's root.
        parent_id: Option<NodeId>,
        /// Name of the new folder.
        name: String,
    },
    /// Renames an existing file or folder.
    RenameNode {
        /// Target node identifier.
        node_id: NodeId,
        /// New display name.
        new_name: String,
    },
    /// Moves a file or folder to a different parent folder.
    MoveNode {
        /// Target node identifier.
        node_id: NodeId,
        /// Destination parent folder ID, or `None` for the owner's root.
        new_parent_id: Option<NodeId>,
    },
    /// Deletes a file or folder (and its descendants, if a folder).
    DeleteNode {
        /// Target node identifier.
        node_id: NodeId,
    },
    /// Lists all teams the authenticated user belongs to.
    ListMyTeams,
    /// Lists members of a team the authenticated user belongs to.
    ListTeamMembers {
        /// Target team identifier.
        team_id: TeamId,
    },
    /// Retrieves the owner and all direct/team access grants for a node.
    GetNodeAccessList {
        /// Target node identifier.
        node_id: NodeId,
    },
    /// Grants or updates permissions on a node for a user or team.
    GrantAccess {
        /// Target node identifier.
        node_id: NodeId,
        /// User or team receiving access.
        target: ShareTarget,
        /// Permission bitflags to grant.
        permissions: Permission,
    },
    /// Revokes a user's or team's access grant on a node.
    RevokeAccess {
        /// Target node identifier.
        node_id: NodeId,
        /// User or team losing access.
        target: ShareTarget,
    },
}

/// Machine-readable error categories returned by the control subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    /// The session is not authenticated or was revoked.
    Unauthorized,
    /// The user lacks the required permission for the requested operation.
    PermissionDenied,
    /// The requested node, user, or team does not exist (or is hidden).
    NotFound,
    /// A sibling with the same name already exists in the destination folder.
    AlreadyExists,
    /// The request parameters failed validation.
    InvalidInput,
    /// An unexpected server-side error occurred.
    Internal,
}

/// Structured error payload returned in [`ControlResponse::Error`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    /// Machine-readable error category.
    pub code: ControlErrorCode,
    /// Calm, plain-English error description safe to display in the client UI.
    pub message: String,
}

/// Responses sent by `vaultwire-server` over the encrypted SSH control subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    /// List of nodes for `ListYourFiles` or `ListSharedWithYou`.
    NodeList {
        /// Matching node summaries.
        nodes: Vec<NodeSummary>,
    },
    /// Metadata for a single node (`GetNodeInfo`).
    NodeInfo {
        /// Node metadata summary.
        node: NodeSummary,
    },
    /// Confirmation of folder creation (`CreateFolder`).
    NodeCreated {
        /// Newly created folder summary.
        node: NodeSummary,
    },
    /// Confirmation of node rename or move (`RenameNode`, `MoveNode`).
    NodeUpdated {
        /// Updated node summary.
        node: NodeSummary,
    },
    /// Confirmation of node deletion (`DeleteNode`).
    NodeDeleted {
        /// Identifier of the deleted node.
        node_id: NodeId,
    },
    /// List of teams for `ListMyTeams`.
    TeamsList {
        /// Teams the user belongs to.
        teams: Vec<TeamSummary>,
    },
    /// Members of the requested team (`ListTeamMembers`).
    TeamMembers {
        /// Team identifier.
        team_id: TeamId,
        /// Members in the team.
        members: Vec<TeamMember>,
    },
    /// Access list for the requested node (`GetNodeAccessList`).
    NodeAccessList(NodeAccessList),
    /// Confirmation of `GrantAccess` or `RevokeAccess`.
    AccessUpdated,
    /// Structured error response.
    Error(ControlError),
}
