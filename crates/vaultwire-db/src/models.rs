// SPDX-License-Identifier: MPL-2.0

//! Database model structs for users, keys, teams, and audit entries.

use uuid::Uuid;
use vaultwire_core::protocol::NodeKind;

/// A persisted user record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    /// UUID identifier.
    pub id: Uuid,
    /// Display name of the user.
    pub name: String,
    /// Whether the user is currently active.
    pub is_active: bool,
    /// Unix timestamp (seconds) when the record was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) when the record was last updated.
    pub updated_at: i64,
}

/// A persisted device public key record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserKeyRecord {
    /// UUID identifier for the key record.
    pub id: Uuid,
    /// The user this key belongs to.
    pub user_id: Uuid,
    /// The OpenSSH public key string.
    pub public_key: String,
    /// Human-readable device label.
    pub label: String,
    /// Unix timestamp (seconds) when the key was attached.
    pub created_at: i64,
}

/// A persisted team record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamRecord {
    /// UUID identifier.
    pub id: Uuid,
    /// Display name of the team.
    pub name: String,
    /// Unix timestamp (seconds) when the team was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) when the team was last updated.
    pub updated_at: i64,
}

/// A persisted team membership record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamMemberRecord {
    /// Team identifier.
    pub team_id: Uuid,
    /// User identifier.
    pub user_id: Uuid,
}

/// A persisted audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// UUID identifier for the audit entry.
    pub id: Uuid,
    /// User who performed the action (nullable for system actions).
    pub user_id: Option<Uuid>,
    /// Machine-readable action name.
    pub action: String,
    /// Optional human-readable detail.
    pub detail: Option<String>,
    /// Unix timestamp (seconds) when the action was logged.
    pub created_at: i64,
}

/// A persisted virtual filesystem node (file or folder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRecord {
    /// UUID identifier of the node.
    pub node_id: Uuid,
    /// Optional parent folder UUID (`None` for root items).
    pub parent_id: Option<Uuid>,
    /// Owner user UUID.
    pub owner_id: Uuid,
    /// Display name of the file or folder.
    pub name: String,
    /// Whether this node is a file or folder.
    pub kind: NodeKind,
    /// Optional backing UUID blob identifier (files only).
    pub blob_id: Option<Uuid>,
    /// File size in bytes (`0` for folders).
    pub size_bytes: u64,
    /// Unix timestamp (seconds) when the node was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) when the node was last updated.
    pub updated_at: i64,
}
