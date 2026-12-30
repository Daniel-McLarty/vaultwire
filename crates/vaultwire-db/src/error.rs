// SPDX-License-Identifier: MPL-2.0

//! Typed database error types for `vaultwire-db`.

use thiserror::Error;

/// Errors returned by database operations in `vaultwire-db`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DbError {
    /// The requested user was not found.
    #[error("user not found: {0}")]
    UserNotFound(String),

    /// The requested team was not found.
    #[error("team not found: {0}")]
    TeamNotFound(String),

    /// The requested team member was not found.
    #[error("team member not found for team {team_id} and user {user_id}")]
    TeamMemberNotFound {
        /// Team identifier.
        team_id: String,
        /// User identifier.
        user_id: String,
    },

    /// The public key already exists and is attached to a different user,
    /// or the UNIQUE constraint was violated.
    #[error("duplicate public key: {0}")]
    DuplicateKey(String),

    /// A key was not found among the user's attached keys.
    #[error("key not found: {0}")]
    KeyNotFound(String),

    /// The requested VFS node was not found.
    #[error("node not found: {0}")]
    NodeNotFound(String),

    /// The actor lacks the required permission on the target node.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// The target parent folder is invalid (e.g. a file or descendant cycle).
    #[error("invalid parent node: {0}")]
    InvalidParent(String),

    /// A node with the same name already exists in the destination folder.
    #[error("duplicate node name: {0}")]
    DuplicateNodeName(String),

    /// A database row was missing or a query returned unexpected data.
    #[error("database error: {0}")]
    Database(String),

    /// The database schema migrations failed to apply.
    #[error("migration failed: {0}")]
    Migration(String),
}
