// SPDX-License-Identifier: MPL-2.0

//! SQLite persistence layer for Vaultwire identity, teams, and audit logging.
//!
//! This crate provides connection bootstrap, additive migrations, and typed CRUD
//! operations for users, device keys, and teams backed by a SQLite database.
//!
//! # Schema
//!
//! | Table | Description |
//! |-------|-------------|
//! | `users` | User accounts with `is_active` flag for zero-enumeration disables. |
//! | `user_keys` | Device public keys with `UNIQUE(public_key)` enforcing strict many-to-one. |
//! | `teams` | Team containers. |
//! | `team_members` | Many-to-many mapping of users to teams. |
//! | `audit_log` | Append-only audit trail for user actions. |
//!
//! # Connection bootstrap
//!
//! Call [`Connection::open`] or [`Connection::open_in_memory`] to create a connection
//! with WAL mode, foreign keys enabled, and migrations applied.
//!
//! # Zero enumeration
//!
//! [`resolve_key_to_active_user`] returns `None` for both unknown keys
//! and disabled users, so an outside observer cannot tell whether an unknown key
//! refers to a missing user or a disabled one.

pub mod error;
pub mod identity;
pub mod models;
pub mod schema;
pub mod vfs;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vfs_tests;

pub use error::DbError;
pub use identity::{
    attach_key, create_team, create_user, delete_team, delete_user,
    disable_user, enable_user, grant_team_membership, list_all_teams,
    list_team_members, list_team_members_for_user, list_team_summaries_for_user,
    list_teams_for_user, list_user_keys, list_users, remove_team_membership,
    rename_team, resolve_key_to_active_user,
    resolve_key_to_active_user_and_key, revoke_key, revoke_key_by_id,
    revoke_team_membership, update_team_name, Connection, TeamMemberRecord,
    TeamRecord, UserKeyRecord, UserRecord,
};
pub use models::NodeRecord;
pub use schema::apply_migrations;
pub use vfs::{
    create_file_node, create_folder, delete_node, get_node, get_node_access_list,
    get_node_summary, grant_access, list_all_blob_ids, list_shared_with_you,
    list_your_files, move_node, rename_node, resolve_effective_permissions,
    revoke_access, update_file_blob,
};

