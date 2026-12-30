// SPDX-License-Identifier: MPL-2.0

//! Domain models for Vaultwire identifiers and permissions.

pub mod ids;
pub mod permissions;

pub use ids::{KeyId, NodeId, TeamId, UserId};
pub use permissions::Permission;
