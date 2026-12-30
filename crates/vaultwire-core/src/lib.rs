// SPDX-License-Identifier: MPL-2.0

//! Core domain types, permissions, virtual path validation, and `ed25519` key
//! primitives for Vaultwire.

pub mod error;
pub mod keys;
pub mod models;
pub mod path;

pub use error::CoreError;
pub use keys::Ed25519PublicKey;
pub use models::{KeyId, NodeId, Permission, TeamId, UserId};
pub use path::VirtualPath;
