// SPDX-License-Identifier: MPL-2.0

//! Domain error types for `vaultwire-core`.

use thiserror::Error;

/// Errors returned when validating domain primitives in `vaultwire-core`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// A virtual path contained forbidden characters or traversal segments.
    #[error("invalid virtual path: {0}")]
    InvalidVirtualPath(String),

    /// An OpenSSH public key string was malformed or had invalid key material.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    /// A public key used an algorithm other than `ssh-ed25519`.
    #[error("unsupported public key type '{0}': only ssh-ed25519 is supported")]
    UnsupportedKeyType(String),
}
