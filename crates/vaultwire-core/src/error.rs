// SPDX-License-Identifier: MPL-2.0

//! Domain error types for `vaultwire-core`.

use thiserror::Error;

/// Errors returned when validating domain primitives or control frames in `vaultwire-core`.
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

    /// A control-channel frame exceeded the maximum allowed byte length.
    #[error("control frame size {size} bytes exceeds maximum of {max} bytes")]
    FrameTooLarge {
        /// Actual or declared frame size in bytes.
        size: usize,
        /// Maximum permitted frame size in bytes.
        max: usize,
    },

    /// A control-channel frame was empty, truncated, or malformed.
    #[error("invalid control frame: {0}")]
    InvalidFrame(String),

    /// A control-channel message specified an unsupported protocol version.
    #[error("unsupported control protocol version {version} (expected {expected})")]
    UnsupportedProtocolVersion {
        /// Version number found on the wire.
        version: u16,
        /// Supported protocol version.
        expected: u16,
    },

    /// Failed to serialize or deserialize a control-channel message.
    #[error("control message codec error: {0}")]
    ProtocolCodec(String),
}
