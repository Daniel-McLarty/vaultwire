// SPDX-License-Identifier: MPL-2.0

//! OpenSSH `ssh-ed25519` public key parsing, canonicalization, and SHA-256 fingerprinting.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::CoreError;

const KEY_TYPE_ED25519: &str = "ssh-ed25519";
const ED25519_WIRE_LEN: usize = 4 + 11 + 4 + 32;

/// A validated OpenSSH `ssh-ed25519` public key.
///
/// Stores the raw 32-byte Ed25519 public key and canonicalizes away any
/// trailing OpenSSH comment so identical keys always produce identical
/// canonical strings and SHA-256 fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey {
    raw: [u8; 32],
}

impl Ed25519PublicKey {
    /// Parses an OpenSSH `ssh-ed25519` public key line (with or without a trailing comment).
    pub fn parse_openssh(input: &str) -> Result<Self, CoreError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidPublicKey("empty key string".to_owned()));
        }

        let mut parts = trimmed.split_whitespace();
        let key_type = parts
            .next()
            .ok_or_else(|| CoreError::InvalidPublicKey("missing key type".to_owned()))?;

        if key_type != KEY_TYPE_ED25519 {
            return Err(CoreError::UnsupportedKeyType(key_type.to_owned()));
        }

        let key_b64 = parts
            .next()
            .ok_or_else(|| CoreError::InvalidPublicKey("missing base64 key payload".to_owned()))?;

        let wire = STANDARD
            .decode(key_b64)
            .map_err(|e| CoreError::InvalidPublicKey(format!("invalid base64 payload: {e}")))?;

        if wire.len() != ED25519_WIRE_LEN {
            return Err(CoreError::InvalidPublicKey(format!(
                "unexpected ssh-ed25519 wire length: expected {ED25519_WIRE_LEN}, got {}",
                wire.len()
            )));
        }

        let type_len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        if type_len != KEY_TYPE_ED25519.len() || &wire[4..15] != KEY_TYPE_ED25519.as_bytes() {
            return Err(CoreError::InvalidPublicKey(
                "wire header does not match ssh-ed25519".to_owned(),
            ));
        }

        let pubkey_len = u32::from_be_bytes([wire[15], wire[16], wire[17], wire[18]]) as usize;
        if pubkey_len != 32 {
            return Err(CoreError::InvalidPublicKey(format!(
                "unexpected ed25519 key length: expected 32, got {pubkey_len}"
            )));
        }

        let mut raw = [0u8; 32];
        raw.copy_from_slice(&wire[19..51]);
        Ok(Self { raw })
    }

    /// Constructs an `Ed25519PublicKey` directly from raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(raw: [u8; 32]) -> Self {
        Self { raw }
    }

    /// Returns the raw 32-byte Ed25519 public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.raw
    }

    /// Encodes the OpenSSH wire-format blob (`ssh-ed25519` + 32-byte key).
    #[must_use]
    pub fn to_openssh_wire(&self) -> [u8; ED25519_WIRE_LEN] {
        let mut wire = [0u8; ED25519_WIRE_LEN];
        wire[0..4].copy_from_slice(&(11u32).to_be_bytes());
        wire[4..15].copy_from_slice(KEY_TYPE_ED25519.as_bytes());
        wire[15..19].copy_from_slice(&(32u32).to_be_bytes());
        wire[19..51].copy_from_slice(&self.raw);
        wire
    }

    /// Returns the canonical OpenSSH public key string (`ssh-ed25519 <base64>`),
    /// stripping any comment.
    #[must_use]
    pub fn canonical_openssh(&self) -> String {
        let encoded = STANDARD.encode(self.to_openssh_wire());
        format!("{KEY_TYPE_ED25519} {encoded}")
    }

    /// Returns the OpenSSH-compatible `SHA256:<base64>` fingerprint of the key.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> String {
        let digest = Sha256::digest(self.to_openssh_wire());
        format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
    }
}

impl fmt::Display for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical_openssh())
    }
}

impl FromStr for Ed25519PublicKey {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_openssh(s)
    }
}

impl Serialize for Ed25519PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical_openssh())
    }
}

impl<'de> Deserialize<'de> for Ed25519PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse_openssh(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::Ed25519PublicKey;
    use crate::error::CoreError;

    // Deterministic test key (32 bytes: 0x01..=0x20) encoded as OpenSSH wire format.
    const SAMPLE_KEY_BASE64: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";

    #[test]
    fn parses_and_fingerprints_identically_regardless_of_comment() {
        let without_comment = format!("ssh-ed25519 {SAMPLE_KEY_BASE64}");
        let with_comment = format!("  ssh-ed25519 {SAMPLE_KEY_BASE64} alice@laptop  ");
        let with_multi_word_comment =
            format!("ssh-ed25519 {SAMPLE_KEY_BASE64} studio workstation 2026");

        let k1 = Ed25519PublicKey::parse_openssh(&without_comment).unwrap();
        let k2 = Ed25519PublicKey::parse_openssh(&with_comment).unwrap();
        let k3 = Ed25519PublicKey::parse_openssh(&with_multi_word_comment).unwrap();

        assert_eq!(k1, k2);
        assert_eq!(k2, k3);
        assert_eq!(k1.canonical_openssh(), without_comment);
        assert_eq!(k2.canonical_openssh(), without_comment);
        assert_eq!(k1.fingerprint_sha256(), k2.fingerprint_sha256());
        assert_eq!(k2.fingerprint_sha256(), k3.fingerprint_sha256());
        assert!(k1.fingerprint_sha256().starts_with("SHA256:"));
    }

    #[test]
    fn rejects_non_ed25519_and_malformed_keys() {
        assert!(matches!(
            Ed25519PublicKey::parse_openssh("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ=="),
            Err(CoreError::UnsupportedKeyType(t)) if t == "ssh-rsa"
        ));
        assert!(matches!(
            Ed25519PublicKey::parse_openssh("ecdsa-sha2-nistp256 AAAA"),
            Err(CoreError::UnsupportedKeyType(t)) if t == "ecdsa-sha2-nistp256"
        ));
        assert!(matches!(
            Ed25519PublicKey::parse_openssh("ssh-dss AAAA"),
            Err(CoreError::UnsupportedKeyType(t)) if t == "ssh-dss"
        ));

        for garbage in [
            "",
            "   ",
            "ssh-ed25519",
            "ssh-ed25519 !!!not-base64!!!",
            "ssh-ed25519 AAAA",
            "not-even-a-key",
        ] {
            assert!(
                Ed25519PublicKey::parse_openssh(garbage).is_err(),
                "expected '{garbage}' to fail"
            );
        }
    }
}
