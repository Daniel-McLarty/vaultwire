// SPDX-License-Identifier: MPL-2.0

//! OS keyring storage and first-run `ed25519` device key generation.

use std::sync::Arc;

use anyhow::Context;
use russh::keys::ssh_key::{self, LineEnding};
use russh::keys::{Algorithm, PrivateKey};
use vaultwire_core::keys::Ed25519PublicKey;

const KEYRING_SERVICE: &str = "vaultwire-client";
const KEYRING_ACCOUNT: &str = "device-identity-key";

/// The client's local device identity backed by an `ed25519` keypair in the OS keyring.
#[derive(Clone, Debug)]
pub struct DeviceIdentity {
    private_key: Arc<PrivateKey>,
    public_key_openssh: String,
    fingerprint: String,
}

impl DeviceIdentity {
    /// Builds a [`DeviceIdentity`] from an in-memory [`PrivateKey`].
    pub fn from_private_key(key: PrivateKey) -> anyhow::Result<Self> {
        let public_key_openssh = key
            .public_key()
            .to_openssh()
            .context("format device public key")?;
        let parsed = Ed25519PublicKey::parse_openssh(&public_key_openssh)
            .context("validate generated device public key")?;
        let fingerprint = parsed.fingerprint_sha256();

        Ok(Self {
            private_key: Arc::new(key),
            public_key_openssh: parsed.canonical_openssh(),
            fingerprint,
        })
    }

    /// Generates a fresh random `ed25519` keypair in memory.
    pub fn generate_ephemeral() -> anyhow::Result<Self> {
        let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519)
            .context("generate device keypair")?;
        Self::from_private_key(key)
    }

    /// Returns the shared private key handle for authentication.
    #[must_use]
    pub fn private_key(&self) -> Arc<PrivateKey> {
        Arc::clone(&self.private_key)
    }

    /// Returns the canonical public key string to copy and send to an administrator.
    #[must_use]
    pub fn public_key_openssh(&self) -> &str {
        &self.public_key_openssh
    }

    /// Returns the SHA-256 fingerprint of this device key.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// Attempts to load an existing device identity from the OS keyring.
///
/// Returns `Ok(None)` if no key has been stored yet.
pub fn load_from_keyring() -> anyhow::Result<Option<DeviceIdentity>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
        .context("open OS keyring entry")?;

    match entry.get_password() {
        Ok(pem) => {
            let key = PrivateKey::from_openssh(&pem)
                .context("parse stored device key from OS keyring")?;
            Ok(Some(DeviceIdentity::from_private_key(key)?))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(err) => Err(anyhow::anyhow!("read device key from OS keyring: {err}")),
    }
}

/// Generates a new device keypair and persists the private key in the OS keyring.
pub fn generate_and_save_to_keyring() -> anyhow::Result<DeviceIdentity> {
    let identity = DeviceIdentity::generate_ephemeral()?;
    let pem = identity
        .private_key
        .to_openssh(LineEnding::LF)
        .context("encode device private key")?;

    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
        .context("open OS keyring entry")?;
    entry
        .set_password(&pem)
        .context("save device key to OS keyring")?;

    Ok(identity)
}
