// SPDX-License-Identifier: MPL-2.0

//! `russh` server handler enforcing zero-enumeration `ed25519` challenge-response
//! authentication, denying shell/exec requests, and dispatching the `sftp` and
//! `vaultwire-control` subsystems.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use russh::keys::ssh_key;
use russh::server::{Auth, Handler, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::sync::{oneshot, watch};
use vaultwire_core::keys::Ed25519PublicKey;
use vaultwire_core::models::{KeyId, UserId};
use vaultwire_db::{resolve_key_to_active_user_and_key, Connection};

use super::registry::SessionRegistry;
use crate::blobs::BlobStore;
use crate::control::{run_control_subsystem, CONTROL_SUBSYSTEM_NAME};
use crate::sftp::VaultwireSftpHandler;

/// Per-connection SSH server handler.
pub struct VaultwireSshHandler {
    db: Arc<Mutex<Connection>>,
    blobs: BlobStore,
    registry: SessionRegistry,
    session_handle_tx: Option<oneshot::Sender<watch::Receiver<bool>>>,
    session_id: Option<u64>,
    authenticated: Option<(UserId, KeyId)>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl VaultwireSshHandler {
    /// Creates a new handler for an incoming WebSocket-backed SSH stream.
    pub fn new(
        db: Arc<Mutex<Connection>>,
        blobs: BlobStore,
        registry: SessionRegistry,
        session_handle_tx: oneshot::Sender<watch::Receiver<bool>>,
    ) -> Self {
        Self {
            db,
            blobs,
            registry,
            session_handle_tx: Some(session_handle_tx),
            session_id: None,
            authenticated: None,
            channels: HashMap::new(),
        }
    }

    /// Returns the authenticated `(UserId, KeyId)` once public-key auth succeeds.
    #[must_use]
    pub const fn authenticated_identity(&self) -> Option<(UserId, KeyId)> {
        self.authenticated
    }
}

impl Drop for VaultwireSshHandler {
    fn drop(&mut self) {
        if let Some(session_id) = self.session_id.take() {
            self.registry.unregister(session_id);
        }
    }
}

#[async_trait::async_trait]
impl Handler for VaultwireSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Reject {
            proceed_with_methods: None,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _public_key: &ssh_key::PublicKey,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> Result<Auth, Self::Error> {
        let Ok(openssh) = public_key.to_openssh() else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
            });
        };

        let Ok(parsed) = Ed25519PublicKey::parse_openssh(&openssh) else {
            return Ok(Auth::Reject {
                proceed_with_methods: None,
            });
        };

        let resolved = {
            let Ok(guard) = self.db.lock() else {
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                });
            };
            resolve_key_to_active_user_and_key(&guard, &parsed.canonical_openssh())
        };

        match resolved {
            Ok(Some((user, key_uuid))) => {
                let user_id = UserId::from_uuid(user.id);
                let key_id = KeyId::from_uuid(key_uuid);
                self.authenticated = Some((user_id, key_id));

                let (session_id, shutdown_rx) = self.registry.register(user_id, key_id);
                self.session_id = Some(session_id);
                if let Some(tx) = self.session_handle_tx.take() {
                    let _ = tx.send(shutdown_rx);
                }

                Ok(Auth::Accept)
            }
            Ok(None) | Err(_) => Ok(Auth::Reject {
                proceed_with_methods: None,
            }),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if self.authenticated.is_none() {
            return Ok(false);
        }
        self.channels.insert(channel.id(), channel);
        Ok(true)
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        let _ = session.close(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        let _ = session.close(channel);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some((user_id, _)) = self.authenticated else {
            let _ = session.channel_failure(channel_id);
            return Ok(());
        };

        if name != "sftp" && name != CONTROL_SUBSYSTEM_NAME {
            let _ = session.channel_failure(channel_id);
            return Ok(());
        }

        let Some(channel) = self.channels.remove(&channel_id) else {
            let _ = session.channel_failure(channel_id);
            return Ok(());
        };

        let _ = session.channel_success(channel_id);
        let stream = channel.into_stream();

        if name == "sftp" {
            let sftp = VaultwireSftpHandler::new(user_id, self.db.clone(), self.blobs.clone());
            tokio::spawn(async move {
                russh_sftp::server::run(stream, sftp).await;
            });
        } else {
            let db = self.db.clone();
            tokio::spawn(async move {
                run_control_subsystem(stream, user_id, db).await;
            });
        }

        Ok(())
    }
}
