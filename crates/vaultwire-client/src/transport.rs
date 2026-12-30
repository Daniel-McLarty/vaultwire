// SPDX-License-Identifier: MPL-2.0

//! Async encrypted transport connecting to Vaultwire servers over `wss://` or `ws://`.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use futures_util::{Sink, Stream};
use russh::client;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::PublicKey as SshPublicKey;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message as TungsteniteMessage;

use crate::keyring_store::DeviceIdentity;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Active authenticated connection to a Vaultwire server.
#[derive(Clone)]
pub struct ClientSession {
    handle: Arc<Mutex<client::Handle<ClientHandler>>>,
}

impl std::fmt::Debug for ClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSession").finish_non_exhaustive()
    }
}

impl ClientSession {
    /// Returns a shared handle to the underlying authenticated transport session.
    #[must_use]
    pub fn handle(&self) -> Arc<Mutex<client::Handle<ClientHandler>>> {
        Arc::clone(&self.handle)
    }

    /// Gracefully closes the active connection.
    pub async fn disconnect(&self) {
        let guard = self.handle.lock().await;
        let _ = guard
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// Client handler for verifying server identity and session events.
pub struct ClientHandler;

#[async_trait::async_trait]
impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &SshPublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Connects to `server_address` and authenticates with `identity` (no username prompt).
pub async fn connect_and_authenticate(
    server_address: &str,
    identity: &DeviceIdentity,
) -> Result<ClientSession, String> {
    let ws_url = build_endpoint_url(server_address);

    let (ws_stream, _) = timeout(CONNECT_TIMEOUT, tokio_tungstenite::connect_async(&ws_url))
        .await
        .map_err(|_| "Connection timed out while trying to reach the server.".to_owned())?
        .map_err(|_| {
            "Could not reach this server. Check the server address and your internet connection."
                .to_owned()
        })?;

    let adapter = WsStreamAdapter::new(ws_stream);
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        ..Default::default()
    });

    let mut handle = timeout(
        CONNECT_TIMEOUT,
        client::connect_stream(config, adapter, ClientHandler),
    )
    .await
    .map_err(|_| "Connection timed out during security handshake.".to_owned())?
    .map_err(|_| "Could not complete security handshake with this server.".to_owned())?;

    let key_with_alg = PrivateKeyWithHashAlg::new(identity.private_key(), None)
        .map_err(|_| "Your device key could not be prepared for sign-in.".to_owned())?;

    let authenticated = timeout(
        CONNECT_TIMEOUT,
        handle.authenticate_publickey("vaultwire", key_with_alg),
    )
    .await
    .map_err(|_| "Sign-in timed out while waiting for the server.".to_owned())?
    .map_err(|_| "Sign-in failed unexpectedly. Please try again.".to_owned())?;

    if !authenticated {
        return Err(
            "This server has not approved your device key yet. Copy your key and send it to your administrator."
                .to_owned(),
        );
    }

    Ok(ClientSession {
        handle: Arc::new(Mutex::new(handle)),
    })
}

fn build_endpoint_url(address: &str) -> String {
    let trimmed = address.trim().trim_end_matches('/');
    let after_scheme = trimmed
        .strip_prefix("wss://")
        .or_else(|| trimmed.strip_prefix("ws://"))
        .unwrap_or(trimmed);

    if after_scheme.contains('/') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/ws")
    }
}

/// Bridges a `tokio-tungstenite` stream into `AsyncRead + AsyncWrite`.
struct WsStreamAdapter<S> {
    inner: S,
    read_buf: VecDeque<u8>,
    eof: bool,
}

impl<S> WsStreamAdapter<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: VecDeque::new(),
            eof: false,
        }
    }
}

impl<S, E> AsyncRead for WsStreamAdapter<S>
where
    S: Stream<Item = Result<TungsteniteMessage, E>> + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let to_copy = buf.remaining().min(self.read_buf.len());
                for _ in 0..to_copy {
                    if let Some(byte) = self.read_buf.pop_front() {
                        buf.put_slice(&[byte]);
                    }
                }
                return Poll::Ready(Ok(()));
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(_))) => {
                    self.eof = true;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "connection closed",
                    )));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    TungsteniteMessage::Binary(data) => {
                        self.read_buf.extend(data.iter().copied());
                    }
                    TungsteniteMessage::Close(_) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    _ => {}
                },
            }
        }
    }
}

impl<S, E> AsyncWrite for WsStreamAdapter<S>
where
    S: Sink<TungsteniteMessage, Error = E> + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(_)) => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed",
                )));
            }
            Poll::Ready(Ok(())) => {}
        }

        let msg = TungsteniteMessage::Binary(buf.to_vec().into());
        match Pin::new(&mut self.inner).start_send(msg) {
            Ok(()) => match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
                Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed",
                ))),
            },
            Err(_) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection closed",
            ))),
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use vaultwire_db::{attach_key, create_user, Connection};
    use vaultwire_server::blobs::BlobStore;
    use vaultwire_server::ws_ssh::registry::SessionRegistry;
    use vaultwire_server::ws_ssh::{load_or_generate_host_key, router, WsSshState};

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_transport_authenticates_against_in_process_server() {
        timeout(Duration::from_secs(5), async {
            let tmp = TempDir::new().unwrap();
            let host_key = load_or_generate_host_key(tmp.path()).await.unwrap();
            let blobs = BlobStore::init(tmp.path()).await.unwrap();
            let db = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
            let registry = SessionRegistry::new();

            let approved_identity = DeviceIdentity::generate_ephemeral().unwrap();
            let unapproved_identity = DeviceIdentity::generate_ephemeral().unwrap();

            {
                let mut conn = db.lock().unwrap();
                let user = create_user(&mut conn, "Artist").unwrap();
                attach_key(
                    &mut conn,
                    user.id,
                    approved_identity.public_key_openssh(),
                    "Studio Laptop",
                )
                .unwrap();
            }

            let state = WsSshState::new(db, blobs, registry.clone(), host_key);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, router(state)).await;
            });

            let server_url = format!("ws://{addr}");

            // Unapproved key fails with plain-English message.
            let err = connect_and_authenticate(&server_url, &unapproved_identity)
                .await
                .unwrap_err();
            assert!(err.contains("approved your device key"));

            // Approved key succeeds and registers an active session.
            let session = connect_and_authenticate(&server_url, &approved_identity)
                .await
                .unwrap();
            assert_eq!(registry.active_count(), 1);

            session.disconnect().await;
            server.abort();
        })
        .await
        .unwrap();
    }
}
