// SPDX-License-Identifier: MPL-2.0

//! SSH-over-WebSocket transport listener, host-key persistence, and connection lifecycle.

pub mod auth;
pub mod bridge;
pub mod registry;

#[cfg(test)]
mod subsystem_tests;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use russh::keys::ssh_key::{self, LineEnding};
use russh::keys::{Algorithm, PrivateKey};
use russh::{MethodSet, Preferred};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use vaultwire_db::Connection;

use self::auth::VaultwireSshHandler;
use self::bridge::WsStreamAdapter;
use self::registry::SessionRegistry;
use crate::blobs::BlobStore;

/// Default WebSocket-to-SSH listen address (`VAULTWIRE_WS_BIND`).
pub const DEFAULT_WS_BIND: &str = "0.0.0.0:4722";

/// Shared state for the SSH-over-WebSocket axum router.
#[derive(Clone)]
pub struct WsSshState {
    db: Arc<Mutex<Connection>>,
    blobs: BlobStore,
    registry: SessionRegistry,
    ssh_config: Arc<russh::server::Config>,
}

impl WsSshState {
    /// Builds a new [`WsSshState`] with the given SQLite connection, blob store,
    /// session registry, and server `ed25519` host key.
    #[must_use]
    pub fn new(
        db: Arc<Mutex<Connection>>,
        blobs: BlobStore,
        registry: SessionRegistry,
        host_key: PrivateKey,
    ) -> Self {
        let config = russh::server::Config {
            inactivity_timeout: Some(Duration::from_secs(3600)),
            auth_rejection_time: Duration::from_millis(250),
            auth_rejection_time_initial: Some(Duration::from_millis(250)),
            methods: MethodSet::PUBLICKEY,
            keys: vec![host_key],
            preferred: Preferred::default(),
            ..Default::default()
        };

        Self {
            db,
            blobs,
            registry,
            ssh_config: Arc::new(config),
        }
    }

    /// Returns a reference to the live [`SessionRegistry`].
    #[must_use]
    pub fn registry(&self) -> &SessionRegistry {
        &self.registry
    }
}

/// Loads the server's `ed25519` host key from `<data_dir>/host_key`,
/// or generates and persists a new one on first startup.
pub async fn load_or_generate_host_key(data_dir: &Path) -> anyhow::Result<PrivateKey> {
    tokio::fs::create_dir_all(data_dir)
        .await
        .with_context(|| format!("create data_dir {}", data_dir.display()))?;

    let key_path = data_dir.join("host_key");
    if key_path.exists() {
        let pem = tokio::fs::read_to_string(&key_path)
            .await
            .with_context(|| format!("read host key {}", key_path.display()))?;
        let key = PrivateKey::from_openssh(&pem)
            .with_context(|| format!("parse OpenSSH host key {}", key_path.display()))?;
        return Ok(key);
    }

    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519)
        .context("generate ed25519 host key")?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .context("serialize ed25519 host key to OpenSSH PEM")?;

    tokio::fs::write(&key_path, pem.as_bytes())
        .await
        .with_context(|| format!("write host key {}", key_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        tokio::fs::set_permissions(&key_path, perms)
            .await
            .with_context(|| format!("chmod 0600 {}", key_path.display()))?;
    }

    Ok(key)
}

/// Builds the axum [`Router`] exposing the `/ws` WebSocket upgrade endpoint.
pub fn router(state: WsSshState) -> Router {
    Router::new()
        .route("/ws", get(ws_upgrade_handler))
        .with_state(state)
}

/// Starts the SSH-over-WebSocket server on `bind_addr`.
pub async fn serve(bind_addr: SocketAddr, state: WsSshState) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind SSH-over-WS listener on {bind_addr}"))?;
    axum::serve(listener, router(state))
        .await
        .context("SSH-over-WS server exited with error")
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(state): State<WsSshState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_connection(socket, state))
}

async fn handle_ws_connection(socket: WebSocket, state: WsSshState) {
    let adapter = WsStreamAdapter::new(socket);
    let (auth_tx, auth_rx) = oneshot::channel();
    let handler = VaultwireSshHandler::new(
        state.db.clone(),
        state.blobs.clone(),
        state.registry.clone(),
        auth_tx,
    );

    let Ok(running) = russh::server::run_stream(state.ssh_config.clone(), adapter, handler).await
    else {
        return;
    };
    let handle = running.handle();

    tokio::select! {
        _ = running => {}
        () = wait_for_disconnect(auth_rx) => {
            let _ = handle
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "access revoked".to_owned(),
                    "en".to_owned(),
                )
                .await;
        }
    }
}

async fn wait_for_disconnect(auth_rx: oneshot::Receiver<watch::Receiver<bool>>) {
    if let Ok(mut rx) = auth_rx.await {
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    } else {
        std::future::pending::<()>().await;
    }
}
