// SPDX-License-Identifier: MPL-2.0

//! Integration tests for SSH-over-WebSocket transport, zero-enumeration
//! challenge-response auth, shell/exec denial, and `SessionRegistry::disconnect_key`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::{self, PublicKey as SshPublicKey};
use russh::keys::{Algorithm, PrivateKey};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message as TungsteniteMessage;
use vaultwire_core::models::KeyId;
use vaultwire_db::{attach_key, create_user, disable_user, Connection};

use super::bridge::{WsFrame, WsFrameKind, WsStreamAdapter};
use super::registry::SessionRegistry;
use super::{load_or_generate_host_key, router, WsSshState};
use crate::blobs::BlobStore;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

impl WsFrame for TungsteniteMessage {
    fn binary(data: Vec<u8>) -> Self {
        TungsteniteMessage::Binary(data.into())
    }

    fn into_kind(self) -> WsFrameKind {
        match self {
            TungsteniteMessage::Binary(bytes) => WsFrameKind::Binary(bytes.to_vec()),
            TungsteniteMessage::Close(_) => WsFrameKind::Close,
            _ => WsFrameKind::Ignore,
        }
    }
}

struct TestClientHandler;

#[async_trait::async_trait]
impl client::Handler for TestClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &SshPublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn spawn_test_server() -> (
    SocketAddr,
    Arc<Mutex<Connection>>,
    SessionRegistry,
    TempDir,
    tokio::task::JoinHandle<()>,
) {
    let tmp = TempDir::new().unwrap();
    let host_key = load_or_generate_host_key(tmp.path()).await.unwrap();
    let host_key_2 = load_or_generate_host_key(tmp.path()).await.unwrap();
    assert_eq!(host_key.public_key(), host_key_2.public_key());

    let blobs = BlobStore::init(tmp.path()).await.unwrap();
    let db = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
    let registry = SessionRegistry::new();
    let state = WsSshState::new(db.clone(), blobs, registry.clone(), host_key);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });

    (addr, db, registry, tmp, handle)
}

async fn connect_ws_ssh(addr: SocketAddr) -> client::Handle<TestClientHandler> {
    let url = format!("ws://{addr}/ws");
    let (ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let adapter = WsStreamAdapter::new(ws_stream);
    let config = Arc::new(client::Config::default());
    client::connect_stream(config, adapter, TestClientHandler)
        .await
        .unwrap()
}

fn gen_ed25519_key() -> PrivateKey {
    PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_keypair_completes_ssh_over_ws_handshake_and_authenticates() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, registry, _tmp, server) = spawn_test_server().await;

        let key = gen_ed25519_key();
        let pub_openssh = key.public_key().to_openssh().unwrap();

        {
            let mut conn = db.lock().unwrap();
            let user = create_user(&mut conn, "Alice").unwrap();
            attach_key(&mut conn, user.id, &pub_openssh, "Laptop").unwrap();
        }

        let mut session = connect_ws_ssh(addr).await;
        let auth = session
            .authenticate_publickey(
                "vaultwire",
                PrivateKeyWithHashAlg::new(Arc::new(key), None).unwrap(),
            )
            .await
            .unwrap();
        assert!(auth);
        assert_eq!(registry.active_count(), 1);

        drop(session);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(registry.active_count(), 0);
        server.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_key_disabled_user_and_password_are_rejected_identically() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, registry, _tmp, server) = spawn_test_server().await;

        let unknown_key = gen_ed25519_key();
        let disabled_key = gen_ed25519_key();
        let disabled_pub = disabled_key.public_key().to_openssh().unwrap();

        {
            let mut conn = db.lock().unwrap();
            let disabled_user = create_user(&mut conn, "DisabledUser").unwrap();
            attach_key(&mut conn, disabled_user.id, &disabled_pub, "OldDevice").unwrap();
            disable_user(&mut conn, disabled_user.id).unwrap();
        }

        // 1. Unknown key
        let mut s1 = connect_ws_ssh(addr).await;
        let r1 = s1
            .authenticate_publickey(
                "vaultwire",
                PrivateKeyWithHashAlg::new(Arc::new(unknown_key), None).unwrap(),
            )
            .await
            .unwrap();
        assert!(!r1);

        // 2. Disabled user key
        let mut s2 = connect_ws_ssh(addr).await;
        let r2 = s2
            .authenticate_publickey(
                "vaultwire",
                PrivateKeyWithHashAlg::new(Arc::new(disabled_key), None).unwrap(),
            )
            .await
            .unwrap();
        assert!(!r2);

        // 3. Password attempt
        let mut s3 = connect_ws_ssh(addr).await;
        let r3 = s3.authenticate_password("vaultwire", "secret").await.unwrap();
        assert!(!r3);

        assert_eq!(registry.active_count(), 0);
        server.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_and_exec_channel_requests_are_denied() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, _registry, _tmp, server) = spawn_test_server().await;

        let key = gen_ed25519_key();
        let pub_openssh = key.public_key().to_openssh().unwrap();
        {
            let mut conn = db.lock().unwrap();
            let user = create_user(&mut conn, "Bob").unwrap();
            attach_key(&mut conn, user.id, &pub_openssh, "Workstation").unwrap();
        }

        let mut session = connect_ws_ssh(addr).await;
        let auth = session
            .authenticate_publickey(
                "vaultwire",
                PrivateKeyWithHashAlg::new(Arc::new(key), None).unwrap(),
            )
            .await
            .unwrap();
        assert!(auth);

        let mut ch_shell = session.channel_open_session().await.unwrap();
        let _ = ch_shell.request_shell(true).await;
        let shell_msg = ch_shell.wait().await;
        assert!(
            matches!(
                shell_msg,
                Some(russh::ChannelMsg::Failure) | Some(russh::ChannelMsg::Close) | None
            ),
            "expected shell denial, got {shell_msg:?}"
        );

        let mut ch_exec = session.channel_open_session().await.unwrap();
        let _ = ch_exec.exec(true, "whoami").await;
        let exec_msg = ch_exec.wait().await;
        assert!(
            matches!(
                exec_msg,
                Some(russh::ChannelMsg::Failure) | Some(russh::ChannelMsg::Close) | None
            ),
            "expected exec denial, got {exec_msg:?}"
        );

        server.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_key_drops_active_connection_immediately() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, registry, _tmp, server) = spawn_test_server().await;

        let key = gen_ed25519_key();
        let pub_openssh = key.public_key().to_openssh().unwrap();
        let key_id = {
            let mut conn = db.lock().unwrap();
            let user = create_user(&mut conn, "Carol").unwrap();
            let rec = attach_key(&mut conn, user.id, &pub_openssh, "Studio").unwrap();
            KeyId::from_uuid(rec.id)
        };

        let mut session = connect_ws_ssh(addr).await;
        let auth = session
            .authenticate_publickey(
                "vaultwire",
                PrivateKeyWithHashAlg::new(Arc::new(key), None).unwrap(),
            )
            .await
            .unwrap();
        assert!(auth);
        assert_eq!(registry.active_count(), 1);

        let dropped = registry.disconnect_key(key_id);
        assert_eq!(dropped, 1);
        assert_eq!(registry.active_count(), 0);

        // Give the server task a moment to close the underlying WebSocket,
        // then verify the client session is closed / cannot open channels.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let res = session.channel_open_session().await;
        assert!(res.is_err(), "expected dropped session to fail channel open");

        server.abort();
    })
    .await
    .expect("test timed out");
}
