// SPDX-License-Identifier: MPL-2.0

//! End-to-end Rust client-to-server integration tests over `ws://` for the
//! `sftp` data subsystem and `vaultwire-control` encrypted control subsystem.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::{self, PublicKey as SshPublicKey};
use russh::keys::{Algorithm, PrivateKey};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message as TungsteniteMessage;
use vaultwire_core::models::{Permission, UserId};
use vaultwire_core::protocol::{
    ControlErrorCode, ControlRequest, ControlResponse, NodeKind, ShareTarget,
};
use vaultwire_db::{attach_key, create_user, Connection};

use super::bridge::WsStreamAdapter;
use super::registry::SessionRegistry;
use super::{load_or_generate_host_key, router, WsSshState};
use crate::blobs::BlobStore;
use crate::control::{read_async_frame, write_async_frame, CONTROL_SUBSYSTEM_NAME};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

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

async fn spawn_server() -> (
    SocketAddr,
    Arc<Mutex<Connection>>,
    TempDir,
    tokio::task::JoinHandle<()>,
) {
    let tmp = TempDir::new().unwrap();
    let blobs = BlobStore::init(tmp.path()).await.unwrap();
    let host_key = load_or_generate_host_key(tmp.path()).await.unwrap();
    let db = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
    let state = WsSshState::new(db.clone(), blobs, SessionRegistry::new(), host_key);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    (addr, db, tmp, handle)
}

fn gen_key() -> PrivateKey {
    PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap()
}

async fn connect_authenticated(
    addr: SocketAddr,
    key: PrivateKey,
) -> client::Handle<TestClientHandler> {
    let url = format!("ws://{addr}/ws");
    let (ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let adapter: WsStreamAdapter<_, TungsteniteMessage> = WsStreamAdapter::new(ws_stream);
    let mut session =
        client::connect_stream(Arc::new(client::Config::default()), adapter, TestClientHandler)
            .await
            .unwrap();
    let ok = session
        .authenticate_publickey(
            "vaultwire",
            PrivateKeyWithHashAlg::new(Arc::new(key), None).unwrap(),
        )
        .await
        .unwrap();
    assert!(ok);
    session
}

async fn open_control_stream(
    session: &client::Handle<TestClientHandler>,
) -> russh::ChannelStream<client::Msg> {
    let ch = session.channel_open_session().await.unwrap();
    ch.request_subsystem(true, CONTROL_SUBSYSTEM_NAME)
        .await
        .unwrap();
    ch.into_stream()
}

async fn control_call(
    stream: &mut russh::ChannelStream<client::Msg>,
    req: &ControlRequest,
) -> ControlResponse {
    write_async_frame(stream, req).await.unwrap();
    read_async_frame(stream).await.unwrap()
}

async fn open_sftp(session: &client::Handle<TestClientHandler>) -> SftpSession {
    let ch = session.channel_open_session().await.unwrap();
    ch.request_subsystem(true, "sftp").await.unwrap();
    SftpSession::new(ch.into_stream()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_upload_and_download_byte_for_byte_integrity() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, _tmp, server) = spawn_server().await;
        let key = gen_key();
        {
            let mut conn = db.lock().unwrap();
            let u = create_user(&mut conn, "Alice").unwrap();
            attach_key(&mut conn, u.id, &key.public_key().to_openssh().unwrap(), "PC").unwrap();
        }

        let session = connect_authenticated(addr, key).await;
        let mut ctrl = open_control_stream(&session).await;

        let folder = match control_call(
            &mut ctrl,
            &ControlRequest::CreateFolder {
                parent_id: None,
                name: "Renders".to_owned(),
            },
        )
        .await
        {
            ControlResponse::NodeCreated { node } => node,
            other => panic!("unexpected response: {other:?}"),
        };

        let sftp = open_sftp(&session).await;
        let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
        let upload_path = format!("upload/{}/scene.bin", folder.node_id);

        let mut remote_w = sftp
            .open_with_flags(
                &upload_path,
                OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::TRUNCATE,
            )
            .await
            .unwrap();
        remote_w.write_all(&payload).await.unwrap();
        remote_w.shutdown().await.unwrap();

        // Look up created file's NodeId via control channel.
        let files = match control_call(
            &mut ctrl,
            &ControlRequest::ListYourFiles {
                parent_id: Some(folder.node_id),
            },
        )
        .await
        {
            ControlResponse::NodeList { nodes } => nodes,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "scene.bin");
        assert_eq!(files[0].kind, NodeKind::File);
        assert_eq!(files[0].size_bytes, payload.len() as u64);

        // Download by NodeId and verify byte-for-byte integrity.
        let node_path = files[0].node_id.to_string();
        let meta = sftp.metadata(&node_path).await.unwrap();
        assert_eq!(meta.size, Some(payload.len() as u64));

        let mut remote_r = sftp.open(&node_path).await.unwrap();
        let mut downloaded = Vec::new();
        remote_r.read_to_end(&mut downloaded).await.unwrap();
        assert_eq!(downloaded, payload);

        server.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permission_denials_on_unauthorized_nodes() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, _tmp, server) = spawn_server().await;
        let key_a = gen_key();
        let key_b = gen_key();
        {
            let mut conn = db.lock().unwrap();
            let a = create_user(&mut conn, "Alice").unwrap();
            let b = create_user(&mut conn, "Bob").unwrap();
            attach_key(&mut conn, a.id, &key_a.public_key().to_openssh().unwrap(), "A").unwrap();
            attach_key(&mut conn, b.id, &key_b.public_key().to_openssh().unwrap(), "B").unwrap();
        }

        let sess_a = connect_authenticated(addr, key_a).await;
        let sftp_a = open_sftp(&sess_a).await;
        let mut w = sftp_a
            .open_with_flags("upload/root/private.txt", OpenFlags::CREATE | OpenFlags::WRITE)
            .await
            .unwrap();
        w.write_all(b"top secret").await.unwrap();
        w.shutdown().await.unwrap();

        let mut ctrl_a = open_control_stream(&sess_a).await;
        let private_id = match control_call(
            &mut ctrl_a,
            &ControlRequest::ListYourFiles { parent_id: None },
        )
        .await
        {
            ControlResponse::NodeList { nodes } => nodes[0].node_id,
            other => panic!("unexpected: {other:?}"),
        };

        // Bob has no permissions on Alice's file.
        let sess_b = connect_authenticated(addr, key_b).await;
        let mut ctrl_b = open_control_stream(&sess_b).await;
        let info = control_call(&mut ctrl_b, &ControlRequest::GetNodeInfo { node_id: private_id }).await;
        assert!(matches!(
            info,
            ControlResponse::Error(ref e) if e.code == ControlErrorCode::PermissionDenied
        ));

        let rename = control_call(
            &mut ctrl_b,
            &ControlRequest::RenameNode {
                node_id: private_id,
                new_name: "hacked.txt".to_owned(),
            },
        )
        .await;
        assert!(matches!(
            rename,
            ControlResponse::Error(ref e) if e.code == ControlErrorCode::PermissionDenied
        ));

        let sftp_b = open_sftp(&sess_b).await;
        assert!(sftp_b.metadata(private_id.to_string()).await.is_err());
        assert!(sftp_b.open(private_id.to_string()).await.is_err());

        server.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn your_files_and_shared_with_you_standalone_file_roundtrip() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, _tmp, server) = spawn_server().await;
        let key_a = gen_key();
        let key_b = gen_key();
        let bob_id = {
            let mut conn = db.lock().unwrap();
            let a = create_user(&mut conn, "Alice").unwrap();
            let b = create_user(&mut conn, "Bob").unwrap();
            attach_key(&mut conn, a.id, &key_a.public_key().to_openssh().unwrap(), "A").unwrap();
            attach_key(&mut conn, b.id, &key_b.public_key().to_openssh().unwrap(), "B").unwrap();
            UserId::from_uuid(b.id)
        };

        let sess_a = connect_authenticated(addr, key_a).await;
        let mut ctrl_a = open_control_stream(&sess_a).await;

        let secret_dir = match control_call(
            &mut ctrl_a,
            &ControlRequest::CreateFolder {
                parent_id: None,
                name: "UnsharedParent".to_owned(),
            },
        )
        .await
        {
            ControlResponse::NodeCreated { node } => node,
            other => panic!("unexpected: {other:?}"),
        };

        let sftp_a = open_sftp(&sess_a).await;
        let mut w = sftp_a
            .open_with_flags(
                format!("upload/{}/standalone.txt", secret_dir.node_id),
                OpenFlags::CREATE | OpenFlags::WRITE,
            )
            .await
            .unwrap();
        w.write_all(b"shared standalone").await.unwrap();
        w.shutdown().await.unwrap();

        let file_id = match control_call(
            &mut ctrl_a,
            &ControlRequest::ListYourFiles {
                parent_id: Some(secret_dir.node_id),
            },
        )
        .await
        {
            ControlResponse::NodeList { nodes } => nodes[0].node_id,
            other => panic!("unexpected: {other:?}"),
        };

        let granted = control_call(
            &mut ctrl_a,
            &ControlRequest::GrantAccess {
                node_id: file_id,
                target: ShareTarget::User(bob_id),
                permissions: Permission::READ,
            },
        )
        .await;
        assert_eq!(granted, ControlResponse::AccessUpdated);

        // Bob's Shared With You top level surfaces standalone.txt with parent_id = None.
        let sess_b = connect_authenticated(addr, key_b).await;
        let mut ctrl_b = open_control_stream(&sess_b).await;
        let shared = match control_call(
            &mut ctrl_b,
            &ControlRequest::ListSharedWithYou { parent_id: None },
        )
        .await
        {
            ControlResponse::NodeList { nodes } => nodes,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].node_id, file_id);
        assert_eq!(shared[0].name, "standalone.txt");
        assert_eq!(shared[0].parent_id, None);

        server.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_grant_and_revoke_between_two_connected_users() {
    timeout(TEST_TIMEOUT, async {
        let (addr, db, _tmp, server) = spawn_server().await;
        let key_a = gen_key();
        let key_b = gen_key();
        let bob_id = {
            let mut conn = db.lock().unwrap();
            let a = create_user(&mut conn, "Alice").unwrap();
            let b = create_user(&mut conn, "Bob").unwrap();
            attach_key(&mut conn, a.id, &key_a.public_key().to_openssh().unwrap(), "A").unwrap();
            attach_key(&mut conn, b.id, &key_b.public_key().to_openssh().unwrap(), "B").unwrap();
            UserId::from_uuid(b.id)
        };

        let sess_a = connect_authenticated(addr, key_a).await;
        let sess_b = connect_authenticated(addr, key_b).await;

        let sftp_a = open_sftp(&sess_a).await;
        let mut w = sftp_a
            .open_with_flags("upload/root/live.bin", OpenFlags::CREATE | OpenFlags::WRITE)
            .await
            .unwrap();
        w.write_all(b"live-share-bytes").await.unwrap();
        w.shutdown().await.unwrap();

        let mut ctrl_a = open_control_stream(&sess_a).await;
        let mut ctrl_b = open_control_stream(&sess_b).await;
        let sftp_b = open_sftp(&sess_b).await;

        let file_id = match control_call(
            &mut ctrl_a,
            &ControlRequest::ListYourFiles { parent_id: None },
        )
        .await
        {
            ControlResponse::NodeList { nodes } => nodes[0].node_id,
            other => panic!("unexpected: {other:?}"),
        };

        // 1. Before grant: Bob is denied.
        assert!(sftp_b.open(file_id.to_string()).await.is_err());

        // 2. Alice grants READ live.
        assert_eq!(
            control_call(
                &mut ctrl_a,
                &ControlRequest::GrantAccess {
                    node_id: file_id,
                    target: ShareTarget::User(bob_id),
                    permissions: Permission::READ,
                },
            )
            .await,
            ControlResponse::AccessUpdated
        );

        // Bob can now download immediately on his already-open session.
        let mut r = sftp_b.open(file_id.to_string()).await.unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"live-share-bytes");

        // 3. Alice revokes access live.
        assert_eq!(
            control_call(
                &mut ctrl_a,
                &ControlRequest::RevokeAccess {
                    node_id: file_id,
                    target: ShareTarget::User(bob_id),
                },
            )
            .await,
            ControlResponse::AccessUpdated
        );

        // Bob is immediately denied on both Control and SFTP.
        let info_after = control_call(
            &mut ctrl_b,
            &ControlRequest::GetNodeInfo { node_id: file_id },
        )
        .await;
        assert!(matches!(
            info_after,
            ControlResponse::Error(ref e) if e.code == ControlErrorCode::PermissionDenied
        ));
        assert!(sftp_b.open(file_id.to_string()).await.is_err());

        server.abort();
    })
    .await
    .expect("test timed out");
}
