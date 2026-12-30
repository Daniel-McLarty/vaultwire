// SPDX-License-Identifier: MPL-2.0

//! HTTP integration tests for the built-in Admin WebUI and live session revocation.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::{self, PublicKey as SshPublicKey};
use russh::keys::{Algorithm, PrivateKey};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use vaultwire_db::{
    list_all_teams, list_team_members, list_user_keys, list_users, Connection,
};

use super::{router as admin_router, AdminState};
use crate::blobs::BlobStore;
use crate::ws_ssh::bridge::WsStreamAdapter;
use crate::ws_ssh::registry::SessionRegistry;
use crate::ws_ssh::{load_or_generate_host_key, router as ws_router, WsSshState};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const ADMIN_PASS: &str = "correct-horse-battery-staple";

struct DummySshHandler;

#[async_trait::async_trait]
impl client::Handler for DummySshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &SshPublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn session_cookie(&self) -> Option<String> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, v)| v.split(';').next())
            .find(|pair| pair.starts_with("vaultwire_admin_session="))
            .map(str::to_owned)
    }
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form_body: Option<&str>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body = form_body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n"
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if form_body.is_some() {
        req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);

    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();

    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();

    HttpResponse {
        status,
        headers,
        body: resp_body.to_owned(),
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn spawn_admin_and_ws() -> (
    SocketAddr,
    SocketAddr,
    Arc<Mutex<Connection>>,
    SessionRegistry,
    TempDir,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let tmp = TempDir::new().unwrap();
    let host_key = load_or_generate_host_key(tmp.path()).await.unwrap();
    let blobs = BlobStore::init(tmp.path()).await.unwrap();
    let db = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));
    let registry = SessionRegistry::new();

    let admin_state = AdminState::new(Arc::clone(&db), registry.clone(), ADMIN_PASS.to_owned());
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let admin_handle = tokio::spawn(async move {
        let _ = axum::serve(admin_listener, admin_router(admin_state)).await;
    });

    let ws_state = WsSshState::new(db.clone(), blobs, registry.clone(), host_key);
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_handle = tokio::spawn(async move {
        let _ = axum::serve(ws_listener, ws_router(ws_state)).await;
    });

    (
        admin_addr,
        ws_addr,
        db,
        registry,
        tmp,
        admin_handle,
        ws_handle,
    )
}

async fn login_admin(addr: SocketAddr) -> String {
    let body = form_encode(&[("password", ADMIN_PASS)]);
    let resp = send_http(addr, "POST", "/login", None, Some(&body)).await;
    assert_eq!(resp.status, 303);
    resp.session_cookie().expect("expected session cookie")
}

#[tokio::test]
async fn unauthenticated_requests_redirect_or_reject() {
    timeout(TEST_TIMEOUT, async {
        let (admin_addr, _ws_addr, _db, _reg, _tmp, h1, h2) = spawn_admin_and_ws().await;

        let get_root = send_http(admin_addr, "GET", "/", None, None).await;
        assert_eq!(get_root.status, 303);
        assert_eq!(get_root.header("location"), Some("/login"));

        let post_user = send_http(
            admin_addr,
            "POST",
            "/users",
            None,
            Some(&form_encode(&[("name", "Mallory")])),
        )
        .await;
        assert_eq!(post_user.status, 401);

        let forged = send_http(
            admin_addr,
            "GET",
            "/",
            Some("vaultwire_admin_session=9999999999.ZmFrZV9zaWc"),
            None,
        )
        .await;
        assert_eq!(forged.status, 303);

        h1.abort();
        h2.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_admin_password_fails_and_valid_password_succeeds() {
    timeout(TEST_TIMEOUT, async {
        let (admin_addr, _ws_addr, _db, _reg, _tmp, h1, h2) = spawn_admin_and_ws().await;

        let bad_resp = send_http(
            admin_addr,
            "POST",
            "/login",
            None,
            Some(&form_encode(&[("password", "wrong-password")])),
        )
        .await;
        assert_eq!(bad_resp.status, 401);
        assert!(bad_resp.session_cookie().is_none());
        assert!(bad_resp.body.contains("Invalid admin password."));

        let cookie = login_admin(admin_addr).await;
        let dash = send_http(admin_addr, "GET", "/", Some(&cookie), None).await;
        assert_eq!(dash.status, 200);
        assert!(dash.body.contains("Vaultwire Admin"));

        h1.abort();
        h2.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn users_keys_and_teams_crud_persist_and_reject_duplicate_keys() {
    timeout(TEST_TIMEOUT, async {
        let (admin_addr, _ws_addr, db, _reg, _tmp, h1, h2) = spawn_admin_and_ws().await;
        let cookie = login_admin(admin_addr).await;

        // Create two users.
        for name in ["Alice", "Bob"] {
            let resp = send_http(
                admin_addr,
                "POST",
                "/users",
                Some(&cookie),
                Some(&form_encode(&[("name", name)])),
            )
            .await;
            assert_eq!(resp.status, 303);
        }

        let users = list_users(&mut db.lock().unwrap()).unwrap();
        assert_eq!(users.len(), 2);
        let alice = users.iter().find(|u| u.name == "Alice").unwrap().clone();
        let bob = users.iter().find(|u| u.name == "Bob").unwrap().clone();

        // Attach a valid ed25519 key to Alice.
        let key_priv =
            PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
        let pub_openssh = key_priv.public_key().to_openssh().unwrap();

        let attach_ok = send_http(
            admin_addr,
            "POST",
            &format!("/users/{}/keys", alice.id),
            Some(&cookie),
            Some(&form_encode(&[
                ("label", "Alice Laptop"),
                ("public_key", &pub_openssh),
            ])),
        )
        .await;
        assert_eq!(attach_ok.status, 303);
        assert_eq!(
            list_user_keys(&mut db.lock().unwrap(), alice.id).unwrap().len(),
            1
        );

        // Attaching the same public key to Bob must be rejected (409 Conflict).
        let attach_dup = send_http(
            admin_addr,
            "POST",
            &format!("/users/{}/keys", bob.id),
            Some(&cookie),
            Some(&form_encode(&[
                ("label", "Bob Clone"),
                ("public_key", &pub_openssh),
            ])),
        )
        .await;
        assert_eq!(attach_dup.status, 409);
        assert!(attach_dup.body.contains("already attached"));

        // Create team, rename it, add Alice, then remove Alice, then delete team.
        let create_team = send_http(
            admin_addr,
            "POST",
            "/teams",
            Some(&cookie),
            Some(&form_encode(&[("name", "Designers")])),
        )
        .await;
        assert_eq!(create_team.status, 303);

        let teams = list_all_teams(&db.lock().unwrap()).unwrap();
        assert_eq!(teams.len(), 1);
        let team_id = teams[0].id;

        let rename = send_http(
            admin_addr,
            "POST",
            &format!("/teams/{team_id}/rename"),
            Some(&cookie),
            Some(&form_encode(&[("name", "Compositors")])),
        )
        .await;
        assert_eq!(rename.status, 303);
        assert_eq!(list_all_teams(&db.lock().unwrap()).unwrap()[0].name, "Compositors");

        let add_member = send_http(
            admin_addr,
            "POST",
            &format!("/teams/{team_id}/members"),
            Some(&cookie),
            Some(&form_encode(&[("user_id", &alice.id.to_string())])),
        )
        .await;
        assert_eq!(add_member.status, 303);
        assert_eq!(list_team_members(&db.lock().unwrap(), team_id).unwrap().len(), 1);

        let remove_member = send_http(
            admin_addr,
            "POST",
            &format!("/teams/{team_id}/members/{}/remove", alice.id),
            Some(&cookie),
            Some(""),
        )
        .await;
        assert_eq!(remove_member.status, 303);
        assert!(list_team_members(&db.lock().unwrap(), team_id).unwrap().is_empty());

        let del_team = send_http(
            admin_addr,
            "POST",
            &format!("/teams/{team_id}/delete"),
            Some(&cookie),
            Some(""),
        )
        .await;
        assert_eq!(del_team.status, 303);
        assert!(list_all_teams(&db.lock().unwrap()).unwrap().is_empty());

        h1.abort();
        h2.abort();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_key_via_admin_ui_disconnects_active_ws_ssh_session() {
    timeout(TEST_TIMEOUT, async {
        let (admin_addr, ws_addr, db, registry, _tmp, h1, h2) = spawn_admin_and_ws().await;
        let cookie = login_admin(admin_addr).await;

        // Create user and attach key via Admin UI.
        send_http(
            admin_addr,
            "POST",
            "/users",
            Some(&cookie),
            Some(&form_encode(&[("name", "LiveUser")])),
        )
        .await;

        let user = list_users(&mut db.lock().unwrap()).unwrap().remove(0);
        let key_priv =
            PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
        let pub_openssh = key_priv.public_key().to_openssh().unwrap();

        send_http(
            admin_addr,
            "POST",
            &format!("/users/{}/keys", user.id),
            Some(&cookie),
            Some(&form_encode(&[
                ("label", "Workstation"),
                ("public_key", &pub_openssh),
            ])),
        )
        .await;

        let key_record = list_user_keys(&mut db.lock().unwrap(), user.id)
            .unwrap()
            .remove(0);

        // Connect over SSH-over-WS and authenticate.
        let url = format!("ws://{ws_addr}/ws");
        let (ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let adapter = WsStreamAdapter::new(ws_stream);
        let mut handle =
            client::connect_stream(Arc::new(client::Config::default()), adapter, DummySshHandler)
                .await
                .unwrap();

        let auth_res = handle
            .authenticate_publickey(
                "vaultwire",
                PrivateKeyWithHashAlg::new(Arc::new(key_priv), None).unwrap(),
            )
            .await
            .unwrap();
        assert!(auth_res);
        assert_eq!(registry.active_count(), 1);

        // Revoke key through the Admin WebUI.
        let revoke_resp = send_http(
            admin_addr,
            "POST",
            &format!("/keys/{}/revoke", key_record.id),
            Some(&cookie),
            Some(""),
        )
        .await;
        assert_eq!(revoke_resp.status, 303);

        // Active SSH-over-WS session must be dropped immediately.
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        assert_eq!(registry.active_count(), 0);

        h1.abort();
        h2.abort();
    })
    .await
    .unwrap();
}
