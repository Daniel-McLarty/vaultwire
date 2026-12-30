// SPDX-License-Identifier: MPL-2.0

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context};
use vaultwire_db::Connection;
use vaultwire_server::admin::{serve as serve_admin, AdminState, DEFAULT_ADMIN_BIND};
use vaultwire_server::blobs::BlobStore;
use vaultwire_server::ws_ssh::registry::SessionRegistry;
use vaultwire_server::ws_ssh::{load_or_generate_host_key, serve as serve_ws_ssh, WsSshState, DEFAULT_WS_BIND};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let admin_password = match std::env::var("VAULTWIRE_ADMIN_PASSWORD") {
        Ok(val) if !val.is_empty() => val,
        _ => bail!(
            "VAULTWIRE_ADMIN_PASSWORD must be set and non-empty to start vaultwire-server"
        ),
    };

    let data_dir = std::env::var("VAULTWIRE_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data"));

    let blobs = BlobStore::init(&data_dir).await?;
    let host_key = load_or_generate_host_key(&data_dir).await?;

    let db_path = data_dir.join("vaultwire.db");
    let db_path_str = db_path
        .to_str()
        .context("VAULTWIRE_DATA_DIR must be valid UTF-8")?;
    let conn = Connection::open(db_path_str).context("open SQLite database")?;
    let db = Arc::new(Mutex::new(conn));
    let registry = SessionRegistry::new();

    let ws_bind: SocketAddr = std::env::var("VAULTWIRE_WS_BIND")
        .unwrap_or_else(|_| DEFAULT_WS_BIND.to_owned())
        .parse()
        .context("parse VAULTWIRE_WS_BIND")?;

    let admin_bind: SocketAddr = std::env::var("VAULTWIRE_ADMIN_BIND")
        .unwrap_or_else(|_| DEFAULT_ADMIN_BIND.to_owned())
        .parse()
        .context("parse VAULTWIRE_ADMIN_BIND")?;

    let ws_state = WsSshState::new(Arc::clone(&db), blobs, registry.clone(), host_key);
    let admin_state = AdminState::new(db, registry, admin_password);

    tokio::try_join!(
        serve_ws_ssh(ws_bind, ws_state),
        serve_admin(admin_bind, admin_state),
    )?;

    Ok(())
}
