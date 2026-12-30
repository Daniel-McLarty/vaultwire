// SPDX-License-Identifier: MPL-2.0

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use vaultwire_db::Connection;
use vaultwire_server::blobs::BlobStore;
use vaultwire_server::ws_ssh::registry::SessionRegistry;
use vaultwire_server::ws_ssh::{load_or_generate_host_key, serve, WsSshState, DEFAULT_WS_BIND};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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

    let ws_bind: SocketAddr = std::env::var("VAULTWIRE_WS_BIND")
        .unwrap_or_else(|_| DEFAULT_WS_BIND.to_owned())
        .parse()
        .context("parse VAULTWIRE_WS_BIND")?;

    let state = WsSshState::new(
        Arc::new(Mutex::new(conn)),
        blobs,
        SessionRegistry::new(),
        host_key,
    );

    serve(ws_bind, state).await
}
