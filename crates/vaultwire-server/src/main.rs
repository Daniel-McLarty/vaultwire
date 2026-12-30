// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;

use vaultwire_server::blobs::BlobStore;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let data_dir = std::env::var("VAULTWIRE_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data"));
    let _blobs = BlobStore::init(&data_dir).await?;
    println!("Vaultwire server (scaffold)");
    Ok(())
}
