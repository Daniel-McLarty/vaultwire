// SPDX-License-Identifier: MPL-2.0

//! Background chunked upload and download tasks with live progress and cancellation.

use std::path::PathBuf;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;
use vaultwire_core::models::NodeId;

use crate::transport::ClientSession;

const CHUNK_SIZE: usize = 64 * 1024;

/// Direction of a file transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferDirection {
    /// Uploading a local file to the server.
    Upload,
    /// Downloading a remote file to local disk.
    Download,
}

/// Lifecycle status of a single transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferStatus {
    /// Transfer is actively streaming bytes.
    InProgress,
    /// Transfer finished successfully.
    Completed,
    /// Transfer was cancelled by the user.
    Cancelled,
    /// Transfer failed with a plain-English reason.
    Failed(String),
}

/// Progress update emitted by a background transfer task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferProgress {
    /// Identifier of the transfer entry.
    pub id: Uuid,
    /// Bytes transferred so far.
    pub bytes_done: u64,
    /// Expected total bytes, if known.
    pub total_bytes: Option<u64>,
    /// Current status.
    pub status: TransferStatus,
}

/// UI-tracked transfer entry inside `ExplorerState`.
#[derive(Clone, Debug)]
pub struct TransferItem {
    /// Unique transfer identifier.
    pub id: Uuid,
    /// File name shown in the transfer queue.
    pub file_name: String,
    /// Upload or download direction.
    pub direction: TransferDirection,
    /// Bytes transferred so far.
    pub bytes_done: u64,
    /// Total file size in bytes, if known.
    pub total_bytes: Option<u64>,
    /// Current transfer status.
    pub status: TransferStatus,
    /// Signal sender used to cancel an in-progress transfer.
    pub cancel_tx: watch::Sender<bool>,
}

impl TransferItem {
    /// Returns a progress fraction in `0.0..=1.0`.
    #[must_use]
    pub fn progress_fraction(&self) -> f32 {
        match self.status {
            TransferStatus::Completed => 1.0,
            _ => match self.total_bytes {
                Some(total) if total > 0 => {
                    (self.bytes_done as f32 / total as f32).clamp(0.0, 1.0)
                }
                _ => 0.0,
            },
        }
    }
}

/// Streams a local file to the server in chunks, reporting progress and honoring cancellation.
pub async fn run_upload(
    session: ClientSession,
    parent_id: Option<NodeId>,
    local_path: PathBuf,
    file_name: String,
    transfer_id: Uuid,
    cancel_rx: watch::Receiver<bool>,
    progress_tx: mpsc::UnboundedSender<TransferProgress>,
) {
    let result = upload_inner(
        &session,
        parent_id,
        &local_path,
        &file_name,
        transfer_id,
        cancel_rx,
        &progress_tx,
    )
    .await;

    match result {
        Ok(total) => {
            let _ = progress_tx.send(TransferProgress {
                id: transfer_id,
                bytes_done: total,
                total_bytes: Some(total),
                status: TransferStatus::Completed,
            });
        }
        Err(TransferAbort::Cancelled(bytes_done, total_bytes)) => {
            let _ = progress_tx.send(TransferProgress {
                id: transfer_id,
                bytes_done,
                total_bytes,
                status: TransferStatus::Cancelled,
            });
        }
        Err(TransferAbort::Failed(msg)) => {
            let _ = progress_tx.send(TransferProgress {
                id: transfer_id,
                bytes_done: 0,
                total_bytes: None,
                status: TransferStatus::Failed(msg),
            });
        }
    }
}

/// Streams a remote file from the server to `local_path` in chunks, honoring cancellation.
pub async fn run_download(
    session: ClientSession,
    node_id: NodeId,
    local_path: PathBuf,
    total_bytes: Option<u64>,
    transfer_id: Uuid,
    cancel_rx: watch::Receiver<bool>,
    progress_tx: mpsc::UnboundedSender<TransferProgress>,
) {
    let result = download_inner(
        &session,
        node_id,
        &local_path,
        total_bytes,
        transfer_id,
        cancel_rx,
        &progress_tx,
    )
    .await;

    match result {
        Ok(done) => {
            let _ = progress_tx.send(TransferProgress {
                id: transfer_id,
                bytes_done: done,
                total_bytes: total_bytes.or(Some(done)),
                status: TransferStatus::Completed,
            });
        }
        Err(TransferAbort::Cancelled(bytes_done, total)) => {
            let _ = tokio::fs::remove_file(&local_path).await;
            let _ = progress_tx.send(TransferProgress {
                id: transfer_id,
                bytes_done,
                total_bytes: total,
                status: TransferStatus::Cancelled,
            });
        }
        Err(TransferAbort::Failed(msg)) => {
            let _ = tokio::fs::remove_file(&local_path).await;
            let _ = progress_tx.send(TransferProgress {
                id: transfer_id,
                bytes_done: 0,
                total_bytes,
                status: TransferStatus::Failed(msg),
            });
        }
    }
}

enum TransferAbort {
    Cancelled(u64, Option<u64>),
    Failed(String),
}

async fn open_sftp(session: &ClientSession) -> Result<SftpSession, String> {
    let handle = session.handle();
    let ch = {
        let guard = handle.lock().await;
        guard
            .channel_open_session()
            .await
            .map_err(|_| "Could not reach the server for file transfer.".to_owned())?
    };
    ch.request_subsystem(true, "sftp")
        .await
        .map_err(|_| "Could not start the file transfer channel.".to_owned())?;
    SftpSession::new(ch.into_stream())
        .await
        .map_err(|_| "Could not initialize file transfer session.".to_owned())
}

async fn upload_inner(
    session: &ClientSession,
    parent_id: Option<NodeId>,
    local_path: &PathBuf,
    file_name: &str,
    transfer_id: Uuid,
    cancel_rx: watch::Receiver<bool>,
    progress_tx: &mpsc::UnboundedSender<TransferProgress>,
) -> Result<u64, TransferAbort> {
    let mut file = tokio::fs::File::open(local_path)
        .await
        .map_err(|_| TransferAbort::Failed("Could not open the selected local file.".to_owned()))?;

    let total_bytes = file.metadata().await.ok().map(|m| m.len());
    let sftp = open_sftp(session).await.map_err(TransferAbort::Failed)?;

    let parent_segment = parent_id
        .map(|id| id.to_string())
        .unwrap_or_else(|| "root".to_owned());
    let target = format!("upload/{parent_segment}/{file_name}");

    let mut remote = sftp
        .open_with_flags(
            target,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await
        .map_err(|_| TransferAbort::Failed("Permission denied or invalid upload location.".to_owned()))?;

    let mut buf = vec![0_u8; CHUNK_SIZE];
    let mut bytes_done = 0_u64;

    loop {
        if *cancel_rx.borrow() {
            return Err(TransferAbort::Cancelled(bytes_done, total_bytes));
        }

        let n = file
            .read(&mut buf)
            .await
            .map_err(|_| TransferAbort::Failed("Failed while reading the local file.".to_owned()))?;
        if n == 0 {
            break;
        }

        remote
            .write_all(&buf[..n])
            .await
            .map_err(|_| TransferAbort::Failed("Upload interrupted while sending data.".to_owned()))?;

        bytes_done = bytes_done.saturating_add(n as u64);
        let _ = progress_tx.send(TransferProgress {
            id: transfer_id,
            bytes_done,
            total_bytes,
            status: TransferStatus::InProgress,
        });
    }

    remote
        .shutdown()
        .await
        .map_err(|_| TransferAbort::Failed("Could not finalize uploaded file.".to_owned()))?;

    Ok(bytes_done)
}

async fn download_inner(
    session: &ClientSession,
    node_id: NodeId,
    local_path: &PathBuf,
    total_bytes: Option<u64>,
    transfer_id: Uuid,
    cancel_rx: watch::Receiver<bool>,
    progress_tx: &mpsc::UnboundedSender<TransferProgress>,
) -> Result<u64, TransferAbort> {
    let sftp = open_sftp(session).await.map_err(TransferAbort::Failed)?;
    let mut remote = sftp
        .open_with_flags(node_id.to_string(), OpenFlags::READ)
        .await
        .map_err(|_| TransferAbort::Failed("Permission denied or file not found.".to_owned()))?;

    let mut local = tokio::fs::File::create(local_path)
        .await
        .map_err(|_| TransferAbort::Failed("Could not create the destination file.".to_owned()))?;

    let mut buf = vec![0_u8; CHUNK_SIZE];
    let mut bytes_done = 0_u64;

    loop {
        if *cancel_rx.borrow() {
            return Err(TransferAbort::Cancelled(bytes_done, total_bytes));
        }

        let n = remote
            .read(&mut buf)
            .await
            .map_err(|_| TransferAbort::Failed("Download interrupted while receiving data.".to_owned()))?;
        if n == 0 {
            break;
        }

        local
            .write_all(&buf[..n])
            .await
            .map_err(|_| TransferAbort::Failed("Failed while writing the downloaded file.".to_owned()))?;

        bytes_done = bytes_done.saturating_add(n as u64);
        let _ = progress_tx.send(TransferProgress {
            id: transfer_id,
            bytes_done,
            total_bytes,
            status: TransferStatus::InProgress,
        });
    }

    local
        .flush()
        .await
        .map_err(|_| TransferAbort::Failed("Could not finish saving the downloaded file.".to_owned()))?;

    Ok(bytes_done)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use vaultwire_core::protocol::messages::{ControlRequest, ControlResponse};
    use vaultwire_db::{attach_key, create_user, Connection};
    use vaultwire_server::blobs::BlobStore;
    use vaultwire_server::ws_ssh::registry::SessionRegistry;
    use vaultwire_server::ws_ssh::{load_or_generate_host_key, router, WsSshState};

    use super::*;
    use crate::control_client::send_control_request;
    use crate::keyring_store::DeviceIdentity;
    use crate::transport::connect_and_authenticate;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chunked_upload_and_download_preserve_bytes_and_report_progress() {
        timeout(Duration::from_secs(5), async {
            let tmp = TempDir::new().unwrap();
            let host_key = load_or_generate_host_key(tmp.path()).await.unwrap();
            let blobs = BlobStore::init(tmp.path()).await.unwrap();
            let db = Arc::new(Mutex::new(Connection::open_in_memory().unwrap()));

            let alice_id = DeviceIdentity::generate_ephemeral().unwrap();
            {
                let mut conn = db.lock().unwrap();
                let alice = create_user(&mut conn, "Alice").unwrap();
                attach_key(&mut conn, alice.id, alice_id.public_key_openssh(), "Mac").unwrap();
            }

            let state = WsSshState::new(db, blobs, SessionRegistry::new(), host_key);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, router(state)).await;
            });

            let session = connect_and_authenticate(&format!("ws://{addr}"), &alice_id)
                .await
                .unwrap();

            // 150 KiB payload (> 2 chunks) to exercise chunked streaming.
            let payload: Vec<u8> = (0..150 * 1024).map(|i| (i % 251) as u8).collect();
            let src_path = tmp.path().join("render.bin");
            let dst_path = tmp.path().join("downloaded.bin");
            tokio::fs::write(&src_path, &payload).await.unwrap();

            let (cancel_tx, cancel_rx) = watch::channel(false);
            let _keep_tx = cancel_tx;
            let (tx, mut rx) = mpsc::unbounded_channel();
            run_upload(
                session.clone(),
                None,
                src_path,
                "render.bin".to_owned(),
                Uuid::new_v4(),
                cancel_rx,
                tx,
            )
            .await;

            let mut saw_completed = false;
            while let Ok(p) = rx.try_recv() {
                if p.status == TransferStatus::Completed {
                    saw_completed = true;
                    assert_eq!(p.bytes_done, payload.len() as u64);
                }
            }
            assert!(saw_completed);

            let listed = send_control_request(
                &session,
                ControlRequest::ListYourFiles { parent_id: None },
            )
            .await
            .unwrap();
            let node_id = match listed {
                ControlResponse::NodeList { nodes } => nodes[0].node_id,
                other => panic!("expected NodeList, got {other:?}"),
            };

            let (d_cancel_tx, d_cancel_rx) = watch::channel(false);
            let _keep_d_tx = d_cancel_tx;
            let (d_tx, mut d_rx) = mpsc::unbounded_channel();
            run_download(
                session.clone(),
                node_id,
                dst_path.clone(),
                Some(payload.len() as u64),
                Uuid::new_v4(),
                d_cancel_rx,
                d_tx,
            )
            .await;

            let mut dl_completed = false;
            while let Ok(p) = d_rx.try_recv() {
                if p.status == TransferStatus::Completed {
                    dl_completed = true;
                }
            }
            assert!(dl_completed);
            assert_eq!(tokio::fs::read(&dst_path).await.unwrap(), payload);

            session.disconnect().await;
            server.abort();
        })
        .await
        .unwrap();
    }
}
