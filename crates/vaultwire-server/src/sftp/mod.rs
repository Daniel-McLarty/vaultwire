// SPDX-License-Identifier: MPL-2.0

//! SFTP subsystem keyed by `NodeId`, enforcing `vaultwire-db` permissions
//! and streaming file bytes to/from [`BlobStore`].

use std::collections::HashMap;
use std::io::SeekFrom;
use std::sync::{Arc, Mutex};

use russh_sftp::protocol::{
    Attrs, Data, FileAttributes, Handle, OpenFlags, Status, StatusCode,
};
use russh_sftp::server::Handler;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use uuid::Uuid;
use vaultwire_core::models::{NodeId, UserId};
use vaultwire_core::protocol::NodeKind;
use vaultwire_db::{
    create_file_node, get_node, resolve_effective_permissions, update_file_blob, Connection,
    DbError,
};

use crate::blobs::{BlobStore, BlobWriter};

/// Maximum single SFTP read chunk size (512 KiB).
const MAX_READ_CHUNK: usize = 512 * 1024;

/// Parsed SFTP target path.
enum SftpTarget {
    /// Existing VFS node referenced by `NodeId`.
    Existing(NodeId),
    /// New file upload under `parent_id` (`None` = user root) with `name`.
    NewFile {
        parent_id: Option<NodeId>,
        name: String,
    },
}

fn parse_sftp_target(raw: &str) -> Result<SftpTarget, StatusCode> {
    let trimmed = raw.trim_start_matches('/');
    if let Some(rest) = trimmed.strip_prefix("upload/") {
        let (parent_part, name) = rest.split_once('/').ok_or(StatusCode::NoSuchFile)?;
        if name.is_empty() || name.contains('/') {
            return Err(StatusCode::NoSuchFile);
        }
        let parent_id = if parent_part == "root" {
            None
        } else {
            let uuid = Uuid::parse_str(parent_part).map_err(|_| StatusCode::NoSuchFile)?;
            Some(NodeId::from_uuid(uuid))
        };
        return Ok(SftpTarget::NewFile {
            parent_id,
            name: name.to_owned(),
        });
    }

    if let Some((parent_str, name)) = trimmed.split_once('/') {
        if name.is_empty() || name.contains('/') {
            return Err(StatusCode::NoSuchFile);
        }
        let uuid = Uuid::parse_str(parent_str).map_err(|_| StatusCode::NoSuchFile)?;
        return Ok(SftpTarget::NewFile {
            parent_id: Some(NodeId::from_uuid(uuid)),
            name: name.to_owned(),
        });
    }

    let uuid = Uuid::parse_str(trimmed).map_err(|_| StatusCode::NoSuchFile)?;
    Ok(SftpTarget::Existing(NodeId::from_uuid(uuid)))
}

fn map_db_err_to_status(err: &DbError) -> StatusCode {
    match err {
        DbError::NodeNotFound(_) | DbError::UserNotFound(_) => StatusCode::NoSuchFile,
        DbError::PermissionDenied(_) => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

enum OpenFileState {
    Read {
        file: File,
        size_bytes: u64,
        updated_at: i64,
    },
    Write {
        writer: BlobWriter,
        blob_id: Uuid,
        bytes_written: u64,
        target: WriteTarget,
    },
}

enum WriteTarget {
    ExistingNode(NodeId),
    NewFile {
        parent_id: Option<NodeId>,
        name: String,
    },
}

/// Per-channel SFTP handler bound to an authenticated `UserId`.
pub struct VaultwireSftpHandler {
    user_id: UserId,
    db: Arc<Mutex<Connection>>,
    blobs: BlobStore,
    next_handle: u64,
    handles: HashMap<String, OpenFileState>,
}

impl VaultwireSftpHandler {
    /// Creates a new [`VaultwireSftpHandler`] for the authenticated `user_id`.
    #[must_use]
    pub fn new(user_id: UserId, db: Arc<Mutex<Connection>>, blobs: BlobStore) -> Self {
        Self {
            user_id,
            db,
            blobs,
            next_handle: 1,
            handles: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self) -> String {
        let id = self.next_handle;
        self.next_handle += 1;
        format!("vw-{id}")
    }

    fn stat_node(&self, node_id: NodeId) -> Result<FileAttributes, StatusCode> {
        let guard = self.db.lock().map_err(|_| StatusCode::Failure)?;
        let perms = resolve_effective_permissions(&guard, self.user_id, node_id)
            .map_err(|e| map_db_err_to_status(&e))?;
        if !perms.can_read() {
            return Err(StatusCode::PermissionDenied);
        }
        let node = get_node(&guard, node_id).map_err(|e| map_db_err_to_status(&e))?;
        let mode = match node.kind {
            NodeKind::Folder => 0o040755,
            NodeKind::File => 0o100644,
        };
        Ok(FileAttributes {
            size: Some(node.size_bytes),
            permissions: Some(mode),
            mtime: u32::try_from(node.updated_at).ok(),
            ..Default::default()
        })
    }
}

impl Handler for VaultwireSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let target = parse_sftp_target(&filename)?;
        let is_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::CREATE)
            || pflags.contains(OpenFlags::TRUNCATE);

        if is_write {
            let write_target = match target {
                SftpTarget::Existing(node_id) => {
                    let guard = self.db.lock().map_err(|_| StatusCode::Failure)?;
                    let node = get_node(&guard, node_id).map_err(|e| map_db_err_to_status(&e))?;
                    if node.kind != NodeKind::File {
                        return Err(StatusCode::PermissionDenied);
                    }
                    let perms = resolve_effective_permissions(&guard, self.user_id, node_id)
                        .map_err(|e| map_db_err_to_status(&e))?;
                    if !perms.can_write() {
                        return Err(StatusCode::PermissionDenied);
                    }
                    WriteTarget::ExistingNode(node_id)
                }
                SftpTarget::NewFile { parent_id, name } => {
                    if let Some(pid) = parent_id {
                        let guard = self.db.lock().map_err(|_| StatusCode::Failure)?;
                        let perms = resolve_effective_permissions(&guard, self.user_id, pid)
                            .map_err(|e| map_db_err_to_status(&e))?;
                        if !perms.can_write() {
                            return Err(StatusCode::PermissionDenied);
                        }
                    }
                    WriteTarget::NewFile { parent_id, name }
                }
            };

            let blob_id = Uuid::new_v4();
            let writer = self
                .blobs
                .begin_write(blob_id)
                .await
                .map_err(|_| StatusCode::Failure)?;
            let handle = self.alloc_handle();
            self.handles.insert(
                handle.clone(),
                OpenFileState::Write {
                    writer,
                    blob_id,
                    bytes_written: 0,
                    target: write_target,
                },
            );
            return Ok(Handle { id, handle });
        }

        // Read mode
        let node_id = match target {
            SftpTarget::Existing(nid) => nid,
            SftpTarget::NewFile { .. } => return Err(StatusCode::NoSuchFile),
        };

        let (blob_id, size_bytes, updated_at) = {
            let guard = self.db.lock().map_err(|_| StatusCode::Failure)?;
            let perms = resolve_effective_permissions(&guard, self.user_id, node_id)
                .map_err(|e| map_db_err_to_status(&e))?;
            if !perms.can_read() {
                return Err(StatusCode::PermissionDenied);
            }
            let node = get_node(&guard, node_id).map_err(|e| map_db_err_to_status(&e))?;
            if node.kind != NodeKind::File {
                return Err(StatusCode::PermissionDenied);
            }
            let bid = node.blob_id.ok_or(StatusCode::NoSuchFile)?;
            (bid, node.size_bytes, node.updated_at)
        };

        let file = self
            .blobs
            .open_read(blob_id)
            .await
            .map_err(|_| StatusCode::NoSuchFile)?;
        let handle = self.alloc_handle();
        self.handles.insert(
            handle.clone(),
            OpenFileState::Read {
                file,
                size_bytes,
                updated_at,
            },
        );
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let state = self
            .handles
            .get_mut(&handle)
            .ok_or(StatusCode::NoSuchFile)?;
        let OpenFileState::Read { file, .. } = state else {
            return Err(StatusCode::PermissionDenied);
        };

        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(|_| StatusCode::Failure)?;

        let cap = (len as usize).min(MAX_READ_CHUNK);
        let mut buf = vec![0u8; cap];
        let n = file.read(&mut buf).await.map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let state = self
            .handles
            .get_mut(&handle)
            .ok_or(StatusCode::NoSuchFile)?;
        let OpenFileState::Write {
            writer,
            bytes_written,
            ..
        } = state
        else {
            return Err(StatusCode::PermissionDenied);
        };

        if offset != *bytes_written {
            return Err(StatusCode::OpUnsupported);
        }

        writer
            .write_chunk(&data)
            .await
            .map_err(|_| StatusCode::Failure)?;
        *bytes_written += data.len() as u64;

        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".to_owned(),
        })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        let state = self
            .handles
            .remove(&handle)
            .ok_or(StatusCode::NoSuchFile)?;

        if let OpenFileState::Write {
            writer,
            blob_id,
            target,
            ..
        } = state
        {
            let size_bytes = writer.commit().await.map_err(|_| StatusCode::Failure)?;
            let mut guard = self.db.lock().map_err(|_| StatusCode::Failure)?;
            match target {
                WriteTarget::ExistingNode(node_id) => {
                    update_file_blob(&mut guard, self.user_id, node_id, blob_id, size_bytes)
                        .map_err(|e| map_db_err_to_status(&e))?;
                }
                WriteTarget::NewFile { parent_id, name } => {
                    create_file_node(&mut guard, self.user_id, parent_id, &name, blob_id, size_bytes)
                        .map_err(|e| map_db_err_to_status(&e))?;
                }
            }
        }

        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".to_owned(),
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let SftpTarget::Existing(node_id) = parse_sftp_target(&path)? else {
            return Err(StatusCode::NoSuchFile);
        };
        let attrs = self.stat_node(node_id)?;
        Ok(Attrs { id, attrs })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let state = self.handles.get(&handle).ok_or(StatusCode::NoSuchFile)?;
        let attrs = match state {
            OpenFileState::Read {
                size_bytes,
                updated_at,
                ..
            } => FileAttributes {
                size: Some(*size_bytes),
                permissions: Some(0o100644),
                mtime: u32::try_from(*updated_at).ok(),
                ..Default::default()
            },
            OpenFileState::Write { bytes_written, .. } => FileAttributes {
                size: Some(*bytes_written),
                permissions: Some(0o100644),
                ..Default::default()
            },
        };
        Ok(Attrs { id, attrs })
    }
}
