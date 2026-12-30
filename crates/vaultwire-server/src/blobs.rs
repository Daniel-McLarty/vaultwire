// SPDX-License-Identifier: MPL-2.0

//! Sharded UUID blob storage and orphan garbage collection.
//!
//! All file bytes are stored strictly at `<data_dir>/blobs/<first-2-hex>/<uuid>`.
//! User-facing filenames and virtual paths are never passed to the filesystem.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Context;
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// Summary of files removed during a [`BlobStore::garbage_collect`] pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcReport {
    /// Number of stale `.part` temporary files removed from `tmp/`.
    pub removed_temp_files: usize,
    /// Number of unreferenced blob files removed from `blobs/`.
    pub removed_orphan_blobs: usize,
}

/// Sharded UUID-backed blob store on the local filesystem.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    /// Initializes a [`BlobStore`] rooted at `data_dir`, creating `blobs/` and `tmp/`.
    pub async fn init(data_dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = data_dir.as_ref().to_path_buf();
        let store = Self { root };
        fs::create_dir_all(store.blobs_dir())
            .await
            .with_context(|| format!("create blobs dir at {}", store.blobs_dir().display()))?;
        fs::create_dir_all(store.tmp_dir())
            .await
            .with_context(|| format!("create tmp dir at {}", store.tmp_dir().display()))?;
        Ok(store)
    }

    /// Returns the `<data_dir>/blobs` directory path.
    #[must_use]
    pub fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    /// Returns the `<data_dir>/tmp` staging directory path.
    #[must_use]
    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Returns the canonical sharded path `<data_dir>/blobs/<2-hex>/<uuid>` for `blob_id`.
    #[must_use]
    pub fn blob_path(&self, blob_id: Uuid) -> PathBuf {
        let id_str = blob_id.to_string();
        let shard = &id_str[..2];
        self.blobs_dir().join(shard).join(&id_str)
    }

    /// Returns the staging path `<data_dir>/tmp/<uuid>.part` for an in-flight upload.
    #[must_use]
    pub fn temp_path(&self, blob_id: Uuid) -> PathBuf {
        self.tmp_dir().join(format!("{blob_id}.part"))
    }

    /// Begins an atomic blob upload for `blob_id`, streaming into `<data_dir>/tmp/<uuid>.part`.
    ///
    /// The blob is only moved to `<data_dir>/blobs/<2-hex>/<uuid>` when [`BlobWriter::commit`]
    /// is called. Dropping an uncommitted [`BlobWriter`] removes the temporary `.part` file.
    pub async fn begin_write(&self, blob_id: Uuid) -> anyhow::Result<BlobWriter> {
        let temp_path = self.temp_path(blob_id);
        let dest_path = self.blob_path(blob_id);
        let file = File::create(&temp_path)
            .await
            .with_context(|| format!("create temp blob file {}", temp_path.display()))?;

        Ok(BlobWriter {
            temp_path,
            dest_path,
            file: Some(file),
            bytes_written: 0,
            committed: false,
        })
    }

    /// Opens an existing committed blob for streaming chunked reads.
    pub async fn open_read(&self, blob_id: Uuid) -> anyhow::Result<File> {
        let path = self.blob_path(blob_id);
        File::open(&path)
            .await
            .with_context(|| format!("open blob {}", path.display()))
    }

    /// Reads the entire committed blob `blob_id` into memory.
    pub async fn read_all(&self, blob_id: Uuid) -> anyhow::Result<Vec<u8>> {
        let mut file = self.open_read(blob_id).await?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .await
            .with_context(|| format!("read blob {blob_id}"))?;
        Ok(buf)
    }

    /// Deletes a committed blob from disk. Returns `Ok(true)` if removed or `Ok(false)` if absent.
    pub async fn delete_blob(&self, blob_id: Uuid) -> anyhow::Result<bool> {
        let path = self.blob_path(blob_id);
        match fs::remove_file(&path).await {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("delete blob {}", path.display())),
        }
    }

    /// Removes stale `.part` temp files and unreferenced blobs not in `referenced_blobs`.
    pub async fn garbage_collect(
        &self,
        referenced_blobs: &HashSet<Uuid>,
    ) -> anyhow::Result<GcReport> {
        let mut report = GcReport::default();

        // 1. Clean up stale temp files in <data_dir>/tmp/
        let tmp_dir = self.tmp_dir();
        let mut tmp_entries = fs::read_dir(&tmp_dir)
            .await
            .with_context(|| format!("read tmp dir {}", tmp_dir.display()))?;
        while let Some(entry) = tmp_entries.next_entry().await? {
            let path = entry.path();
            if entry.file_type().await?.is_file() {
                fs::remove_file(&path)
                    .await
                    .with_context(|| format!("remove stale temp file {}", path.display()))?;
                report.removed_temp_files += 1;
            }
        }

        // 2. Walk <data_dir>/blobs/<shard>/<uuid> and remove unreferenced blobs
        let blobs_dir = self.blobs_dir();
        let mut shard_entries = fs::read_dir(&blobs_dir)
            .await
            .with_context(|| format!("read blobs dir {}", blobs_dir.display()))?;
        while let Some(shard_entry) = shard_entries.next_entry().await? {
            if !shard_entry.file_type().await?.is_dir() {
                continue;
            }
            let mut blob_entries = fs::read_dir(shard_entry.path()).await?;
            while let Some(blob_entry) = blob_entries.next_entry().await? {
                if !blob_entry.file_type().await?.is_file() {
                    continue;
                }
                let file_name = blob_entry.file_name();
                let is_referenced = file_name
                    .to_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .is_some_and(|id| referenced_blobs.contains(&id));

                if !is_referenced {
                    let path = blob_entry.path();
                    fs::remove_file(&path)
                        .await
                        .with_context(|| format!("remove orphan blob {}", path.display()))?;
                    report.removed_orphan_blobs += 1;
                }
            }
        }

        Ok(report)
    }

    /// Queries `vaultwire-db` for all referenced `blob_id`s and runs [`Self::garbage_collect`].
    pub async fn garbage_collect_db(
        &self,
        conn: &vaultwire_db::Connection,
    ) -> anyhow::Result<GcReport> {
        let referenced = vaultwire_db::list_all_blob_ids(conn)
            .context("query referenced blob IDs for garbage collection")?;
        self.garbage_collect(&referenced).await
    }
}

/// Atomic staging writer for a single blob upload.
pub struct BlobWriter {
    temp_path: PathBuf,
    dest_path: PathBuf,
    file: Option<File>,
    bytes_written: u64,
    committed: bool,
}

impl BlobWriter {
    /// Streams a chunk of bytes into the temporary `.part` file.
    pub async fn write_chunk(&mut self, chunk: &[u8]) -> anyhow::Result<()> {
        let file = self
            .file
            .as_mut()
            .context("cannot write to an already-finalized BlobWriter")?;
        file.write_all(chunk)
            .await
            .with_context(|| format!("write chunk to {}", self.temp_path.display()))?;
        self.bytes_written += chunk.len() as u64;
        Ok(())
    }

    /// Flushes, syncs to disk, and atomically renames the blob into its sharded destination.
    ///
    /// Returns the total number of bytes committed.
    pub async fn commit(mut self) -> anyhow::Result<u64> {
        let mut file = self
            .file
            .take()
            .context("cannot commit an already-finalized BlobWriter")?;
        file.flush()
            .await
            .with_context(|| format!("flush temp blob {}", self.temp_path.display()))?;
        file.sync_all()
            .await
            .with_context(|| format!("sync temp blob {}", self.temp_path.display()))?;
        drop(file);

        if let Some(parent) = self.dest_path.parent() {
            fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create blob shard dir {}", parent.display()))?;
        }

        fs::rename(&self.temp_path, &self.dest_path)
            .await
            .with_context(|| {
                format!(
                    "atomically rename {} to {}",
                    self.temp_path.display(),
                    self.dest_path.display()
                )
            })?;

        self.committed = true;
        Ok(self.bytes_written)
    }
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        if !self.committed {
            // Drop the file handle before removing the temp file.
            self.file.take();
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;
    use vaultwire_core::models::UserId;
    use vaultwire_db::{create_file_node, create_user, Connection};

    #[tokio::test]
    async fn sharded_path_layout_is_strictly_two_hex_slash_uuid() {
        let tmp = TempDir::new().unwrap();
        let store = BlobStore::init(tmp.path()).await.unwrap();
        let id = Uuid::parse_str("ab123456-7890-4abc-8def-1234567890ab").unwrap();

        let expected = tmp
            .path()
            .join("blobs")
            .join("ab")
            .join("ab123456-7890-4abc-8def-1234567890ab");
        assert_eq!(store.blob_path(id), expected);

        let mut writer = store.begin_write(id).await.unwrap();
        writer.write_chunk(b"hello vaultwire").await.unwrap();
        let written = writer.commit().await.unwrap();
        assert_eq!(written, 15);
        assert!(expected.is_file());
        assert_eq!(store.read_all(id).await.unwrap(), b"hello vaultwire");
    }

    #[tokio::test]
    async fn aborted_upload_leaves_zero_committed_blobs_and_cleans_part() {
        let tmp = TempDir::new().unwrap();
        let store = BlobStore::init(tmp.path()).await.unwrap();
        let id = Uuid::new_v4();

        {
            let mut writer = store.begin_write(id).await.unwrap();
            writer.write_chunk(b"partial payload").await.unwrap();
            assert!(store.temp_path(id).is_file());
            // Dropped without calling commit()
        }

        assert!(!store.blob_path(id).exists());
        assert!(!store.temp_path(id).exists());
    }

    #[tokio::test]
    async fn concurrent_reads_and_writes_to_distinct_blobs_succeed() {
        let tmp = TempDir::new().unwrap();
        let store = BlobStore::init(tmp.path()).await.unwrap();

        let mut handles = Vec::new();
        for i in 0u8..16 {
            let store = store.clone();
            handles.push(tokio::spawn(async move {
                let id = Uuid::new_v4();
                let payload = vec![i; 4096];
                let mut writer = store.begin_write(id).await.unwrap();
                writer.write_chunk(&payload[..2048]).await.unwrap();
                writer.write_chunk(&payload[2048..]).await.unwrap();
                writer.commit().await.unwrap();

                let mut reader = store.open_read(id).await.unwrap();
                let mut actual = Vec::new();
                reader.read_to_end(&mut actual).await.unwrap();
                assert_eq!(actual, payload);
            }));
        }

        for h in handles {
            h.await.unwrap();
        }
    }

    #[tokio::test]
    async fn garbage_collection_removes_orphans_and_preserves_referenced_blobs() {
        let tmp = TempDir::new().unwrap();
        let store = BlobStore::init(tmp.path()).await.unwrap();
        let mut conn = Connection::open_in_memory().unwrap();
        let user = create_user(&mut conn, "Alice").unwrap();
        let user_id = UserId::from_uuid(user.id);

        // Referenced blob in DB
        let kept_id = Uuid::new_v4();
        let mut w1 = store.begin_write(kept_id).await.unwrap();
        w1.write_chunk(b"keep me").await.unwrap();
        w1.commit().await.unwrap();
        create_file_node(&mut conn, user_id, None, "kept.bin", kept_id, 7).unwrap();

        // Orphaned blob (not in DB)
        let orphan_id = Uuid::new_v4();
        let mut w2 = store.begin_write(orphan_id).await.unwrap();
        w2.write_chunk(b"delete me").await.unwrap();
        w2.commit().await.unwrap();

        // Stale temp file
        let stale_id = Uuid::new_v4();
        tokio::fs::write(store.temp_path(stale_id), b"stale")
            .await
            .unwrap();

        let report = store.garbage_collect_db(&conn).await.unwrap();
        assert_eq!(report.removed_temp_files, 1);
        assert_eq!(report.removed_orphan_blobs, 1);

        assert!(store.blob_path(kept_id).is_file());
        assert!(!store.blob_path(orphan_id).exists());
        assert!(!store.temp_path(stale_id).exists());
    }
}
