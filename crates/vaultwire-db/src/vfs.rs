// SPDX-License-Identifier: MPL-2.0

//! Virtual filesystem (VFS) node CRUD, effective permission resolution,
//! view queries (`Your Files` / `Shared With You`), and ACL sharing.

use std::collections::HashSet;

use rusqlite::{params, OptionalExtension};
use uuid::Uuid;
use vaultwire_core::models::{NodeId, Permission, TeamId, UserId};
use vaultwire_core::protocol::{
    AccessEntry, NodeAccessList, NodeKind, NodeSummary, ShareTarget,
};

use super::error::DbError;
use super::identity::{log_audit, now_seconds, Connection};
use super::models::NodeRecord;
use super::schema::map_db_error;

/// Maximum folder nesting depth walked during permission inheritance or cycle checks.
const MAX_ANCESTOR_DEPTH: usize = 256;

// ------------------------------------------------------------------
// Internal row mapping & validation helpers
// ------------------------------------------------------------------

fn kind_to_str(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::File => "file",
        NodeKind::Folder => "folder",
    }
}

fn str_to_kind(s: &str) -> Result<NodeKind, DbError> {
    match s {
        "file" => Ok(NodeKind::File),
        "folder" => Ok(NodeKind::Folder),
        other => Err(DbError::Database(format!("invalid node kind: {other}"))),
    }
}

fn parse_uuid(s: &str, field: &str) -> Result<Uuid, DbError> {
    Uuid::parse_str(s).map_err(|e| DbError::Database(format!("invalid {field} UUID '{s}': {e}")))
}

fn row_to_node_record(row: &rusqlite::Row<'_>) -> Result<NodeRecord, DbError> {
    let node_id_str: String = row
        .get(0)
        .map_err(|e| DbError::Database(format!("read node_id: {e}")))?;
    let parent_id_str: Option<String> = row
        .get(1)
        .map_err(|e| DbError::Database(format!("read parent_id: {e}")))?;
    let owner_id_str: String = row
        .get(2)
        .map_err(|e| DbError::Database(format!("read owner_id: {e}")))?;
    let name: String = row
        .get(3)
        .map_err(|e| DbError::Database(format!("read name: {e}")))?;
    let kind_str: String = row
        .get(4)
        .map_err(|e| DbError::Database(format!("read kind: {e}")))?;
    let blob_id_str: Option<String> = row
        .get(5)
        .map_err(|e| DbError::Database(format!("read blob_id: {e}")))?;
    let size_bytes_i64: i64 = row
        .get(6)
        .map_err(|e| DbError::Database(format!("read size_bytes: {e}")))?;
    let created_at: i64 = row
        .get(7)
        .map_err(|e| DbError::Database(format!("read created_at: {e}")))?;
    let updated_at: i64 = row
        .get(8)
        .map_err(|e| DbError::Database(format!("read updated_at: {e}")))?;

    Ok(NodeRecord {
        node_id: parse_uuid(&node_id_str, "node_id")?,
        parent_id: parent_id_str
            .as_deref()
            .map(|s| parse_uuid(s, "parent_id"))
            .transpose()?,
        owner_id: parse_uuid(&owner_id_str, "owner_id")?,
        name,
        kind: str_to_kind(&kind_str)?,
        blob_id: blob_id_str
            .as_deref()
            .map(|s| parse_uuid(s, "blob_id"))
            .transpose()?,
        size_bytes: u64::try_from(size_bytes_i64).unwrap_or(0),
        created_at,
        updated_at,
    })
}

fn validate_node_name(name: &str) -> Result<(), DbError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(char::is_control)
    {
        return Err(DbError::InvalidParent(format!(
            "invalid node name: '{name}'"
        )));
    }
    Ok(())
}

fn node_to_summary(
    node: &NodeRecord,
    parent_override: Option<Option<NodeId>>,
    effective_permissions: Permission,
) -> NodeSummary {
    NodeSummary {
        node_id: NodeId::from_uuid(node.node_id),
        parent_id: parent_override.unwrap_or_else(|| node.parent_id.map(NodeId::from_uuid)),
        owner_id: UserId::from_uuid(node.owner_id),
        name: node.name.clone(),
        kind: node.kind,
        size_bytes: node.size_bytes,
        effective_permissions,
        created_at: node.created_at,
        updated_at: node.updated_at,
    }
}

fn map_node_write_error(e: rusqlite::Error, context: &str, name: &str) -> DbError {
    if let rusqlite::Error::SqliteFailure(sqlite_err, _) = &e
        && sqlite_err.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return DbError::DuplicateNodeName(name.to_owned());
    }
    map_db_error(e, context)
}

// ------------------------------------------------------------------
// Node lookup & CRUD
// ------------------------------------------------------------------

/// Fetches a single VFS node by its [`NodeId`].
pub fn get_node(conn: &Connection, node_id: NodeId) -> Result<NodeRecord, DbError> {
    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT node_id, parent_id, owner_id, name, kind, blob_id, size_bytes, created_at, updated_at \
             FROM nodes WHERE node_id = ?1",
        )
        .map_err(|e| map_db_error(e, "get_node prepare"))?;

    stmt.query_row(params![node_id.into_uuid().to_string()], |row| {
        Ok(row_to_node_record(row))
    })
    .optional()
    .map_err(|e| map_db_error(e, "get_node query"))?
    .transpose()?
    .ok_or_else(|| DbError::NodeNotFound(node_id.to_string()))
}

/// Fetches a [`NodeSummary`] for `node_id` after verifying `actor_id` has read access.
pub fn get_node_summary(
    conn: &Connection,
    actor_id: UserId,
    node_id: NodeId,
) -> Result<NodeSummary, DbError> {
    let perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !perms.can_read() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} cannot read node {node_id}"
        )));
    }
    let node = get_node(conn, node_id)?;
    Ok(node_to_summary(&node, None, perms))
}

/// Creates a new virtual folder owned by `actor_id`.
///
/// When `parent_id` is `Some`, verifies that the parent exists, is a folder,
/// and `actor_id` holds `Permission::WRITE` on it.
pub fn create_folder(
    conn: &mut Connection,
    actor_id: UserId,
    parent_id: Option<NodeId>,
    name: &str,
) -> Result<NodeRecord, DbError> {
    create_node_inner(conn, actor_id, parent_id, name, NodeKind::Folder, None, 0)
}

/// Creates a new virtual file node backed by `blob_id` and owned by `actor_id`.
///
/// When `parent_id` is `Some`, verifies that the parent exists, is a folder,
/// and `actor_id` holds `Permission::WRITE` on it.
pub fn create_file_node(
    conn: &mut Connection,
    actor_id: UserId,
    parent_id: Option<NodeId>,
    name: &str,
    blob_id: Uuid,
    size_bytes: u64,
) -> Result<NodeRecord, DbError> {
    create_node_inner(
        conn,
        actor_id,
        parent_id,
        name,
        NodeKind::File,
        Some(blob_id),
        size_bytes,
    )
}

fn create_node_inner(
    conn: &mut Connection,
    actor_id: UserId,
    parent_id: Option<NodeId>,
    name: &str,
    kind: NodeKind,
    blob_id: Option<Uuid>,
    size_bytes: u64,
) -> Result<NodeRecord, DbError> {
    validate_node_name(name)?;

    if let Some(pid) = parent_id {
        let parent = get_node(conn, pid)?;
        if parent.kind != NodeKind::Folder {
            return Err(DbError::InvalidParent(format!(
                "parent {pid} is not a folder"
            )));
        }
        let perms = resolve_effective_permissions(conn, actor_id, pid)?;
        if !perms.can_write() {
            return Err(DbError::PermissionDenied(format!(
                "user {actor_id} cannot write to folder {pid}"
            )));
        }
    }

    let now = now_seconds();
    let node_id = Uuid::new_v4();
    let size_i64 = i64::try_from(size_bytes).unwrap_or(i64::MAX);

    conn.inner_mut()
        .execute(
            "INSERT INTO nodes (node_id, parent_id, owner_id, name, kind, blob_id, size_bytes, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                node_id.to_string(),
                parent_id.map(|p| p.into_uuid().to_string()),
                actor_id.into_uuid().to_string(),
                name,
                kind_to_str(kind),
                blob_id.map(|b| b.to_string()),
                size_i64,
                now,
                now,
            ],
        )
        .map_err(|e| map_node_write_error(e, "create_node", name))?;

    Ok(NodeRecord {
        node_id,
        parent_id: parent_id.map(NodeId::into_uuid),
        owner_id: actor_id.into_uuid(),
        name: name.to_owned(),
        kind,
        blob_id,
        size_bytes,
        created_at: now,
        updated_at: now,
    })
}

/// Renames an existing node. Requires `Permission::WRITE` on the node.
pub fn rename_node(
    conn: &mut Connection,
    actor_id: UserId,
    node_id: NodeId,
    new_name: &str,
) -> Result<NodeRecord, DbError> {
    validate_node_name(new_name)?;
    let perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !perms.can_write() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} cannot rename node {node_id}"
        )));
    }

    let now = now_seconds();
    let affected = conn
        .inner_mut()
        .execute(
            "UPDATE nodes SET name = ?1, updated_at = ?2 WHERE node_id = ?3",
            params![new_name, now, node_id.into_uuid().to_string()],
        )
        .map_err(|e| map_node_write_error(e, "rename_node", new_name))?;

    if affected == 0 {
        return Err(DbError::NodeNotFound(node_id.to_string()));
    }
    get_node(conn, node_id)
}

/// Moves a node to `new_parent_id` (or root when `None`).
///
/// Requires `Permission::WRITE` on both `node_id` and `new_parent_id` (when `Some`),
/// and rejects cycles where a folder is moved into itself or one of its descendants.
pub fn move_node(
    conn: &mut Connection,
    actor_id: UserId,
    node_id: NodeId,
    new_parent_id: Option<NodeId>,
) -> Result<NodeRecord, DbError> {
    let node = get_node(conn, node_id)?;
    let perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !perms.can_write() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} cannot move node {node_id}"
        )));
    }

    if let Some(target_pid) = new_parent_id {
        if target_pid == node_id {
            return Err(DbError::InvalidParent(
                "cannot move a folder into itself".to_owned(),
            ));
        }
        let target_parent = get_node(conn, target_pid)?;
        if target_parent.kind != NodeKind::Folder {
            return Err(DbError::InvalidParent(format!(
                "destination {target_pid} is not a folder"
            )));
        }
        let dest_perms = resolve_effective_permissions(conn, actor_id, target_pid)?;
        if !dest_perms.can_write() {
            return Err(DbError::PermissionDenied(format!(
                "user {actor_id} cannot write to destination folder {target_pid}"
            )));
        }

        // Prevent cycles: walk up from target_pid and ensure we never hit node_id.
        let mut cursor = target_parent.parent_id.map(NodeId::from_uuid);
        let mut depth = 0;
        while let Some(curr) = cursor {
            if curr == node_id {
                return Err(DbError::InvalidParent(
                    "cannot move a folder into its own descendant".to_owned(),
                ));
            }
            depth += 1;
            if depth >= MAX_ANCESTOR_DEPTH {
                return Err(DbError::InvalidParent(
                    "maximum folder nesting depth exceeded".to_owned(),
                ));
            }
            let curr_node = get_node(conn, curr)?;
            cursor = curr_node.parent_id.map(NodeId::from_uuid);
        }
    }

    let now = now_seconds();
    conn.inner_mut()
        .execute(
            "UPDATE nodes SET parent_id = ?1, updated_at = ?2 WHERE node_id = ?3",
            params![
                new_parent_id.map(|p| p.into_uuid().to_string()),
                now,
                node_id.into_uuid().to_string(),
            ],
        )
        .map_err(|e| map_node_write_error(e, "move_node", &node.name))?;

    get_node(conn, node_id)
}

/// Deletes a node (and cascades to its descendants and ACL entries).
///
/// Requires `Permission::DELETE` on the node.
pub fn delete_node(
    conn: &mut Connection,
    actor_id: UserId,
    node_id: NodeId,
) -> Result<(), DbError> {
    let perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !perms.can_delete() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} cannot delete node {node_id}"
        )));
    }

    let affected = conn
        .inner_mut()
        .execute(
            "DELETE FROM nodes WHERE node_id = ?1",
            params![node_id.into_uuid().to_string()],
        )
        .map_err(|e| map_db_error(e, "delete_node"))?;

    if affected == 0 {
        return Err(DbError::NodeNotFound(node_id.to_string()));
    }
    log_audit(
        conn,
        Some(actor_id.into_uuid()),
        "node.deleted",
        Some(format!("deleted node {node_id}")),
    );
    Ok(())
}

// ------------------------------------------------------------------
// Effective permission resolution
// ------------------------------------------------------------------

/// Resolves the effective [`Permission`] bitflags for `user_id` on `node_id`.
///
/// Combines:
/// 1. Full permissions (`Permission::all()`) if `user_id` owns `node_id` or any ancestor.
/// 2. Direct user grants in `node_permissions` on `node_id` and all its ancestors.
/// 3. Team grants in `node_permissions` (for any team `user_id` belongs to) on
///    `node_id` and all its ancestors.
pub fn resolve_effective_permissions(
    conn: &Connection,
    user_id: UserId,
    node_id: NodeId,
) -> Result<Permission, DbError> {
    let mut visited = HashSet::new();
    let mut current_id = Some(node_id);
    let mut effective = Permission::empty();
    let user_uuid_str = user_id.into_uuid().to_string();

    while let Some(nid) = current_id {
        if !visited.insert(nid) || visited.len() > MAX_ANCESTOR_DEPTH {
            break;
        }
        let node = get_node(conn, nid)?;
        if node.owner_id == user_id.into_uuid() {
            return Ok(Permission::all());
        }

        let direct_and_team_perms = query_direct_and_team_grants(conn, &user_uuid_str, nid)?;
        effective = effective.merge(direct_and_team_perms);
        current_id = node.parent_id.map(NodeId::from_uuid);
    }

    Ok(effective)
}

fn query_direct_and_team_grants(
    conn: &Connection,
    user_uuid_str: &str,
    node_id: NodeId,
) -> Result<Permission, DbError> {
    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT np.permissions_mask
             FROM node_permissions np
             WHERE np.node_id = ?1
               AND (
                   np.target_user_id = ?2
                   OR np.target_team_id IN (
                       SELECT tm.team_id FROM team_members tm WHERE tm.user_id = ?2
                   )
               )",
        )
        .map_err(|e| map_db_error(e, "query_direct_and_team_grants prepare"))?;

    let rows = stmt
        .query_map(
            params![node_id.into_uuid().to_string(), user_uuid_str],
            |row| row.get::<_, u32>(0),
        )
        .map_err(|e| map_db_error(e, "query_direct_and_team_grants query"))?;

    let mut mask = Permission::empty();
    for r in rows {
        let m = r.map_err(|e| map_db_error(e, "query_direct_and_team_grants row"))?;
        mask = mask.merge(Permission::from_mask(m));
    }
    Ok(mask)
}

// ------------------------------------------------------------------
// View queries: Your Files & Shared With You
// ------------------------------------------------------------------

/// Lists folders and files owned by `user_id` inside `parent_id` (or root when `None`).
///
/// Results are ordered with folders first, then files, sorted by name.
pub fn list_your_files(
    conn: &Connection,
    user_id: UserId,
    parent_id: Option<NodeId>,
) -> Result<Vec<NodeSummary>, DbError> {
    if let Some(pid) = parent_id {
        let parent = get_node(conn, pid)?;
        if parent.owner_id != user_id.into_uuid() {
            return Err(DbError::PermissionDenied(format!(
                "user {user_id} does not own folder {pid}"
            )));
        }
        if parent.kind != NodeKind::Folder {
            return Err(DbError::InvalidParent(format!(
                "node {pid} is not a folder"
            )));
        }
    }

    let owner_str = user_id.into_uuid().to_string();
    let mut records = Vec::new();

    if let Some(pid) = parent_id {
        let mut stmt = conn
            .inner()
            .prepare(
                "SELECT node_id, parent_id, owner_id, name, kind, blob_id, size_bytes, created_at, updated_at
                 FROM nodes
                 WHERE owner_id = ?1 AND parent_id = ?2
                 ORDER BY CASE kind WHEN 'folder' THEN 0 ELSE 1 END, name COLLATE NOCASE ASC",
            )
            .map_err(|e| map_db_error(e, "list_your_files prepare"))?;

        let rows = stmt
            .query_map(params![owner_str, pid.into_uuid().to_string()], |row| {
                Ok(row_to_node_record(row))
            })
            .map_err(|e| map_db_error(e, "list_your_files query"))?;

        for r in rows {
            records.push(r.map_err(|e| map_db_error(e, "list_your_files row"))??);
        }
    } else {
        let mut stmt = conn
            .inner()
            .prepare(
                "SELECT node_id, parent_id, owner_id, name, kind, blob_id, size_bytes, created_at, updated_at
                 FROM nodes
                 WHERE owner_id = ?1 AND parent_id IS NULL
                 ORDER BY CASE kind WHEN 'folder' THEN 0 ELSE 1 END, name COLLATE NOCASE ASC",
            )
            .map_err(|e| map_db_error(e, "list_your_files root prepare"))?;

        let rows = stmt
            .query_map(params![owner_str], |row| Ok(row_to_node_record(row)))
            .map_err(|e| map_db_error(e, "list_your_files root query"))?;

        for r in rows {
            records.push(r.map_err(|e| map_db_error(e, "list_your_files root row"))??);
        }
    }

    Ok(records
        .iter()
        .map(|n| node_to_summary(n, None, Permission::all()))
        .collect())
}

/// Lists shared folders and standalone shared files for `user_id`.
///
/// - When `parent_id` is `None` (top level of `Shared With You`), returns every
///   non-owned node for which `user_id` has `Permission::READ` **and** no ancestor
///   folder is readable by `user_id`. Standalone shared files inside unshared
///   parent folders are surfaced here with `parent_id = None`, while children of
///   already-shared folders are not duplicated at the top level.
/// - When `parent_id` is `Some(pid)`, verifies `user_id` has `Permission::READ`
///   on folder `pid` and lists its readable direct children.
pub fn list_shared_with_you(
    conn: &Connection,
    user_id: UserId,
    parent_id: Option<NodeId>,
) -> Result<Vec<NodeSummary>, DbError> {
    if let Some(pid) = parent_id {
        let parent = get_node(conn, pid)?;
        if parent.kind != NodeKind::Folder {
            return Err(DbError::InvalidParent(format!(
                "node {pid} is not a folder"
            )));
        }
        let parent_perms = resolve_effective_permissions(conn, user_id, pid)?;
        if !parent_perms.can_read() {
            return Err(DbError::PermissionDenied(format!(
                "user {user_id} cannot read shared folder {pid}"
            )));
        }

        let mut stmt = conn
            .inner()
            .prepare(
                "SELECT node_id, parent_id, owner_id, name, kind, blob_id, size_bytes, created_at, updated_at
                 FROM nodes
                 WHERE parent_id = ?1
                 ORDER BY CASE kind WHEN 'folder' THEN 0 ELSE 1 END, name COLLATE NOCASE ASC",
            )
            .map_err(|e| map_db_error(e, "list_shared_with_you children prepare"))?;

        let rows = stmt
            .query_map(params![pid.into_uuid().to_string()], |row| {
                Ok(row_to_node_record(row))
            })
            .map_err(|e| map_db_error(e, "list_shared_with_you children query"))?;

        let mut summaries = Vec::new();
        for r in rows {
            let node = r.map_err(|e| map_db_error(e, "list_shared_with_you child row"))??;
            let nid = NodeId::from_uuid(node.node_id);
            let perms = resolve_effective_permissions(conn, user_id, nid)?;
            if perms.can_read() {
                summaries.push(node_to_summary(&node, None, perms));
            }
        }
        return Ok(summaries);
    }

    // Top-level Shared With You:
    // Find all non-owned nodes with a direct or team permission grant for `user_id`.
    let user_str = user_id.into_uuid().to_string();
    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT DISTINCT n.node_id, n.parent_id, n.owner_id, n.name, n.kind, n.blob_id, n.size_bytes, n.created_at, n.updated_at
             FROM nodes n
             INNER JOIN node_permissions np ON np.node_id = n.node_id
             WHERE n.owner_id != ?1
               AND (
                   np.target_user_id = ?1
                   OR np.target_team_id IN (
                       SELECT tm.team_id FROM team_members tm WHERE tm.user_id = ?1
                   )
               )
             ORDER BY CASE n.kind WHEN 'folder' THEN 0 ELSE 1 END, n.name COLLATE NOCASE ASC",
        )
        .map_err(|e| map_db_error(e, "list_shared_with_you top prepare"))?;

    let rows = stmt
        .query_map(params![user_str], |row| Ok(row_to_node_record(row)))
        .map_err(|e| map_db_error(e, "list_shared_with_you top query"))?;

    let mut candidates = Vec::new();
    for r in rows {
        candidates.push(r.map_err(|e| map_db_error(e, "list_shared_with_you top row"))??);
    }

    let mut summaries = Vec::new();
    for node in candidates {
        let nid = NodeId::from_uuid(node.node_id);
        let perms = resolve_effective_permissions(conn, user_id, nid)?;
        if !perms.can_read() {
            continue;
        }

        // Only surface at the top level if NO ancestor is already readable by user_id.
        let has_readable_ancestor = match node.parent_id {
            Some(pid) => resolve_effective_permissions(conn, user_id, NodeId::from_uuid(pid))
                .map(|p| p.can_read())
                .unwrap_or(false),
            None => false,
        };
        if has_readable_ancestor {
            continue;
        }

        // Surfaced at the view root, so parent_id is None in the summary.
        summaries.push(node_to_summary(&node, Some(None), perms));
    }

    Ok(summaries)
}

// ------------------------------------------------------------------
// Access list & sharing mutations
// ------------------------------------------------------------------

/// Returns the full [`NodeAccessList`] (owner + direct user/team grants) for `node_id`.
///
/// Requires `actor_id` to be the owner or hold `Permission::SHARE` on `node_id`.
pub fn get_node_access_list(
    conn: &Connection,
    actor_id: UserId,
    node_id: NodeId,
) -> Result<NodeAccessList, DbError> {
    let node = get_node(conn, node_id)?;
    let perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !perms.can_share() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} cannot inspect access list for node {node_id}"
        )));
    }

    let owner_name: String = conn
        .inner()
        .query_row(
            "SELECT name FROM users WHERE id = ?1",
            params![node.owner_id.to_string()],
            |row| row.get(0),
        )
        .map_err(|e| map_db_error(e, "get_node_access_list owner"))?;

    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT np.target_user_id, u.name, np.target_team_id, t.name, np.permissions_mask
             FROM node_permissions np
             LEFT JOIN users u ON np.target_user_id = u.id
             LEFT JOIN teams t ON np.target_team_id = t.id
             WHERE np.node_id = ?1",
        )
        .map_err(|e| map_db_error(e, "get_node_access_list entries prepare"))?;

    let rows = stmt
        .query_map(params![node_id.into_uuid().to_string()], |row| {
            let uid: Option<String> = row.get(0)?;
            let uname: Option<String> = row.get(1)?;
            let tid: Option<String> = row.get(2)?;
            let tname: Option<String> = row.get(3)?;
            let mask: u32 = row.get(4)?;
            Ok((uid, uname, tid, tname, mask))
        })
        .map_err(|e| map_db_error(e, "get_node_access_list entries query"))?;

    let mut entries = Vec::new();
    for r in rows {
        let (uid, uname, tid, tname, mask) =
            r.map_err(|e| map_db_error(e, "get_node_access_list row"))?;
        let permissions = Permission::from_mask(mask);

        if let (Some(u), Some(name)) = (uid, uname) {
            let target_uid = UserId::from_uuid(parse_uuid(&u, "target_user_id")?);
            entries.push(AccessEntry {
                target: ShareTarget::User(target_uid),
                display_name: name,
                permissions,
            });
        } else if let (Some(t), Some(name)) = (tid, tname) {
            let target_tid = TeamId::from_uuid(parse_uuid(&t, "target_team_id")?);
            entries.push(AccessEntry {
                target: ShareTarget::Team(target_tid),
                display_name: name,
                permissions,
            });
        }
    }

    Ok(NodeAccessList {
        node_id,
        owner_id: UserId::from_uuid(node.owner_id),
        owner_name,
        entries,
    })
}

/// Grants or updates `permissions` for `target` on `node_id`.
///
/// Requires `actor_id` to be the owner or hold `Permission::SHARE` on `node_id`.
pub fn grant_access(
    conn: &mut Connection,
    actor_id: UserId,
    node_id: NodeId,
    target: ShareTarget,
    permissions: Permission,
) -> Result<(), DbError> {
    let _node = get_node(conn, node_id)?;
    let actor_perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !actor_perms.can_share() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} lacks SHARE permission on node {node_id}"
        )));
    }

    let id = Uuid::new_v4().to_string();
    let node_str = node_id.into_uuid().to_string();
    let mask = permissions.as_mask();

    match target {
        ShareTarget::User(target_uid) => {
            let exists: Option<String> = conn
                .inner()
                .query_row(
                    "SELECT id FROM users WHERE id = ?1",
                    params![target_uid.into_uuid().to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| map_db_error(e, "grant_access user check"))?;
            if exists.is_none() {
                return Err(DbError::UserNotFound(target_uid.to_string()));
            }

            conn.inner_mut()
                .execute(
                    "INSERT INTO node_permissions (id, node_id, target_user_id, target_team_id, permissions_mask)
                     VALUES (?1, ?2, ?3, NULL, ?4)
                     ON CONFLICT(node_id, target_user_id) WHERE target_user_id IS NOT NULL
                     DO UPDATE SET permissions_mask = excluded.permissions_mask",
                    params![id, node_str, target_uid.into_uuid().to_string(), mask],
                )
                .map_err(|e| map_db_error(e, "grant_access user upsert"))?;
        }
        ShareTarget::Team(target_tid) => {
            let exists: Option<String> = conn
                .inner()
                .query_row(
                    "SELECT id FROM teams WHERE id = ?1",
                    params![target_tid.into_uuid().to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| map_db_error(e, "grant_access team check"))?;
            if exists.is_none() {
                return Err(DbError::TeamNotFound(target_tid.to_string()));
            }

            conn.inner_mut()
                .execute(
                    "INSERT INTO node_permissions (id, node_id, target_user_id, target_team_id, permissions_mask)
                     VALUES (?1, ?2, NULL, ?3, ?4)
                     ON CONFLICT(node_id, target_team_id) WHERE target_team_id IS NOT NULL
                     DO UPDATE SET permissions_mask = excluded.permissions_mask",
                    params![id, node_str, target_tid.into_uuid().to_string(), mask],
                )
                .map_err(|e| map_db_error(e, "grant_access team upsert"))?;
        }
    }

    log_audit(
        conn,
        Some(actor_id.into_uuid()),
        "node.access_granted",
        Some(format!("granted {mask} on {node_id}")),
    );
    Ok(())
}

/// Revokes direct or team access for `target` on `node_id`.
///
/// Requires `actor_id` to be the owner or hold `Permission::SHARE` on `node_id`.
pub fn revoke_access(
    conn: &mut Connection,
    actor_id: UserId,
    node_id: NodeId,
    target: ShareTarget,
) -> Result<(), DbError> {
    let _node = get_node(conn, node_id)?;
    let actor_perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !actor_perms.can_share() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} lacks SHARE permission on node {node_id}"
        )));
    }

    let node_str = node_id.into_uuid().to_string();
    match target {
        ShareTarget::User(target_uid) => {
            conn.inner_mut()
                .execute(
                    "DELETE FROM node_permissions WHERE node_id = ?1 AND target_user_id = ?2",
                    params![node_str, target_uid.into_uuid().to_string()],
                )
                .map_err(|e| map_db_error(e, "revoke_access user"))?;
        }
        ShareTarget::Team(target_tid) => {
            conn.inner_mut()
                .execute(
                    "DELETE FROM node_permissions WHERE node_id = ?1 AND target_team_id = ?2",
                    params![node_str, target_tid.into_uuid().to_string()],
                )
                .map_err(|e| map_db_error(e, "revoke_access team"))?;
        }
    }

    log_audit(
        conn,
        Some(actor_id.into_uuid()),
        "node.access_revoked",
        Some(format!("revoked access on {node_id}")),
    );
    Ok(())
}

/// Returns the set of all `blob_id` UUIDs currently referenced by file nodes.
///
/// Used by the server's blob garbage collector to identify unreferenced blobs.
pub fn list_all_blob_ids(conn: &Connection) -> Result<HashSet<Uuid>, DbError> {
    let mut stmt = conn
        .inner()
        .prepare("SELECT blob_id FROM nodes WHERE blob_id IS NOT NULL")
        .map_err(|e| map_db_error(e, "list_all_blob_ids prepare"))?;

    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| map_db_error(e, "list_all_blob_ids query"))?;

    let mut ids = HashSet::new();
    for r in rows {
        let s = r.map_err(|e| map_db_error(e, "list_all_blob_ids row"))?;
        ids.insert(parse_uuid(&s, "blob_id")?);
    }
    Ok(ids)
}

/// Updates the backing `blob_id` and `size_bytes` for an existing file node.
///
/// Requires `Permission::WRITE` on `node_id` and verifies the node is a file.
pub fn update_file_blob(
    conn: &mut Connection,
    actor_id: UserId,
    node_id: NodeId,
    new_blob_id: Uuid,
    new_size_bytes: u64,
) -> Result<NodeRecord, DbError> {
    let node = get_node(conn, node_id)?;
    if node.kind != NodeKind::File {
        return Err(DbError::InvalidParent(format!(
            "node {node_id} is not a file"
        )));
    }
    let perms = resolve_effective_permissions(conn, actor_id, node_id)?;
    if !perms.can_write() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} cannot write to file {node_id}"
        )));
    }

    let now = now_seconds();
    let size_i64 = i64::try_from(new_size_bytes).unwrap_or(i64::MAX);
    conn.inner_mut()
        .execute(
            "UPDATE nodes SET blob_id = ?1, size_bytes = ?2, updated_at = ?3 WHERE node_id = ?4",
            params![
                new_blob_id.to_string(),
                size_i64,
                now,
                node_id.into_uuid().to_string(),
            ],
        )
        .map_err(|e| map_db_error(e, "update_file_blob"))?;

    get_node(conn, node_id)
}
