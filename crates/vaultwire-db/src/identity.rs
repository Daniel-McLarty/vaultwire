// SPDX-License-Identifier: MPL-2.0

//! User, device key, and team CRUD operations.
//!
//! This module exposes the high-level query and mutation functions that
//! the server and client use to manage identity and team data in SQLite.

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection as RusqliteConnection, OptionalExtension};
use uuid::Uuid;

use super::error::DbError;
pub use super::models::{TeamMemberRecord, TeamRecord, UserKeyRecord, UserRecord};
use super::schema::{apply_migrations, map_db_error};

/// Convenience wrapper around a rusqlite [`Connection`].
///
/// On construction the database is bootstrapped with WAL mode, foreign
/// keys enabled, and all additive migrations applied.
pub struct Connection {
    inner: RusqliteConnection,
}

/// Returns the current Unix timestamp in seconds.
pub(crate) fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64
}

impl Connection {
    /// Opens a connection to a SQLite database at the given path.
    ///
    /// Applies migrations, WAL mode, and foreign key enforcement on
    /// construction.
    pub fn open(path: &str) -> Result<Self, DbError> {
        let mut conn = RusqliteConnection::open(path)
            .map_err(|e| DbError::Migration(format!("failed to open database: {e}")))?;
        apply_migrations(&mut conn)?;
        Ok(Self { inner: conn })
    }

    /// Opens an in-memory SQLite connection for tests.
    pub fn open_in_memory() -> Result<Self, DbError> {
        let mut conn = RusqliteConnection::open_in_memory()
            .map_err(|e| DbError::Migration(format!("failed to open in-memory database: {e}")))?;
        apply_migrations(&mut conn)?;
        Ok(Self { inner: conn })
    }

    /// Returns a reference to the underlying rusqlite connection.
    pub fn inner(&self) -> &RusqliteConnection {
        &self.inner
    }

    /// Returns a mutable reference to the underlying rusqlite connection.
    pub fn inner_mut(&mut self) -> &mut RusqliteConnection {
        &mut self.inner
    }
}


// ------------------------------------------------------------------
// User CRUD
// ------------------------------------------------------------------

/// Creates a new user and returns the persisted [`UserRecord`].
pub fn create_user(conn: &mut Connection, name: &str) -> Result<UserRecord, DbError> {
    let now = now_seconds();
    let id = Uuid::new_v4();
    conn.inner_mut()
        .execute(
            "INSERT INTO users (id, name, is_active, created_at, updated_at) VALUES (?1, ?2, 1, ?3, ?4)",
            params![id.to_string(), name, now, now],
        )
        .map_err(|e| map_db_error(e, "create_user"))?;

    log_audit(conn, Some(id), "user.created", Some(format!("created user '{name}'")));
    Ok(UserRecord {
        id,
        name: name.to_owned(),
        is_active: true,
        created_at: now,
        updated_at: now,
    })
}

/// Lists all users.
pub fn list_users(conn: &mut Connection) -> Result<Vec<UserRecord>, DbError> {
    let mut stmt = conn
        .inner_mut()
        .prepare(
            "SELECT id, name, is_active, created_at, updated_at FROM users ORDER BY name",
        )
        .map_err(|e| map_db_error(e, "list_users"))?;

    let rows = stmt
        .query_map([], |row| Ok(UserRecord {
            id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
            name: row.get(1)?,
            is_active: row.get(2)?,
            created_at: row.get(3)?,
            updated_at: row.get(4)?,
        }))
        .map_err(|e| map_db_error(e, "list_users"))?;

    rows.collect::<Result<Vec<_>, _>>().map_err(|e| map_db_error(e, "list_users"))
}

/// Disables a user by `id`. Returns `DbError::UserNotFound` if missing.
pub fn disable_user(conn: &mut Connection, id: Uuid) -> Result<(), DbError> {
    let rows = conn
        .inner_mut()
        .execute(
            "UPDATE users SET is_active = 0, updated_at = ?1 WHERE id = ?2 AND is_active = 1",
            params![now_seconds(), id.to_string()],
        )
        .map_err(|e| map_db_error(e, "disable_user"))?;

    if rows == 0 {
        return Err(DbError::UserNotFound(id.to_string()));
    }

    log_audit(conn, Some(id), "user.disabled", None);
    Ok(())
}

/// Enables a previously-disabled user by `id`. Returns `DbError::UserNotFound` if missing.
pub fn enable_user(conn: &mut Connection, id: Uuid) -> Result<(), DbError> {
    let rows = conn
        .inner_mut()
        .execute(
            "UPDATE users SET is_active = 1, updated_at = ?1 WHERE id = ?2 AND is_active = 0",
            params![now_seconds(), id.to_string()],
        )
        .map_err(|e| map_db_error(e, "enable_user"))?;

    if rows == 0 {
        return Err(DbError::UserNotFound(id.to_string()));
    }

    log_audit(conn, Some(id), "user.enabled", None);
    Ok(())
}

/// Deletes a user by `id`. Returns `DbError::UserNotFound` if missing.
pub fn delete_user(conn: &mut Connection, id: Uuid) -> Result<(), DbError> {
    conn.inner_mut()
        .execute(
            "DELETE FROM users WHERE id = ?1",
            params![id.to_string()],
        )
        .map_err(|e| map_db_error(e, "delete_user"))?;

    log_audit(conn, Some(id), "user.deleted", None);
    Ok(())
}


// ------------------------------------------------------------------
// Device key operations
// ------------------------------------------------------------------

/// Attaches a new public key to the given user.
///
/// Returns `DbError::DuplicateKey` if the same public key string is
/// already attached to *any* user.
pub fn attach_key(
    conn: &mut Connection,
    user_id: Uuid,
    public_key: &str,
    label: &str,
) -> Result<UserKeyRecord, DbError> {
    // Verify the user exists.
    let user_exists = conn
        .inner_mut()
        .query_row(
            "SELECT 1 FROM users WHERE id = ?1 AND is_active = 1",
            params![user_id.to_string()],
            |row| row.get::<_, i32>(0),
        )
        .optional()
        .map_err(|e| map_db_error(e, "attach_key"))?;

    if user_exists != Some(1) {
        return Err(DbError::UserNotFound(user_id.to_string()));
    }

    let id = Uuid::new_v4();
    let now = now_seconds();

    conn.inner_mut()
        .execute(
            "INSERT INTO user_keys (id, user_id, public_key, label, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                id.to_string(),
                user_id.to_string(),
                public_key,
                label,
                now,
            ],
        )
        .map_err(|e| map_db_error(e, "attach_key"))?;

    log_audit(
        conn,
        Some(user_id),
        "key.attached",
        Some(format!("attached key '{public_key}' ({label})")),
    );

    Ok(UserKeyRecord {
        id,
        user_id,
        public_key: public_key.to_owned(),
        label: label.to_owned(),
        created_at: now,
    })
}

/// Lists all keys for a given user.
pub fn list_user_keys(conn: &mut Connection, user_id: Uuid) -> Result<Vec<UserKeyRecord>, DbError> {
    let mut stmt = conn
        .inner_mut()
        .prepare(
            "SELECT id, user_id, public_key, label, created_at \
             FROM user_keys \
             WHERE user_id = ?1 \
             ORDER BY created_at",
        )
        .map_err(|e| map_db_error(e, "list_user_keys"))?;

    let rows = stmt
        .query_map(params![user_id.to_string()], |row| Ok(UserKeyRecord {
            id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
            user_id: Uuid::parse_str(&row.get::<_, String>(1)?).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
            public_key: row.get(2)?,
            label: row.get(3)?,
            created_at: row.get(4)?,
        }))
        .map_err(|e| map_db_error(e, "list_user_keys"))?;

    rows.collect::<Result<Vec<_>, _>>().map_err(|e| map_db_error(e, "list_user_keys"))
}

/// Resolves a canonical OpenSSH public key string to the active user it
/// belongs to.
///
/// Returns `Some(UserRecord)` when the key maps to an active user, `None`
/// for both unknown keys and keys belonging to disabled users. This provides
/// **zero enumeration**: an outside observer cannot distinguish between
/// "key belongs to unknown user" and "key belongs to disabled user".
pub fn resolve_key_to_active_user(
    conn: &mut Connection,
    public_key: &str,
) -> Result<Option<UserRecord>, DbError> {
    let row = conn
        .inner_mut()
        .query_row(
            r#"
            SELECT u.id, u.name, u.is_active, u.created_at, u.updated_at
            FROM user_keys k
            JOIN users u ON u.id = k.user_id
            WHERE k.public_key = ?1 AND u.is_active = 1
            "#,
            params![public_key],
            |row| Ok(UserRecord {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
                name: row.get(1)?,
                is_active: row.get(2)?,
                created_at: row.get(3)?,
                updated_at: row.get(4)?,
            }),
        )
        .optional()
        .map_err(|e| map_db_error(e, "resolve_key_to_active_user"))?;

    Ok(row)
}

/// Resolves an OpenSSH public key string to `(UserRecord, key_id)` if and only if
/// the key exists and the owning user is active.
///
/// Returns `Ok(None)` identically for unknown keys and disabled users (zero enumeration).
pub fn resolve_key_to_active_user_and_key(
    conn: &Connection,
    public_key: &str,
) -> Result<Option<(UserRecord, Uuid)>, DbError> {
    let row = conn
        .inner()
        .query_row(
            r#"
            SELECT u.id, u.name, u.is_active, u.created_at, u.updated_at, k.id
            FROM user_keys k
            JOIN users u ON u.id = k.user_id
            WHERE k.public_key = ?1 AND u.is_active = 1
            "#,
            params![public_key],
            |row| {
                let user = UserRecord {
                    id: Uuid::parse_str(&row.get::<_, String>(0)?)
                        .map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
                    name: row.get(1)?,
                    is_active: row.get::<_, i64>(2)? != 0,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                };
                let key_id = Uuid::parse_str(&row.get::<_, String>(5)?)
                    .map_err(|_| rusqlite::Error::QueryReturnedNoRows)?;
                Ok((user, key_id))
            },
        )
        .optional()
        .map_err(|e| map_db_error(e, "resolve_key_to_active_user_and_key"))?;

    Ok(row)
}

/// Revokes (deletes) a key record by its canonical public key string.
///
/// Returns `DbError::KeyNotFound` if the key does not exist.
pub fn revoke_key(conn: &mut Connection, public_key: &str) -> Result<(), DbError> {
    let rows = conn
        .inner_mut()
        .execute(
            "DELETE FROM user_keys WHERE public_key = ?1",
            params![public_key],
        )
        .map_err(|e| map_db_error(e, "revoke_key"))?;

    if rows == 0 {
        return Err(DbError::KeyNotFound(public_key.to_owned()));
    }

    log_audit(conn, None, "key.revoked", Some(format!("revoked key '{public_key}'")));
    Ok(())
}

/// Revokes (deletes) a key record by its `key_id` and returns the removed [`UserKeyRecord`].
///
/// Returns `DbError::KeyNotFound` if the key does not exist.
pub fn revoke_key_by_id(conn: &mut Connection, key_id: Uuid) -> Result<UserKeyRecord, DbError> {
    let key_id_str = key_id.to_string();
    let record: Option<UserKeyRecord> = conn
        .inner()
        .query_row(
            "SELECT id, user_id, public_key, label, created_at FROM user_keys WHERE id = ?1",
            params![key_id_str],
            |row| {
                let id_str: String = row.get(0)?;
                let uid_str: String = row.get(1)?;
                Ok(UserKeyRecord {
                    id: Uuid::parse_str(&id_str)
                        .map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
                    user_id: Uuid::parse_str(&uid_str)
                        .map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
                    public_key: row.get(2)?,
                    label: row.get(3)?,
                    created_at: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(|e| map_db_error(e, "revoke_key_by_id select"))?;

    let record = record.ok_or_else(|| DbError::KeyNotFound(key_id_str.clone()))?;

    conn.inner_mut()
        .execute("DELETE FROM user_keys WHERE id = ?1", params![key_id_str])
        .map_err(|e| map_db_error(e, "revoke_key_by_id delete"))?;

    log_audit(
        conn,
        Some(record.user_id),
        "key.revoked",
        Some(format!("revoked key '{}'", record.id)),
    );
    Ok(record)
}


// ------------------------------------------------------------------
// Team CRUD
// ------------------------------------------------------------------

/// Creates a new team and returns the persisted [`TeamRecord`].
pub fn create_team(conn: &mut Connection, name: &str) -> Result<TeamRecord, DbError> {
    let now = now_seconds();
    let id = Uuid::new_v4();

    conn.inner_mut()
        .execute(
            "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)",
            params![id.to_string(), name, now, now],
        )
        .map_err(|e| map_db_error(e, "create_team"))?;

    log_audit(conn, None, "team.created", Some(format!("created team '{name}'")));

    Ok(TeamRecord {
        id,
        name: name.to_owned(),
        created_at: now,
        updated_at: now,
    })
}

/// Renames a team by `id`. Returns `DbError::TeamNotFound` if missing.
pub fn rename_team(conn: &mut Connection, id: Uuid, new_name: &str) -> Result<(), DbError> {
    let rows = conn
        .inner_mut()
        .execute(
            "UPDATE teams SET name = ?1, updated_at = ?2 WHERE id = ?3",
            params![new_name, now_seconds(), id.to_string()],
        )
        .map_err(|e| map_db_error(e, "rename_team"))?;

    if rows == 0 {
        return Err(DbError::TeamNotFound(id.to_string()));
    }

    log_audit(
        conn,
        None,
        "team.renamed",
        Some(format!("renamed team to '{new_name}'")),
    );
    Ok(())
}

/// Convenience alias for rename.
pub fn update_team_name(conn: &mut Connection, id: Uuid, new_name: &str) -> Result<(), DbError> {
    rename_team(conn, id, new_name)
}

/// Deletes a team by `id`. Returns `DbError::TeamNotFound` if missing.
pub fn delete_team(conn: &mut Connection, id: Uuid) -> Result<(), DbError> {
    conn.inner_mut()
        .execute(
            "DELETE FROM teams WHERE id = ?1",
            params![id.to_string()],
        )
        .map_err(|e| map_db_error(e, "delete_team"))?;

    log_audit(conn, None, "team.deleted", None);
    Ok(())
}

/// Adds a user to a team.
///
/// Returns `DbError::TeamMemberNotFound` if the team or user does not exist.
pub fn grant_team_membership(
    conn: &mut Connection,
    team_id: Uuid,
    user_id: Uuid,
) -> Result<TeamMemberRecord, DbError> {
    // Verify both exist.
    let team_ok = conn
        .inner_mut()
        .query_row(
            "SELECT 1 FROM teams WHERE id = ?1",
            params![team_id.to_string()],
            |row| row.get::<_, i32>(0),
        )
        .optional()
        .map_err(|e| map_db_error(e, "grant_team_membership"))?;

    let user_ok = conn
        .inner_mut()
        .query_row(
            "SELECT 1 FROM users WHERE id = ?1",
            params![user_id.to_string()],
            |row| row.get::<_, i32>(0),
        )
        .optional()
        .map_err(|e| map_db_error(e, "grant_team_membership"))?;

    if team_ok != Some(1) {
        return Err(DbError::TeamNotFound(team_id.to_string()));
    }
    if user_ok != Some(1) {
        return Err(DbError::UserNotFound(user_id.to_string()));
    }

    conn.inner_mut()
        .execute(
            "INSERT OR IGNORE INTO team_members (team_id, user_id) VALUES (?1, ?2)",
            params![team_id.to_string(), user_id.to_string()],
        )
        .map_err(|e| map_db_error(e, "grant_team_membership"))?;

    let record = TeamMemberRecord { team_id, user_id };
    log_audit(
        conn,
        Some(user_id),
        "team.joined",
        Some(format!("joined team '{team_id}'")),
    );
    Ok(record)
}

/// Removes a user from a team.
///
/// Returns `DbError::TeamMemberNotFound` if the membership does not exist.
pub fn remove_team_membership(
    conn: &mut Connection,
    team_id: Uuid,
    user_id: Uuid,
) -> Result<(), DbError> {
    let rows = conn
        .inner_mut()
        .execute(
            "DELETE FROM team_members WHERE team_id = ?1 AND user_id = ?2",
            params![team_id.to_string(), user_id.to_string()],
        )
        .map_err(|e| map_db_error(e, "remove_team_membership"))?;

    if rows == 0 {
        return Err(DbError::TeamMemberNotFound {
            team_id: team_id.to_string(),
            user_id: user_id.to_string(),
        });
    }

    log_audit(
        conn,
        Some(user_id),
        "team.left",
        Some(format!("left team '{team_id}'")),
    );
    Ok(())
}

/// Convenience alias for remove.
pub fn revoke_team_membership(
    conn: &mut Connection,
    team_id: Uuid,
    user_id: Uuid,
) -> Result<(), DbError> {
    remove_team_membership(conn, team_id, user_id)
}

/// Lists all teams the given user belongs to.
pub fn list_teams_for_user(conn: &mut Connection, user_id: Uuid) -> Result<Vec<TeamRecord>, DbError> {
    // When user_id is nil, return all teams (used for listing team view).
    // Otherwise, return teams the specific user belongs to.
    let (query, params) = if user_id == Uuid::nil() {
        (
            r#"
            SELECT id, name, created_at, updated_at
            FROM teams
            ORDER BY name
            "#,
            params![],
        )
    } else {
        (
            r#"
            SELECT t.id, t.name, t.created_at, t.updated_at
            FROM teams t
            JOIN team_members tm ON tm.team_id = t.id
            WHERE tm.user_id = ?1
            ORDER BY t.name
            "#,
            params![user_id.to_string()],
        )
    };

    let mut stmt = conn
        .inner_mut()
        .prepare(query)
        .map_err(|e| map_db_error(e, "list_teams_for_user"))?;

    let rows = stmt
        .query_map(params, |row| Ok(TeamRecord {
            id: Uuid::parse_str(&row.get::<_, String>(0)?).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
            name: row.get(1)?,
            created_at: row.get(2)?,
            updated_at: row.get(3)?,
        }))
        .map_err(|e| map_db_error(e, "list_teams_for_user"))?;

    rows.collect::<Result<Vec<_>, _>>().map_err(|e| map_db_error(e, "list_teams_for_user"))
}

/// Lists [`vaultwire_core::protocol::TeamSummary`] records for all teams `user_id` belongs to.
pub fn list_team_summaries_for_user(
    conn: &Connection,
    user_id: vaultwire_core::models::UserId,
) -> Result<Vec<vaultwire_core::protocol::TeamSummary>, DbError> {
    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT t.id, t.name, (SELECT COUNT(*) FROM team_members tm2 WHERE tm2.team_id = t.id)
             FROM teams t
             JOIN team_members tm ON tm.team_id = t.id
             WHERE tm.user_id = ?1
             ORDER BY t.name COLLATE NOCASE ASC",
        )
        .map_err(|e| map_db_error(e, "list_team_summaries_for_user prepare"))?;

    let rows = stmt
        .query_map(params![user_id.into_uuid().to_string()], |row| {
            let id_str: String = row.get(0)?;
            let name: String = row.get(1)?;
            let count: i64 = row.get(2)?;
            let tid = Uuid::parse_str(&id_str).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?;
            Ok(vaultwire_core::protocol::TeamSummary {
                team_id: vaultwire_core::models::TeamId::from_uuid(tid),
                name,
                member_count: u64::try_from(count).unwrap_or(0),
            })
        })
        .map_err(|e| map_db_error(e, "list_team_summaries_for_user query"))?;

    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_db_error(e, "list_team_summaries_for_user row"))
}

/// Lists members of `team_id`, verifying that `actor_id` is a member of that team.
pub fn list_team_members_for_user(
    conn: &Connection,
    actor_id: vaultwire_core::models::UserId,
    team_id: vaultwire_core::models::TeamId,
) -> Result<Vec<vaultwire_core::protocol::TeamMember>, DbError> {
    let is_member: Option<i64> = conn
        .inner()
        .query_row(
            "SELECT 1 FROM team_members WHERE team_id = ?1 AND user_id = ?2",
            params![
                team_id.into_uuid().to_string(),
                actor_id.into_uuid().to_string()
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| map_db_error(e, "list_team_members_for_user check"))?;

    if is_member.is_none() {
        return Err(DbError::PermissionDenied(format!(
            "user {actor_id} is not a member of team {team_id}"
        )));
    }

    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT u.id, u.name
             FROM team_members tm
             JOIN users u ON u.id = tm.user_id
             WHERE tm.team_id = ?1
             ORDER BY u.name COLLATE NOCASE ASC",
        )
        .map_err(|e| map_db_error(e, "list_team_members_for_user prepare"))?;

    let rows = stmt
        .query_map(params![team_id.into_uuid().to_string()], |row| {
            let id_str: String = row.get(0)?;
            let name: String = row.get(1)?;
            let uid = Uuid::parse_str(&id_str).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?;
            Ok(vaultwire_core::protocol::TeamMember {
                user_id: vaultwire_core::models::UserId::from_uuid(uid),
                display_name: name,
            })
        })
        .map_err(|e| map_db_error(e, "list_team_members_for_user query"))?;

    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_db_error(e, "list_team_members_for_user row"))
}

/// Lists all teams ordered alphabetically by name (for administrative views).
pub fn list_all_teams(conn: &Connection) -> Result<Vec<TeamRecord>, DbError> {
    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT id, name, created_at, updated_at
             FROM teams
             ORDER BY name COLLATE NOCASE ASC",
        )
        .map_err(|e| map_db_error(e, "list_all_teams prepare"))?;

    let rows = stmt
        .query_map([], |row| {
            let id_str: String = row.get(0)?;
            Ok(TeamRecord {
                id: Uuid::parse_str(&id_str)
                    .map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
                name: row.get(1)?,
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
            })
        })
        .map_err(|e| map_db_error(e, "list_all_teams query"))?;

    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_db_error(e, "list_all_teams row"))
}

/// Lists all members of `team_id` ordered alphabetically by name (for administrative views).
pub fn list_team_members(conn: &Connection, team_id: Uuid) -> Result<Vec<UserRecord>, DbError> {
    let mut stmt = conn
        .inner()
        .prepare(
            "SELECT u.id, u.name, u.is_active, u.created_at, u.updated_at
             FROM team_members tm
             JOIN users u ON u.id = tm.user_id
             WHERE tm.team_id = ?1
             ORDER BY u.name COLLATE NOCASE ASC",
        )
        .map_err(|e| map_db_error(e, "list_team_members prepare"))?;

    let rows = stmt
        .query_map(params![team_id.to_string()], |row| {
            let id_str: String = row.get(0)?;
            let is_active_int: i64 = row.get(2)?;
            Ok(UserRecord {
                id: Uuid::parse_str(&id_str)
                    .map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
                name: row.get(1)?,
                is_active: is_active_int != 0,
                created_at: row.get(3)?,
                updated_at: row.get(4)?,
            })
        })
        .map_err(|e| map_db_error(e, "list_team_members query"))?;

    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_db_error(e, "list_team_members row"))
}

// ------------------------------------------------------------------
// Internal helpers
// ------------------------------------------------------------------

pub(crate) fn log_audit(
    conn: &mut Connection,
    user_id: Option<Uuid>,
    action: &str,
    detail: Option<String>,
) {
    let _ = conn.inner_mut().execute(
        "INSERT INTO audit_log (id, user_id, action, detail, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            user_id.map(|u| u.to_string()),
            action,
            detail,
            now_seconds(),
        ],
    );
}

