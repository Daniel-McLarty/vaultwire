// SPDX-License-Identifier: MPL-2.0

//! SQLite table definitions and additive migration logic.

use rusqlite::{Connection as RusqliteConnection};

use super::error::DbError;

/// SQL statements to create all tables, applied in dependency order.
///
/// Uses `CREATE TABLE IF NOT EXISTS` so the set of statements is fully
/// idempotent — running them multiple times has no side effects.
pub const MIGRATION_SQL: &[&str] = &[
    // ------------------------------------------------------------------
    // users
    // ------------------------------------------------------------------
    r#"
        CREATE TABLE IF NOT EXISTS users (
            id         TEXT PRIMARY KEY,
            name       TEXT    NOT NULL,
            is_active  INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
    "#,
    // ------------------------------------------------------------------
    // user_keys — UNIQUE(public_key) enforces strict many-to-one
    // ------------------------------------------------------------------
    r#"
        CREATE TABLE IF NOT EXISTS user_keys (
            id           TEXT PRIMARY KEY,
            user_id      TEXT    NOT NULL,
            public_key   TEXT    NOT NULL UNIQUE,
            label        TEXT    NOT NULL DEFAULT '',
            created_at   INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            CONSTRAINT uq_public_key UNIQUE (public_key)
        )
    "#,
    // ------------------------------------------------------------------
    // teams
    // ------------------------------------------------------------------
    r#"
        CREATE TABLE IF NOT EXISTS teams (
            id         TEXT PRIMARY KEY,
            name       TEXT    NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
    "#,
    // ------------------------------------------------------------------
    // team_members — composite UNIQUE prevents duplicate memberships
    // ------------------------------------------------------------------
    r#"
        CREATE TABLE IF NOT EXISTS team_members (
            team_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            PRIMARY KEY (team_id, user_id),
            FOREIGN KEY (team_id) REFERENCES teams(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    "#,
    // ------------------------------------------------------------------
    // audit_log — append-only
    // ------------------------------------------------------------------
    r#"
        CREATE TABLE IF NOT EXISTS audit_log (
            id         TEXT PRIMARY KEY,
            user_id    TEXT,
            action     TEXT NOT NULL,
            detail     TEXT,
            created_at INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    "#,
];

/// Applies the migration set to the given connection.
///
/// Enables WAL mode and `PRAGMA foreign_keys = ON` before executing
/// the migration statements in order.
pub fn apply_migrations(conn: &mut RusqliteConnection) -> Result<(), DbError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        ",
    )
    .map_err(|e| DbError::Migration(format!("failed to set pragmas: {e}")))?;

    for stmt in MIGRATION_SQL {
        conn.execute(stmt, [])
            .map_err(|e| DbError::Migration(format!("migration failed: {e}")))?;
    }

    Ok(())
}

/// Wraps a rusqlite error into a typed [`DbError`], attempting to detect
/// duplicate-key violations from the error message.
pub fn map_db_error(e: rusqlite::Error, context: &str) -> DbError {
    match e {
        rusqlite::Error::SqliteFailure(sqlite_err, _) => {
            // SQLite error code 19 = SQLITE_CONSTRAINT (UNIQUE violation).
            if sqlite_err.code == rusqlite::ErrorCode::ConstraintViolation {
                DbError::DuplicateKey(context.to_owned())
            } else {
                DbError::Database(format!("{context}: {sqlite_err}"))
            }
        }
        rusqlite::Error::QueryReturnedNoRows => {
            DbError::Database(format!("{context}: no rows returned"))
        }
        other => DbError::Database(format!("{context}: {other}")),
    }
}
