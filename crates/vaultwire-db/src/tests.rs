// SPDX-License-Identifier: MPL-2.0
//! Integration tests for identity and team operations.
use uuid::Uuid;
use super::identity::{
    delete_team,
    attach_key, create_team, create_user, disable_user, delete_user, enable_user,
    grant_team_membership, list_teams_for_user, list_user_keys, list_users,
    remove_team_membership, rename_team, resolve_key_to_active_user,
    revoke_key, revoke_team_membership, Connection,
};
// Model types used in identity.rs re-exports
use super::schema::apply_migrations;
/// Helper to generate a deterministic ed25519 public key string.
fn sample_key_str(idx: u8) -> String {
    format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}", idx)
}
// ------------------------------------------------------------------
// Test: Duplicate key attach fails
// ------------------------------------------------------------------
#[test]
fn attaching_same_public_key_to_second_user_fails() {
    let mut conn = Connection::open_in_memory().unwrap();
    let user_a = create_user(&mut conn, "Alice").unwrap();
    let user_b = create_user(&mut conn, "Bob").unwrap();
    let key = sample_key_str(1);
    attach_key(&mut conn, user_a.id, &key, "Alice Laptop").unwrap();
    let err = attach_key(&mut conn, user_b.id, &key, "Bob Desktop").unwrap_err();
    assert!(matches!(err, super::error::DbError::DuplicateKey(_)),
        "expected DuplicateKey, got {err:?}");
}
// ------------------------------------------------------------------
// Test: One user can hold multiple keys
// ------------------------------------------------------------------
#[test]
fn one_user_can_hold_multiple_keys() {
    let mut conn = Connection::open_in_memory().unwrap();
    let user = create_user(&mut conn, "Alice").unwrap();
    let key1 = sample_key_str(1);
    let key2 = sample_key_str(2);
    let key3 = sample_key_str(3);
    attach_key(&mut conn, user.id, &key1, "Laptop").unwrap();
    attach_key(&mut conn, user.id, &key2, "Desktop").unwrap();
    attach_key(&mut conn, user.id, &key3, "Phone").unwrap();
    let keys = list_user_keys(&mut conn, user.id).unwrap();
    assert_eq!(keys.len(), 3);
    assert!(keys.iter().all(|k| k.user_id == user.id));
}
// ------------------------------------------------------------------
// Test: Key resolution resolves to correct user
// ------------------------------------------------------------------
#[test]
fn key_resolves_to_correct_user() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let bob = create_user(&mut conn, "Bob").unwrap();
    let alice_key = sample_key_str(10);
    let bob_key = sample_key_str(20);
    attach_key(&mut conn, alice.id, &alice_key, "Alice").unwrap();
    attach_key(&mut conn, bob.id, &bob_key, "Bob").unwrap();
    // Alice's key resolves to Alice.
    let resolved = resolve_key_to_active_user(&mut conn, &alice_key).unwrap().unwrap();
    assert_eq!(resolved.id, alice.id);
    assert_eq!(resolved.name, "Alice");
    // Bob's key resolves to Bob.
    let resolved = resolve_key_to_active_user(&mut conn, &bob_key).unwrap().unwrap();
    assert_eq!(resolved.id, bob.id);
    assert_eq!(resolved.name, "Bob");
    // Unknown key returns None.
    let none = resolve_key_to_active_user(&mut conn, "ssh-ed25519 AAAA").unwrap();
    assert!(none.is_none());
}
// ------------------------------------------------------------------
// Test: Disabled user fails key resolution (zero enumeration)
// ------------------------------------------------------------------
#[test]
fn disabled_user_fails_key_resolution() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let key = sample_key_str(30);
    attach_key(&mut conn, alice.id, &key, "Alice").unwrap();
    // Before disable: resolves.
    assert!(resolve_key_to_active_user(&mut conn, &key).unwrap().is_some());
    // Disable Alice.
    disable_user(&mut conn, alice.id).unwrap();
    // After disable: resolves to None (same as unknown key).
    let resolved = resolve_key_to_active_user(&mut conn, &key).unwrap();
    assert!(resolved.is_none());
    // Re-enable Alice: resolves again.
    enable_user(&mut conn, alice.id).unwrap();
    let resolved = resolve_key_to_active_user(&mut conn, &key).unwrap();
    assert!(resolved.is_some());
    assert_eq!(resolved.unwrap().id, alice.id);
}
// ------------------------------------------------------------------
// Test: Revoking key breaks resolution
// ------------------------------------------------------------------
#[test]
fn revoking_key_breaks_resolution() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let key = sample_key_str(40);
    attach_key(&mut conn, alice.id, &key, "Alice").unwrap();
    assert!(resolve_key_to_active_user(&mut conn, &key).unwrap().is_some());
    revoke_key(&mut conn, &key).unwrap();
    let resolved = resolve_key_to_active_user(&mut conn, &key).unwrap();
    assert!(resolved.is_none());
}
// ------------------------------------------------------------------
// Test: Migrations are idempotent
// ------------------------------------------------------------------
#[test]
fn migrations_are_idempotent() {
    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    // Apply migrations twice.
    apply_migrations(&mut conn).unwrap();
    apply_migrations(&mut conn).unwrap();
    // Can still query.
    let mut conn = Connection::open_in_memory().unwrap();
    let user = create_user(&mut conn, "Idempotent Test").unwrap();
    assert_eq!(list_users(&mut conn).unwrap().len(), 1);
    assert_eq!(user.name, "Idempotent Test");
}
// ------------------------------------------------------------------
// Test: User CRUD operations
// ------------------------------------------------------------------
#[test]
fn user_create_list_disable_delete() {
    let mut conn = Connection::open_in_memory().unwrap();
    let u1 = create_user(&mut conn, "Alpha").unwrap();
    let u2 = create_user(&mut conn, "Beta").unwrap();
    let _u3 = create_user(&mut conn, "Gamma").unwrap();
    let users = list_users(&mut conn).unwrap();
    assert_eq!(users.len(), 3);
    // Sorted by name.
    assert_eq!(users[0].name, "Alpha");
    assert_eq!(users[1].name, "Beta");
    assert_eq!(users[2].name, "Gamma");
    // Disable Alpha.
    disable_user(&mut conn, u1.id).unwrap();
    let users = list_users(&mut conn).unwrap();
    assert_eq!(users.iter().filter(|u| u.is_active).count(), 2);
    // Re-enable Alpha.
    enable_user(&mut conn, u1.id).unwrap();
    let users = list_users(&mut conn).unwrap();
    assert_eq!(users.iter().filter(|u| u.is_active).count(), 3);
    // Delete Beta.
    delete_user(&mut conn, u2.id).unwrap();
    let users = list_users(&mut conn).unwrap();
    assert_eq!(users.len(), 2);
}
// ------------------------------------------------------------------
// Test: Team CRUD operations
// ------------------------------------------------------------------
#[test]
fn team_create_rename_delete() {
    let mut conn = Connection::open_in_memory().unwrap();
    let team = create_team(&mut conn, "Compositing").unwrap();
    assert_eq!(team.name, "Compositing");
    rename_team(&mut conn, team.id, "3D").unwrap();
    let _test_user = create_user(&mut conn, "Test").unwrap();
    let teams = list_teams_for_user(&mut conn, Uuid::nil()).unwrap();
    assert_eq!(teams[0].name, "3D");
    // Rename non-existent team.
    let err = rename_team(&mut conn, Uuid::nil(), "Bad").unwrap_err();
    assert!(matches!(err, super::error::DbError::TeamNotFound(_)));
    delete_team(&mut conn, team.id).unwrap();
    let teams = list_teams_for_user(&mut conn, Uuid::nil()).unwrap();
    assert!(teams.is_empty());
}
// ------------------------------------------------------------------
// Test: Team membership
// ------------------------------------------------------------------
#[test]
fn grant_and_remove_team_membership() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let bob = create_user(&mut conn, "Bob").unwrap();
    let team = create_team(&mut conn, "Studio").unwrap();
    // Alice joins.
    grant_team_membership(&mut conn, team.id, alice.id).unwrap();
    let teams = list_teams_for_user(&mut conn, alice.id).unwrap();
    assert_eq!(teams.len(), 1);
    assert_eq!(teams[0].id, team.id);
    // Bob does not belong.
    let bob_teams = list_teams_for_user(&mut conn, bob.id).unwrap();
    assert!(bob_teams.is_empty());
    // Remove Alice.
    remove_team_membership(&mut conn, team.id, alice.id).unwrap();
    let teams = list_teams_for_user(&mut conn, alice.id).unwrap();
    assert!(teams.is_empty());
    // Revoke alias.
    grant_team_membership(&mut conn, team.id, alice.id).unwrap();
    revoke_team_membership(&mut conn, team.id, alice.id).unwrap();
    let teams = list_teams_for_user(&mut conn, alice.id).unwrap();
    assert!(teams.is_empty());
}
// ------------------------------------------------------------------
// Test: Key resolution returns None for unknown keys AND disabled users
//          (zero enumeration — same result)
// ------------------------------------------------------------------
#[test]
fn zero_enumeration_unknown_and_disabled_same_result() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let key = sample_key_str(50);
    attach_key(&mut conn, alice.id, &key, "Alice").unwrap();
    // Alice disabled.
    disable_user(&mut conn, alice.id).unwrap();
    // Unknown key.
    let unknown = resolve_key_to_active_user(&mut conn, "ssh-ed25519 AAAA").unwrap();
    // Disabled user's key.
    let disabled = resolve_key_to_active_user(&mut conn, &key).unwrap();
    // Both are None — indistinguishable.
    assert!(unknown.is_none());
    assert!(disabled.is_none());
}
// ------------------------------------------------------------------
// Test: Duplicate key error is typed
// ------------------------------------------------------------------
#[test]
fn duplicate_key_error_is_typed() {
    let mut conn = Connection::open_in_memory().unwrap();
    let u1 = create_user(&mut conn, "User One").unwrap();
    let u2 = create_user(&mut conn, "User Two").unwrap();
    let key = sample_key_str(60);
    attach_key(&mut conn, u1.id, &key, "One").unwrap();
    let result = attach_key(&mut conn, u2.id, &key, "Two");
    match result {
        Err(DbError::DuplicateKey(msg)) => {
            assert!(msg.contains("attach_key"));
        }
        other => panic!("expected DuplicateKey, got {other:?}"),
    }
}

#[test]
fn revoke_key_by_id_removes_key_and_returns_record() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let key = sample_key_str(70);
    let attached = attach_key(&mut conn, alice.id, &key, "Studio Mac").unwrap();

    let removed = super::identity::revoke_key_by_id(&mut conn, attached.id).unwrap();
    assert_eq!(removed.id, attached.id);
    assert_eq!(removed.user_id, alice.id);
    assert!(list_user_keys(&mut conn, alice.id).unwrap().is_empty());

    let missing = super::identity::revoke_key_by_id(&mut conn, attached.id).unwrap_err();
    assert!(matches!(missing, DbError::KeyNotFound(_)));
}

#[test]
fn list_all_teams_and_members_return_sorted_records() {
    let mut conn = Connection::open_in_memory().unwrap();
    let bob = create_user(&mut conn, "Bob").unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let zed_team = create_team(&mut conn, "Zed").unwrap();
    let alpha_team = create_team(&mut conn, "Alpha").unwrap();

    grant_team_membership(&mut conn, alpha_team.id, bob.id).unwrap();
    grant_team_membership(&mut conn, alpha_team.id, alice.id).unwrap();

    let teams = super::identity::list_all_teams(&conn).unwrap();
    assert_eq!(teams.len(), 2);
    assert_eq!(teams[0].id, alpha_team.id);
    assert_eq!(teams[1].id, zed_team.id);

    let members = super::identity::list_team_members(&conn, alpha_team.id).unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0].id, alice.id);
    assert_eq!(members[1].id, bob.id);
}

use super::error::DbError;
