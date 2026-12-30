// SPDX-License-Identifier: MPL-2.0

//! Integration tests for VFS nodes, effective permissions, view queries, and sharing.

use uuid::Uuid;
use vaultwire_core::models::{NodeId, Permission, TeamId, UserId};
use vaultwire_core::protocol::{NodeKind, ShareTarget};

use super::error::DbError;
use super::identity::{create_team, create_user, grant_team_membership, Connection};
use super::vfs::{
    create_file_node, create_folder, delete_node, get_node_access_list, grant_access,
    list_shared_with_you, list_your_files, move_node, rename_node,
    resolve_effective_permissions, revoke_access,
};

#[test]
fn standalone_shared_file_surfaces_at_top_level_of_shared_with_you() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let bob = create_user(&mut conn, "Bob").unwrap();
    let alice_id = UserId::from_uuid(alice.id);
    let bob_id = UserId::from_uuid(bob.id);

    // Alice creates a private folder and a file inside it.
    let secret_dir = create_folder(&mut conn, alice_id, None, "Private").unwrap();
    let secret_dir_id = NodeId::from_uuid(secret_dir.node_id);
    let standalone_file = create_file_node(
        &mut conn,
        alice_id,
        Some(secret_dir_id),
        "deliverable.png",
        Uuid::new_v4(),
        2048,
    )
    .unwrap();
    let file_id = NodeId::from_uuid(standalone_file.node_id);

    // Alice shares ONLY the file with Bob, NOT the parent folder.
    grant_access(
        &mut conn,
        alice_id,
        file_id,
        ShareTarget::User(bob_id),
        Permission::READ,
    )
    .unwrap();

    // Bob's top-level Shared With You must surface the standalone file with parent_id = None.
    let shared = list_shared_with_you(&conn, bob_id, None).unwrap();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].node_id, file_id);
    assert_eq!(shared[0].name, "deliverable.png");
    assert_eq!(shared[0].kind, NodeKind::File);
    assert_eq!(shared[0].parent_id, None);
    assert_eq!(shared[0].effective_permissions, Permission::READ);
}

#[test]
fn file_inside_shared_folder_does_not_duplicate_at_top_level() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let bob = create_user(&mut conn, "Bob").unwrap();
    let alice_id = UserId::from_uuid(alice.id);
    let bob_id = UserId::from_uuid(bob.id);

    let project = create_folder(&mut conn, alice_id, None, "Project").unwrap();
    let project_id = NodeId::from_uuid(project.node_id);
    let child_file = create_file_node(
        &mut conn,
        alice_id,
        Some(project_id),
        "spec.pdf",
        Uuid::new_v4(),
        1024,
    )
    .unwrap();
    let child_file_id = NodeId::from_uuid(child_file.node_id);

    // Share the parent folder, and ALSO add a direct grant on the child file.
    grant_access(
        &mut conn,
        alice_id,
        project_id,
        ShareTarget::User(bob_id),
        Permission::READ,
    )
    .unwrap();
    grant_access(
        &mut conn,
        alice_id,
        child_file_id,
        ShareTarget::User(bob_id),
        Permission::READ | Permission::WRITE,
    )
    .unwrap();

    // Top level of Shared With You must show ONLY "Project", not duplicate "spec.pdf".
    let top = list_shared_with_you(&conn, bob_id, None).unwrap();
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].node_id, project_id);
    assert_eq!(top[0].name, "Project");

    // Listing inside "Project" shows "spec.pdf" with merged permissions.
    let inside = list_shared_with_you(&conn, bob_id, Some(project_id)).unwrap();
    assert_eq!(inside.len(), 1);
    assert_eq!(inside[0].node_id, child_file_id);
    assert_eq!(
        inside[0].effective_permissions,
        Permission::READ | Permission::WRITE
    );
}

#[test]
fn team_direct_and_ancestor_permissions_union_properly() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let bob = create_user(&mut conn, "Bob").unwrap();
    let alice_id = UserId::from_uuid(alice.id);
    let bob_id = UserId::from_uuid(bob.id);

    let team = create_team(&mut conn, "Designers").unwrap();
    let team_id = TeamId::from_uuid(team.id);
    grant_team_membership(&mut conn, team.id, bob.id).unwrap();

    let root_folder = create_folder(&mut conn, alice_id, None, "Assets").unwrap();
    let root_id = NodeId::from_uuid(root_folder.node_id);
    let sub_folder = create_folder(&mut conn, alice_id, Some(root_id), "Icons").unwrap();
    let sub_id = NodeId::from_uuid(sub_folder.node_id);
    let asset = create_file_node(
        &mut conn,
        alice_id,
        Some(sub_id),
        "logo.svg",
        Uuid::new_v4(),
        512,
    )
    .unwrap();
    let asset_id = NodeId::from_uuid(asset.node_id);

    // Team gets READ on root_folder; Bob directly gets WRITE on sub_folder and DELETE on asset.
    grant_access(
        &mut conn,
        alice_id,
        root_id,
        ShareTarget::Team(team_id),
        Permission::READ,
    )
    .unwrap();
    grant_access(
        &mut conn,
        alice_id,
        sub_id,
        ShareTarget::User(bob_id),
        Permission::WRITE,
    )
    .unwrap();
    grant_access(
        &mut conn,
        alice_id,
        asset_id,
        ShareTarget::User(bob_id),
        Permission::DELETE,
    )
    .unwrap();

    let effective = resolve_effective_permissions(&conn, bob_id, asset_id).unwrap();
    assert_eq!(
        effective,
        Permission::READ | Permission::WRITE | Permission::DELETE
    );
    assert!(!effective.can_share());
}

#[test]
fn sharing_mutations_require_share_permission_and_access_list_is_accurate() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let bob = create_user(&mut conn, "Bob").unwrap();
    let carol = create_user(&mut conn, "Carol").unwrap();
    let alice_id = UserId::from_uuid(alice.id);
    let bob_id = UserId::from_uuid(bob.id);
    let carol_id = UserId::from_uuid(carol.id);

    let team = create_team(&mut conn, "QA").unwrap();
    let team_id = TeamId::from_uuid(team.id);

    let doc = create_file_node(&mut conn, alice_id, None, "plan.md", Uuid::new_v4(), 256).unwrap();
    let doc_id = NodeId::from_uuid(doc.node_id);

    // Bob gets READ | WRITE (no SHARE).
    grant_access(
        &mut conn,
        alice_id,
        doc_id,
        ShareTarget::User(bob_id),
        Permission::READ | Permission::WRITE,
    )
    .unwrap();
    grant_access(
        &mut conn,
        alice_id,
        doc_id,
        ShareTarget::Team(team_id),
        Permission::READ,
    )
    .unwrap();

    // Bob cannot grant, revoke, or inspect access list without SHARE.
    assert!(matches!(
        grant_access(
            &mut conn,
            bob_id,
            doc_id,
            ShareTarget::User(carol_id),
            Permission::READ,
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        revoke_access(&mut conn, bob_id, doc_id, ShareTarget::Team(team_id)),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        get_node_access_list(&conn, bob_id, doc_id),
        Err(DbError::PermissionDenied(_))
    ));

    // Alice grants Bob SHARE; now Bob can inspect and grant to Carol.
    grant_access(
        &mut conn,
        alice_id,
        doc_id,
        ShareTarget::User(bob_id),
        Permission::READ | Permission::SHARE,
    )
    .unwrap();

    grant_access(
        &mut conn,
        bob_id,
        doc_id,
        ShareTarget::User(carol_id),
        Permission::READ,
    )
    .unwrap();

    let acl = get_node_access_list(&conn, bob_id, doc_id).unwrap();
    assert_eq!(acl.owner_id, alice_id);
    assert_eq!(acl.owner_name, "Alice");
    assert_eq!(acl.entries.len(), 3);

    // Revoking Carol removes her entry.
    revoke_access(&mut conn, bob_id, doc_id, ShareTarget::User(carol_id)).unwrap();
    let acl_after = get_node_access_list(&conn, alice_id, doc_id).unwrap();
    assert_eq!(acl_after.entries.len(), 2);
}

#[test]
fn your_files_ordering_and_cycle_prevention() {
    let mut conn = Connection::open_in_memory().unwrap();
    let alice = create_user(&mut conn, "Alice").unwrap();
    let alice_id = UserId::from_uuid(alice.id);

    let file_z =
        create_file_node(&mut conn, alice_id, None, "zebra.txt", Uuid::new_v4(), 10).unwrap();
    let folder_a = create_folder(&mut conn, alice_id, None, "Alpha").unwrap();
    let folder_a_id = NodeId::from_uuid(folder_a.node_id);
    let child_dir = create_folder(&mut conn, alice_id, Some(folder_a_id), "Nested").unwrap();
    let child_dir_id = NodeId::from_uuid(child_dir.node_id);

    // list_your_files puts folders before files.
    let root_items = list_your_files(&conn, alice_id, None).unwrap();
    assert_eq!(root_items.len(), 2);
    assert_eq!(root_items[0].name, "Alpha");
    assert_eq!(root_items[0].kind, NodeKind::Folder);
    assert_eq!(root_items[1].name, "zebra.txt");
    assert_eq!(root_items[1].kind, NodeKind::File);

    // Moving Alpha into its descendant Nested must fail.
    assert!(matches!(
        move_node(&mut conn, alice_id, folder_a_id, Some(child_dir_id)),
        Err(DbError::InvalidParent(_))
    ));

    // Renaming and deleting zebra.txt succeeds.
    let renamed = rename_node(
        &mut conn,
        alice_id,
        NodeId::from_uuid(file_z.node_id),
        "yak.txt",
    )
    .unwrap();
    assert_eq!(renamed.name, "yak.txt");
    delete_node(&mut conn, alice_id, NodeId::from_uuid(file_z.node_id)).unwrap();
    assert_eq!(list_your_files(&conn, alice_id, None).unwrap().len(), 1);
}
