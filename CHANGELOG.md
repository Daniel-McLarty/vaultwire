# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added
- **Containerization & Unraid Packaging (`Containerfile`, `docker-compose.yml`, `packaging/unraid/vaultwire.xml`):**
  - Added multi-stage rootless `Containerfile` (`gcr.io/distroless/cc-debian12:nonroot`, UID `65532`, SELinux-safe `/data` volume, exposing `4722` and `4780`).
  - Added `docker-compose.yml` and `.dockerignore` for single-command deployment.
  - Added `packaging/unraid/vaultwire.xml` Unraid Community Applications template.
- **Native Client Packaging & Icons (`assets/`, `packaging/client/`, `crates/vaultwire-client/Cargo.toml`):**
  - Added vector and raster application icons (`vaultwire.svg`, `vaultwire.png`, `vaultwire.ico`, `vaultwire.icns`) and Linux desktop entry (`vaultwire-client.desktop`).
  - Added packaging configurations and build scripts for macOS (`.dmg`), Windows (`.msi` via WiX v4), Debian/Ubuntu (`.deb` via `cargo-deb`), RHEL/Fedora (`.rpm` via `cargo-generate-rpm`), Arch Linux (`.pkg.tar.zst` via `PKGBUILD`), Universal Linux (`.AppImage`), and `generate-checksums.sh` (`SHA256SUMS.txt` + `.sha256` sidecars).
- **CI/CD & Documentation (`.github/workflows/`, `README.md`):**
  - Added `.github/workflows/ci.yml` running workspace tests, `clippy`, `rustdoc`, and `cargo-deny`.
  - Added `.github/workflows/release.yml` building multi-arch (`linux/amd64`, `linux/arm64`) server OCI images, all six client installers/packages, `SHA256SUMS.txt` + `.sha256` sidecars, and publishing `Vaultwire <tag>` GitHub Releases.
  - Updated `README.md` with Docker/Unraid setup, Cloudflare WebSocket proxy notes, and per-OS/distro client installation & SHA-256 verification steps.

## [0.10.0] - 2026-12-30

### Added
- **`vaultwire-client` File Explorer, Transfers, Teams & Sharing UI (`app.rs`, `state.rs`, `control_client.rs`, `transfers.rs`):**
  - Added `control_client::send_control_request` over the encrypted `vaultwire-control` subsystem with plain-English error mapping.
  - Added `transfers::run_upload` and `transfers::run_download` for chunked SFTP streaming with live progress updates and cancellation.
  - Built the **Your Files** and **Shared With You** views (distinguishing shared folders and standalone shared files), breadcrumb navigation, and folder/file actions (`New Folder`, `Upload File`, `Download`, `Rename`, `Move`, `Delete`).
  - Added the **Teams** view listing the user's teams and members.
  - Added the per-item **Access & Sharing** modal showing owner, users, teams, and permission badges, with `Read`/`Write`/`Delete`/`Share` grant and revoke controls gated on `Permission::SHARE`.
  - Added unit and integration tests for breadcrumb navigation, `Shared With You` switching, `Permission::SHARE` gating, transfer error toasts, control subsystem round-trips, and chunked upload/download integrity.

## [0.9.0] - 2026-12-30

### Added
- **`vaultwire-client` Iced Desktop Foundation, Keyring & Server Switcher (`app.rs`, `state.rs`, `keyring_store.rs`, `servers.rs`, `transport.rs`):**
  - Modeled the client connection lifecycle as an explicit `enum ClientState` (`NeedsKeySetup`, `ServerSelect`, `Connecting`, `Connected`, `Error`), making explorer/team/sharing actions structurally unreachable outside `Connected`.
  - Implemented first-run `ed25519` keypair generation and persistence in the OS keyring (`keyring` crate) with a plain-English setup screen and one-click **"Copy Key to Send to Admin"** button.
  - Added saved-server persistence (`servers.json` in the OS config directory via `directories`), `ws://`/`wss://` address validation, and a **Server Switcher** sidebar.
  - Implemented the async SSH-over-WebSocket (`ws://` / `wss://`) client transport authenticating via the keyring key with zero username prompt and dismissible plain-English error toasts.
  - Added unit and integration tests for saved-server persistence/switching, `ClientState` transition guards, and end-to-end client authentication against an in-process `vaultwire-server`.

## [0.8.0] - 2026-12-30

### Added
- **`vaultwire-db` (`identity.rs`):**
  - Added `list_all_teams`, `list_team_members`, and `revoke_key_by_id` for administrative user/key/team management.
- **`vaultwire-server` Built-In Admin WebUI (`admin/`):**
  - Implemented `admin::serve` (`VAULTWIRE_ADMIN_BIND`, `127.0.0.1:4780` default) running concurrently alongside the SSH-over-WebSocket server in `main.rs`, failing fast if `VAULTWIRE_ADMIN_PASSWORD` is unset or empty.
  - Added signed HTTP-only session cookie authentication (`GET/POST /login`, `POST /logout`) using raw string comparison against `VAULTWIRE_ADMIN_PASSWORD`.
  - Built server-rendered HTML management pages for creating, enabling/disabling, and deleting users; attaching `ed25519` device keys (with SHA-256 fingerprints and duplicate-key rejection) and revoking keys; and creating, renaming, deleting, and managing team memberships.
  - Wired key revocation and user disable/delete actions directly to `SessionRegistry` for immediate termination of active SSH-over-WebSocket sessions.
  - Added HTTP integration tests verifying auth redirects/rejections, password validation, SQLite CRUD persistence, duplicate-key rejection, and live session disconnection on key revocation.

## [0.7.0] - 2026-12-30

### Added
- **`vaultwire-db` (`identity.rs`, `vfs.rs`):**
  - Added `update_file_blob` for updating file `blob_id` and `size_bytes` with `Permission::WRITE` enforcement.
  - Added `list_team_summaries_for_user` and `list_team_members_for_user` for control-subsystem team queries.
- **`vaultwire-server` SFTP & Encrypted Control Subsystems (`sftp/`, `control/`):**
  - Implemented `VaultwireSftpHandler` (`sftp` SSH subsystem) keyed by `NodeId` and `upload/<parent_id>/<name>`, enforcing `Permission::READ`/`WRITE` and streaming bytes atomically to/from `BlobStore`.
  - Implemented `run_control_subsystem` (`vaultwire-control` SSH subsystem) dispatching length-prefixed `ControlRequest` frames (`ListYourFiles`, `ListSharedWithYou`, `GetNodeInfo`, folder/file mutations, team queries, access-list inspection, and share grants/revokes).
  - Wired both subsystems into `VaultwireSshHandler::subsystem_request` over the authenticated SSH-over-WS session.
  - Added end-to-end Rust client-to-server integration tests over `ws://` verifying SFTP upload/download integrity, permission denials, `Your Files` / `Shared With You` (including standalone shared files), and live grant/revoke between two connected users.

## [0.6.0] - 2026-12-30

### Added
- **`vaultwire-db` (`identity.rs`):**
  - Added `resolve_key_to_active_user_and_key` returning `(UserRecord, KeyId)` for active users while preserving zero-enumeration `None` behavior for unknown keys and disabled users.
- **`vaultwire-server` SSH-over-WebSocket transport & challenge-response auth (`ws_ssh/`):**
  - `WsSshState`, `load_or_generate_host_key` (`<data_dir>/host_key` with `0600` permissions), and `/ws` `axum` WebSocket upgrade router (`VAULTWIRE_WS_BIND`, `0.0.0.0:4722` default).
  - `WsStreamAdapter` bridging WebSocket binary frames to `tokio::io::AsyncRead + AsyncWrite` with guaranteed frame flushing.
  - `VaultwireSshHandler` enforcing cryptographic `ed25519` public-key challenge-response against `vaultwire-db`, uniform rejection of unknown keys/disabled users/password auth, and denial of `shell`, `exec`, and `pty` channel requests.
  - `SessionRegistry` mapping `(UserId, KeyId)` to live session shutdown handles (`disconnect_key`, `disconnect_user`).
  - End-to-end SSH-over-WS integration tests covering handshake/auth, zero-enumeration rejection, shell/exec denial, and immediate session termination via `disconnect_key`.

## [0.5.0] - 2026-12-30

### Added
- **`vaultwire-server` sharded UUID blob store and garbage collection (`blobs.rs`):**
  - `BlobStore` storing file bytes strictly under `<data_dir>/blobs/<first-2-hex>/<uuid>`.
  - Atomic upload staging via `BlobWriter` (`<data_dir>/tmp/<uuid>.part` -> `flush` + `sync_all` -> atomic `rename` on `commit()`, with automatic `.part` cleanup on drop).
  - Streaming chunked reads (`open_read`, `read_all`) and `delete_blob`.
  - Orphan garbage collection (`garbage_collect`, `garbage_collect_db`) backed by `vaultwire_db::list_all_blob_ids`, removing stale `.part` files and unreferenced blobs.
  - Unit/integration tests verifying sharded layout, aborted upload cleanup, concurrent reads/writes, and garbage collection.

## [0.4.0] - 2026-12-30

### Added
- **`vaultwire-db` VFS nodes, effective permissions, and sharing queries:**
  - Additive migrations for `nodes` (`node_id`, `parent_id`, `owner_id`, `name`, `kind`, `blob_id`, `size_bytes`, `created_at`, `updated_at`) and `node_permissions` (`node_id`, `target_user_id`, `target_team_id`, `permissions_mask`).
  - `vfs.rs` module implementing VFS CRUD (`create_folder`, `create_file_node`, `get_node`, `get_node_summary`, `rename_node`, `move_node`, `delete_node`) with cycle detection and name validation.
  - `resolve_effective_permissions` combining owner rights, direct user grants, team grants, and ancestor folder inheritance.
  - `list_your_files` and `list_shared_with_you` view queries (surfacing standalone shared files at the top level of `Shared With You` without duplicating children of already-shared folders).
  - `get_node_access_list`, `grant_access`, and `revoke_access` gated on owner or `Permission::SHARE`.
  - Integration tests covering standalone shared files, folder inheritance without duplication, team + direct + ancestor permission unions, `SHARE` permission enforcement, and cycle prevention.

## [0.3.0] - 2026-12-30

### Added
- **`vaultwire-db` SQLite schema, migrations, and identity store:**
  - Additive migration SQL via `schema.rs` with idempotent `CREATE TABLE IF NOT EXISTS`.
  - Domain models: `users`, `user_keys` (unique public key enforcing strict many-to-one), `teams`, `team_members`, and `audit_log`.
  - `identity.rs` CRUD operations: `create_user`, `list_users`, `disable_user`, `enable_user`, `delete_user`, `attach_key`, `detach_key`, `resolve_key_to_active_user`, `create_team`, `rename_team`, `delete_team`, `grant_team_membership`, `remove_team_membership`, `list_user_keys`, `list_teams_for_user`.
  - Zero enumeration via `resolve_key_to_active_user` returning `None` for both unknown keys and disabled users.
  - Typed `DbError` error enum in `error.rs` with `map_db_error` helper.
  - Comprehensive integration tests covering user lifecycle, key uniqueness, team CRUD, membership, zero enumeration, idempotent migrations, and typed error propagation.

## [0.2.0] - 2026-12-30

### Added
- Versioned encrypted control-channel protocol (`ControlEnvelope`, `ControlRequest`, `ControlResponse`, `ControlError`, `PROTOCOL_VERSION = 1`) in `vaultwire-core`:
  - View queries (`ListYourFiles`, `ListSharedWithYou`, `GetNodeInfo`).
  - VFS mutations (`CreateFolder`, `RenameNode`, `MoveNode`, `DeleteNode`).
  - Team and sharing operations (`ListMyTeams`, `ListTeamMembers`, `GetNodeAccessList`, `GrantAccess`, `RevokeAccess`).
- Length-prefixed (`u32` big-endian) control-channel framing helpers (`encode_frame`, `decode_frame`, `write_frame`, `read_frame`) with `MAX_CONTROL_FRAME_BYTES` (1 MiB) and protocol version validation.

## [0.1.0] - 2026-12-30

### Added
- Initial 4-crate Cargo workspace (`vaultwire-core`, `vaultwire-db`, `vaultwire-server`, `vaultwire-client`) under `MPL-2.0`.
- `deny.toml` license policy, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `README.md`, and `.gitignore`.
- `vaultwire-core` domain models:
  - Strongly typed UUID wrappers (`UserId`, `TeamId`, `NodeId`, `KeyId`).
  - `Permission` bitflags (`Read`, `Write`, `Delete`, `Share`) with helper predicates and union/merge helpers.
  - `VirtualPath` normalization rejecting `..`, backslashes, null bytes, and control characters.
  - `Ed25519PublicKey` parser, canonical OpenSSH string normalization, and SHA-256 fingerprint generation.
