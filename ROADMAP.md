# Vaultwire Build Roadmap (v0.1.0 – v1.0.0)

Execute one phase at a time following `AGENTS.md`. Commit and push atomically after each meaningful unit of work using Conventional Commits. At the end of each phase, run the full workspace verification gate (`cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`), update `CHANGELOG.md` and `README.md`, bump `Cargo.toml`, create a GPG-signed tag, and push with `--follow-tags`.

---

- [x] **Phase 1: Workspace Foundation, License Policy & Core Domain Models (`v0.1.0`)**
  - **Workspace & Compliance Setup (Root):**
    - Create a concise initial `README.md` covering what Vaultwire is, the 4-crate workspace layout, basic build/test commands, and MPL-2.0 license notice (expanded in Phase 11 with Docker/Unraid deployment and client onboarding docs).
    - Initialize the 4-crate workspace (`vaultwire-core`, `vaultwire-db`, `vaultwire-server`, `vaultwire-client`), MPL-2.0 `LICENSE`, `deny.toml` (enforcing MPL-2.0-compatible licenses), `THIRD_PARTY_NOTICES.md`, and `.gitignore` (excluding `/target`, `*.db`, `*.sqlite*`, `data/`, `.env`).
    - Include `// SPDX-License-Identifier: MPL-2.0` at the top of every `.rs` file.
  - **Domain Models, Permissions & Key Validation (`vaultwire-core`):**
    - Define strongly typed UUID wrappers (`UserId`, `TeamId`, `NodeId`, `KeyId`) and `Permission` bitflags (`Read`, `Write`, `Delete`, `Share`) with helper methods (`can_read`, `can_write`, `can_share`, union/merge helpers).
    - Implement virtual path normalization (`VirtualPath`) that strictly rejects `..`, null bytes, backslashes, and control characters.
    - Implement `ed25519` OpenSSH public key parsing, canonical string normalization, and SHA-256 fingerprint generation (rejecting RSA/DSA/ECDSA or malformed keys).
  - **Tests & Release (`v0.1.0`):**
    - Add unit tests verifying: (1) `VirtualPath` rejects traversal (`../`, `a/../b`, `\`, `\0`), (2) `Permission` bitflag unions behave deterministically, and (3) valid `ssh-ed25519` keys parse and fingerprint identically regardless of trailing comment while non-ed25519/garbage keys fail cleanly.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 2: Encrypted Control Protocol Definitions (`v0.2.0`)**
  - **Versioned Control-Channel Schema (`vaultwire-core`):**
    - Define versioned request/response enums (`ControlRequest`, `ControlResponse`, `ControlError`) for the encrypted SSH control subsystem:
      - **Views:** `ListYourFiles { parent_id: Option<NodeId> }`, `ListSharedWithYou { parent_id: Option<NodeId> }`, `GetNodeInfo { node_id: NodeId }`.
      - **Mutations:** `CreateFolder`, `RenameNode`, `MoveNode`, `DeleteNode`.
      - **Teams & Sharing:** `ListMyTeams`, `ListTeamMembers { team_id }`, `GetNodeAccessList { node_id }`, `GrantAccess { node_id, target: ShareTarget, permissions }`, `RevokeAccess { node_id, target: ShareTarget }`.
    - Define length-prefixed framing helpers so control messages stream cleanly over an SSH subsystem channel without arbitrary JSON boundary bugs.
  - **Tests & Release (`v0.2.0`):**
    - Add unit tests verifying: (1) round-trip serialization/deserialization for every `ControlRequest` and `ControlResponse` variant, (2) oversized frame rejection, and (3) unknown protocol version handling.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 3: SQLite Schema, Migrations & Identity/Team Store (`v0.3.0`)**
  - **Schema & Additive Migrations (`vaultwire-db`):**
    - Implement SQLite connection bootstrap (WAL mode, `PRAGMA foreign_keys = ON`) and additive migrations for `users`, `user_keys` (`UNIQUE(public_key)` enforcing strict many-to-one mapping), `teams`, `team_members`, and `audit_log`.
  - **Identity & Team Queries (`vaultwire-db`):**
    - Implement CRUD operations for users (create, list, disable/enable, delete), device keys (attach with label, list by user, revoke, resolve `public_key -> ActiveUser`), and teams (create, rename, delete, add/remove members, list teams for a user).
    - Ensure disabled users fail `resolve_key_to_active_user` with the exact same `None`/unauthorized result as an unknown key (zero enumeration).
  - **Tests & Release (`v0.3.0`):**
    - Add integration tests (in-memory/temp SQLite) verifying: (1) attaching the same public key to a second user fails with a typed duplicate-key error, (2) one user can hold multiple keys that all resolve to the same `UserId`, (3) revoking a key or disabling a user immediately breaks key resolution, and (4) migrations are idempotent on restart.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 4: VFS Nodes, Effective Permissions & View Queries (`v0.4.0`)**
  - **VFS & ACL Schema (`vaultwire-db`):**
    - Add additive migrations for `nodes` (`node_id`, `parent_id`, `owner_id`, `name`, `kind` [`File`|`Folder`], `blob_id`, `size_bytes`, `created_at`, `updated_at`) and `node_permissions` (`node_id`, `target_user_id` / `target_team_id`, `permissions_mask`).
  - **Effective Permission Resolver & View Queries (`vaultwire-db`):**
    - Implement effective-permission resolution combining owner rights, direct user grants, team grants, and ancestor folder inheritance.
    - Implement `list_your_files(user_id, parent_id)` returning folders and files owned by the user.
    - Implement `list_shared_with_you(user_id, parent_id)` so top-level (`parent_id = None`) surfaces **both** shared folders *and* standalone shared files whose parent folder is not shared with the user.
    - Implement `get_node_access_list(node_id)` (returning owner, direct users, and teams with their permission bitflags) and `grant_access` / `revoke_access` (gated on owner or `Share` permission).
  - **Tests & Release (`v0.4.0`):**
    - Add integration tests verifying: (1) a standalone shared file inside an unshared parent folder appears at the top level of `Shared With You`, (2) a file inside an already-shared folder does not duplicate at the top level of `Shared With You`, (3) team + direct permissions union properly, and (4) users without `Share` permission cannot grant or revoke access.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 5: Sharded UUID Blob Store & Garbage Collection (`v0.5.0`)**
  - **Atomic Blob Storage (`vaultwire-server`):**
    - Implement `src/blobs.rs` storing all file bytes strictly at `<data_dir>/blobs/<first-2-hex>/<uuid>` (never accepting human filenames or virtual paths).
    - Implement atomic uploads: stream incoming bytes to `<data_dir>/tmp/<uuid>.part`, flush/sync, then atomically rename into `<data_dir>/blobs/<shard>/<uuid>` only on completion.
    - Implement streaming chunked reads/writes and an orphan garbage-collection pass that removes temp files and unreferenced blobs no longer present in `vaultwire-db`.
  - **Tests & Release (`v0.5.0`):**
    - Add unit/integration tests verifying: (1) sharded path layout is strictly `<2-hex>/<uuid>`, (2) aborted/dropped uploads leave zero committed blobs, (3) concurrent reads/writes to distinct blobs succeed cleanly, and (4) garbage collection deletes orphaned blobs without touching referenced ones.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 6: SSH-over-WebSocket Transport & Challenge-Response Auth (`v0.6.0`)**
  - **WebSocket-to-SSH Bridge (`vaultwire-server`):**
    - Implement `src/ws_ssh/` listening on `VAULTWIRE_WS_BIND` (`0.0.0.0:4722` default) with a `/ws` WebSocket upgrade endpoint that pipes binary frames directly into `russh` (`AsyncRead`/`AsyncWrite` adapter).
    - Auto-generate and persist the server's `ed25519` host key in `<data_dir>/host_key` on first startup.
  - **Zero-Enumeration Challenge-Response & Live Session Registry (`vaultwire-server`):**
    - Require cryptographic `ed25519` public-key signature verification (SSH publickey challenge-response) resolved against `vaultwire-db` before opening any channel or subsystem.
    - Reject unknown keys, disabled users, password attempts, and shell/exec requests uniformly with zero user/key enumeration.
    - Maintain an in-memory `SessionRegistry` mapping `(UserId, KeyId) -> active session handles` so revoking a key or disabling a user immediately terminates live connections.
  - **Tests & Release (`v0.6.0`):**
    - Add integration tests verifying: (1) valid keypair completes SSH-over-WS handshake and authenticates as the mapped `UserId`, (2) unknown key, disabled user, and wrong signature are rejected identically, (3) shell/exec channel requests are denied, and (4) calling `SessionRegistry::disconnect_key` drops an active connection immediately.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 7: SFTP Data Subsystem & Encrypted Control Subsystem (`v0.7.0`)**
  - **SFTP Blob Streaming (`vaultwire-server`):**
    - Implement `src/sftp/` handling `open`, `read`, `write`, `stat`, and `close` keyed by `NodeId`, enforcing `Read`/`Write` permissions via `vaultwire-db` and streaming bytes to/from `blobs.rs`.
  - **Control Subsystem (`vaultwire-server`):**
    - Implement `src/control/` as a second SSH subsystem (`vaultwire-control`) over the same authenticated session, dispatching `vaultwire-core` `ControlRequest`s (`ListYourFiles`, `ListSharedWithYou`, folder/file mutations, team queries, access-list inspection, and share grants/revokes).
  - **Tests & Release (`v0.7.0`):**
    - Add end-to-end Rust client-to-server integration tests over `ws://` verifying: (1) upload/download byte-for-byte integrity, (2) permission denials on unauthorized `NodeId`s, (3) `Your Files` and `Shared With You` (including standalone file sharing) round-trips, and (4) granting/revoking access live between two connected test users.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 8: Built-In Admin WebUI (`v0.8.0`)**
  - **Internal Control Plane (`vaultwire-server`):**
    - Implement `src/admin/` (`axum` + clean server-rendered HTML/CSS/HTMX) running concurrently inside `vaultwire-server` on `VAULTWIRE_ADMIN_BIND` (`127.0.0.1:4780` default).
    - Protect all admin routes with simple raw string comparison against `VAULTWIRE_ADMIN_PASSWORD` (fail fast at startup if unset) via a signed/HTTP-only session cookie.
    - Build clean management pages strictly for **user, device-key, and team management**:
      - Create, disable/enable, and delete users.
      - Attach `ed25519` public keys with device labels, view fingerprints, and revoke keys (triggering `SessionRegistry` live disconnect).
      - Create/delete teams and add/remove team members.
  - **Tests & Release (`v0.8.0`):**
    - Add HTTP integration tests verifying: (1) unauthenticated requests redirect/reject, (2) wrong `VAULTWIRE_ADMIN_PASSWORD` fails, (3) creating users, attaching keys (rejecting duplicates), and managing teams persist to SQLite, and (4) revoking a key via the Admin UI disconnects an active SSH-over-WS session.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 9: Iced Client Foundation, Keyring & Server Switcher (`v0.9.0`)**
  - **Explicit Connection State Machine & Keyring (`vaultwire-client`):**
    - Model client state as a strict Rust `enum ClientState` (`NeedsKeySetup`, `ServerSelect`, `Connecting`, `Connected`, `Error`).
    - On first launch (`NeedsKeySetup`), generate an `ed25519` keypair, persist the private key in the OS keyring (Windows Credential Manager, macOS Keychain, Linux Secret Service), and show a plain-English setup screen with a one-click **"Copy Device Key"** button.
  - **Saved Servers & SSH-over-WS Client (`vaultwire-client`):**
    - Persist saved servers (friendly name + `wss://`/`ws://` address) in the OS config directory and build a clean **Server Switcher** sidebar/dropdown.
    - Implement the async SSH-over-WebSocket client transport connecting to the selected server using the keyring private key with zero username prompt and dismissible plain-English error toasts.
  - **Tests & Release (`v0.9.0`):**
    - Add unit/integration tests verifying: (1) saved-server config persistence and switching, (2) state machine prevents explorer messages outside `Connected`, and (3) client transport authenticates against an in-process `vaultwire-server`.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 10: Iced File Explorer, Transfers, Teams & Sharing UI (`v0.10.0`)**
  - **File Explorer & Transfer Queue (`vaultwire-client`):**
    - Build the top-level **Your Files** and **Shared With You** views (displaying both shared folders and standalone shared files clearly), breadcrumb navigation, and folder/file actions (`New Folder`, `Upload`, `Download`, `Rename`, `Move`, `Delete`).
    - Implement background chunked upload/download tasks with live progress bars and cancel support.
  - **Teams & Sharing Management UI (`vaultwire-client`):**
    - Add a **Teams** view showing the user's teams and members.
    - Add a per-item **Access & Sharing** modal/panel showing who currently has access (users + teams + permission badges) and letting owners/`Share`-permitted users grant or revoke `Read`/`Write`/`Delete`/`Share` permissions.
    - Audit all client copy against `AGENTS.md` (zero SSH/DB jargon, plain English everywhere).
  - **Tests & Release (`v0.10.0`):**
    - Add unit tests verifying: (1) `Your Files` and `Shared With You` state transitions and breadcrumb navigation, (2) sharing modal actions are disabled when the user lacks `Share` permission, and (3) transfer progress/error states surface dismissible toasts without crashing.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.

- [x] **Phase 11: Docker/OCI Image, Unraid CA Template, Native Client Packaging & CI/CD (`v1.0.0`)**
  - **Containerization & Unraid Packaging (Root & `packaging/unraid/`):**
    - Author multi-stage rootless `Containerfile` (RHEL/AlmaLinux UBI or distroless base, SELinux-safe `/data` mount, exposing `4722` and `4780`).
    - Finalize `docker-compose.yml` and `packaging/unraid/vaultwire.xml` Unraid Community Applications template.
  - **Native Client Packaging (`packaging/client/`):**
    - Add packaging configs/scripts for `vaultwire-client` producing:
      - **macOS:** `.dmg` installer (`vaultwire-client-<version>-<arch>.dmg`).
      - **Windows:** `.msi` installer (`vaultwire-client-<version>-x64.msi`) via WiX / `cargo-wix`.
      - **Debian / Ubuntu:** `.deb` package (`vaultwire-client_<version>_amd64.deb`) via `cargo-deb`.
      - **RHEL / Fedora:** `.rpm` package (`vaultwire-client-<version>-1.x86_64.rpm`) via `cargo-generate-rpm`.
      - **Arch Linux:** `.pkg.tar.zst` package (`vaultwire-client-<version>-1-x86_64.pkg.tar.zst`) with `PKGBUILD`.
      - **Universal Linux:** `.AppImage` (`vaultwire-client-<version>-x86_64.AppImage`).
    - Include desktop entry (`.desktop`) and icon metadata so Linux packages integrate cleanly into application launchers.
  - **CI/CD & GitHub Release Automation (`.github/workflows/` & `README.md`):**
    - Add `.github/workflows/ci.yml` running workspace tests, `clippy -- -D warnings`, `rustdoc`, and `cargo-deny`.
    - Add `.github/workflows/release.yml` triggered on `v*` tags that:
      - Builds and pushes multi-arch (`linux/amd64` + `linux/arm64`) `vaultwire-server` images to GHCR.
      - Builds and uploads all six client artifacts (`.dmg`, `.msi`, `.deb`, `.rpm`, `.pkg.tar.zst`, `.AppImage`) to the GitHub Release.
      - Generates and uploads a `SHA256SUMS.txt` file **and** individual `.sha256` sidecar files covering every single installer/package.
      - Creates the GitHub Release titled exactly **`Vaultwire v1.0.0`** (dynamically `Vaultwire <tag>` for future releases) with rich release notes containing:
        1. An overview of what Vaultwire is and what `v1.0.0` includes (server, Admin WebUI, and desktop client).
        2. Clear, copy-pasteable install and verification instructions by OS/distro (macOS `.dmg`, Windows `.msi`, Debian/Ubuntu `.deb`, RHEL/Fedora `.rpm`, Arch `.pkg.tar.zst`, and `.AppImage`).
        3. The inline SHA-256 hash table for every install method alongside `SHA256SUMS.txt`.
    - Update `README.md` with Docker/Unraid setup, Cloudflare WebSocket proxy notes, and the same per-OS/distro client installation & SHA-256 verification steps.
  - **Tests & Release (`v1.0.0`):**
    - Verify `Containerfile` builds cleanly and boots with `VAULTWIRE_ADMIN_PASSWORD` + `/data` volume.
    - Verify packaging configs/scripts produce valid metadata and checksum generation works cleanly.
    - Run `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps && cargo deny check licenses`.
