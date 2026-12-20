# Agent Engineering Rules & Constraints — Vaultwire

You are building **Vaultwire**, a self-hosted, zero-trust encrypted file-sharing system using pure-Rust SSH-over-WebSockets (`wss://`) for transport, a UUID-backed virtual filesystem (VFS) in SQLite, a built-in internal Admin WebUI, and a cross-platform Iced desktop client. Follow these rules strictly on every commit and iteration.

## 1. Rust Style & Architecture
- **Idiomatic Rust:** Write clean, idiomatic Rust. Avoid `.unwrap()` and `.expect()` in production code.
- **Strict Crate Boundaries:**
  - `vaultwire-core`: Pure Rust domain types (`UserId`, `TeamId`, `NodeId`, `KeyId`), permission bitflags (`Read`, `Write`, `Delete`, `Share`), virtual path normalization, `ed25519` public key validation/fingerprinting, and the typed JSON/CBOR control-channel request/response protocol (for teams, sharing, and "Your Files" / "Shared With You" views). Zero dependencies on `sqlx`, `rusqlite`, `russh`, `axum`, `iced`, `tokio`, or `keyring`.
  - `vaultwire-db`: SQLite persistence layer (users, many-to-one `UNIQUE` SSH public keys, teams, team memberships, VFS nodes, ACL permissions, and audit events). Zero dependencies on `russh`, `axum`, or `iced`. All schema changes must use additive, backwards-compatible migrations (`CREATE TABLE IF NOT EXISTS` / `ALTER TABLE`).
  - `vaultwire-server`: Single server binary containing:
    1. The SSH-over-WebSockets data & control plane (`:4722` default) with pre-auth challenge-response and zero-enumeration key verification.
    2. The sharded UUID blob store (`<data_dir>/blobs/<2-char-shard>/<uuid>`).
    3. The mandatory built-in Admin WebUI (`src/admin/`, `:4780` default) for user, key, and team management only.
    Shares one SQLite pool and live in-memory session registry so revoking a key drops active sessions immediately. Zero dependencies on `iced`.
  - `vaultwire-client`: Cross-platform Iced desktop GUI. Handles first-run `ed25519` key generation into the OS keyring, saved server list & server switcher, SSH-over-WebSocket connection, full file explorer (`Your Files` / `Shared With You`), team viewer, and sharing/permission management.
- **Security Invariants (Non-Negotiable):**
  - **No raw paths on disk:** All file bytes live in `<data_dir>/blobs/<2-char-shard>/<uuid>`. Never pass a user-facing filename or virtual path directly to `std::fs` or `tokio::fs`.
  - **Strict many-to-one key mapping:** `user_keys.public_key` MUST have a `UNIQUE` constraint and map to exactly one `user_id`.
  - **Zero enumeration & challenge-response:** Unknown keys and unauthenticated WebSocket/SSH probes MUST be rejected uniformly without revealing whether a user, key, or node exists. Clients must prove private-key possession via cryptographic challenge-response before any SFTP or control subsystem is opened.
  - **No open signup:** Users and public keys are provisioned exclusively through the server's built-in Admin WebUI.
  - **Zero shell execution:** Never spawn system `ssh`, `scp`, or remote shells on either server or client.
- **Domain-Scoped Models & File Size:** Group domain structs/enums under `models/` and re-export from `models/mod.rs`. Keep single files under ~800–1,000 lines.
- **Documentation & Comments:**
  - Require `///` rustdoc comments on **all `pub` items** (and module roots) in `vaultwire-core` and `vaultwire-db`, describing **WHAT** they do without broken bracket links.
  - Only add inline comments for non-obvious security, crypto, or concurrency invariants.
- **No Unjustified `#[allow(dead_code)]`:** Wire code into live paths, gate test helpers behind `#[cfg(test)]`, or delete dead items.

## 2. Error Handling Philosophy
- Use `anyhow::Result` with descriptive `.context("...")` messages at application boundaries (`server`, `client`), and typed errors (`thiserror`) inside `vaultwire-core` and `vaultwire-db`.
- **Never crash on recoverable errors:** Bad keys, dropped WebSocket/SSH connections, missing blobs, permission denials, or unreachable servers MUST return clean protocol errors / HTTP errors / dismissible Iced toasts—never panics.
- Reserve hard exits strictly for truly unrecoverable startup failures (e.g., missing `VAULTWIRE_ADMIN_PASSWORD`, unreadable data directory, or corrupt DB lock), printing a clear human-readable message.

## 3. UI Architecture & User-Facing Copy Rules
- **Make Illegal States Unrepresentable:** Model the client connection lifecycle as an explicit Rust `enum` (`NeedsKeySetup`, `ServerSelect`, `Connecting`, `Connected`, `Error`). File explorer, team, and sharing actions MUST be structurally unreachable outside `Connected`.
- **Delete Superseded Flows:** Do not leave legacy/unused UI panels, dead messages, or dead state fields behind when refactoring.
- **Calm, Plain-English Copy:**
  - Write all client UI labels, buttons, empty states, toasts, and `README.md` prose in plain English for non-technical contractors and artists.
  - **Never** expose raw SSH/database jargon in client UI text: ban `"ed25519"`, `"authorized_keys"`, `"VFS inode"`, `"UUID blob"`, `"WebSocket upgrade"`, `"SQLite WAL"`, and `"UNIQUE constraint"`. Use plain English instead (`"Your Device Key"`, `"Copy Key to Send to Admin"`, `"Server Address"`, `"Permission denied for this item"`).

## 4. Verification & Testing Gate
- Write focused unit and integration tests (`#[cfg(test)]`) covering key uniqueness, challenge-response rejection, VFS permission enforcement, "Your Files" vs. "Shared With You" queries (including standalone shared files), path traversal rejection, sharded blob I/O, and admin provisioning routes.
- **Fast Iteration vs. Final Gate:** Scope checks while iterating (`cargo test -p <crate>` / `cargo clippy -p <crate> --all-targets -- -D warnings`). Run the full workspace gate **once** at the end of the phase before tagging:
  1. `cargo test --workspace`
  2. `cargo clippy --workspace --all-targets -- -D warnings`
  3. `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
  4. `cargo deny check licenses`
- **Behavior-Preserving Refactors:** Never delete, weaken, or `#[ignore]` existing tests during refactors.

## 5. Git Workflow, Commits & Pushing
- **Atomic Commits:** Commit and push (`git push origin main`) after any meaningful, self-contained unit of work. Never accumulate thousands of lines into a single mega-commit.
- **Conventional Commits:** Every commit message MUST follow Conventional Commits (`feat(db): ...`, `feat(server): ...`, `feat(admin): ...`, `feat(client): ...`, `fix(core): ...`, `test(server): ...`).
- **Versioning & Tagging:** Follow Semantic Versioning (`MAJOR.MINOR.PATCH`). At the end of each completed phase in `ROADMAP.md`, bump workspace versions in `Cargo.toml`, update `CHANGELOG.md` and `README.md`, commit, create an annotated GPG-signed git tag (`git tag -a vX.Y.Z -m "Release vX.Y.Z"`), and push (`git push --follow-tags`).
- **GPG Signing:** Never pass `--no-gpg-sign` or override signing configs. Pause and notify the user if GPG signing fails due to a locked keyring.

## 6. Documentation, Licensing & Attribution
- **License:** Mozilla Public License 2.0 (`MPL-2.0`). Include `// SPDX-License-Identifier: MPL-2.0` at the top of every `.rs` file.
- **Third-Party Notices:** Keep `THIRD_PARTY_NOTICES.md` and `deny.toml` updated whenever dependencies change.
- **Changelog:** Maintain `CHANGELOG.md` following Keep a Changelog (`Added`, `Changed`, `Fixed`, `Removed`).

## 7. Project Directory Layout
```text
vaultwire/
├── .github/workflows/
│   ├── ci.yml                 # Workspace test, clippy, rustdoc, cargo-deny
│   └── release.yml            # Multi-arch GHCR Docker image + cross-platform client binaries
├── assets/                    # App icons (.svg, .png, .ico, .icns)
├── packaging/
│   └── unraid/
│       └── vaultwire.xml      # Unraid Community Applications template
├── docker-compose.yml         # Ready-to-run Compose stack
├── Containerfile              # Multi-stage rootless OCI image (linux/amd64, linux/arm64)
├── AGENTS.md
├── SPEC.md
├── ROADMAP.md
├── CHANGELOG.md
├── THIRD_PARTY_NOTICES.md
├── deny.toml
├── LICENSE                    # MPL-2.0
├── README.md
├── .gitignore                 # Ignore /target, *.db, *.sqlite*, data/, .env
├── Cargo.toml                 # Workspace root
└── crates/
    ├── vaultwire-core/        # Domain models, permissions, virtual paths, key validation, control protocol
    ├── vaultwire-db/          # SQLite schema, migrations, users/keys/teams/VFS/sharing queries
    ├── vaultwire-server/      # SSH-over-WS daemon, blob store & built-in Admin WebUI
    │   └── src/
    │       ├── main.rs        # Starts SSH-over-WS (:4722) + Admin WebUI (:4780) concurrently
    │       ├── blobs.rs       # Sharded UUID blob storage & garbage collection
    │       ├── ws_ssh/        # WebSocket transport bridge, challenge-response auth & session registry
    │       ├── sftp/          # SFTP subsystem mapped to VFS + UUID blobs
    │       ├── control/       # Encrypted SSH control subsystem (teams, sharing, access lists)
    │       └── admin/         # Built-in Admin WebUI (user, key & team management only)
    └── vaultwire-client/      # Cross-platform Iced desktop client + OS keyring + server switcher
```
## 8. Phase Execution Protocol
Whenever the user says Start Phase X:
    1. Read only the target Phase X section of ROADMAP.md (plus SPEC.md only if architecture/UI rules are needed).
    2. Plan Gate: For MINOR/MAJOR feature phases, output a concise bulleted plan (files to touch + new tests) in chat and wait for approval. For small PATCH hotfixes, execute directly unless ambiguous.
    3. Execution: Execute strictly Phase X—never bleed into Phase X+1. Commit and push atomically, run the full workspace verification gate, bump version, update CHANGELOG.md/README.md, GPG-tag, and git push --follow-tags. Do not poll GitHub Actions CI.
    4. Low-Budget Checkpoint: If the user says Checkpoint or Pause, leave the working tree clean/compilable and print a concise handoff summary (completed commits, current state, next step).
