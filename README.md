# Vaultwire

A self-hosted, zero-trust encrypted file-sharing system built in Rust. Vaultwire tunnels pure-Rust SSH over WebSockets (`wss://`) for end-to-end encrypted transfers behind a reverse proxy or CDN, backed by a UUID-based virtual filesystem in SQLite, a built-in internal Admin WebUI, and a cross-platform Iced desktop client.

> **Status:** Early development (`v0.1.0` scaffold). See [`SPEC.md`](SPEC.md) and [`ROADMAP.md`](ROADMAP.md) for the architecture and build plan.

## Workspace Layout

- `crates/vaultwire-core` — Shared domain types, permissions, virtual path validation, `ed25519` key parsing, and the encrypted control-channel protocol.
- `crates/vaultwire-db` — SQLite schema, migrations, identity/team management, and virtual filesystem queries.
- `crates/vaultwire-server` — Single server binary containing the SSH-over-WebSocket daemon (`:4722`), sharded UUID blob store, and built-in internal Admin WebUI (`:4780`).
- `crates/vaultwire-client` — Cross-platform Iced desktop client with OS keyring storage, saved-server switcher, file explorer (`Your Files` / `Shared With You`), teams, and sharing controls.

## Development

```bash
# Check workspace compilation
cargo check --workspace

# Run tests and lints
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
## License
Licensed under the Mozilla Public License 2.0 (MPL-2.0).
