# Third-Party Notices

Vaultwire is licensed under the Mozilla Public License 2.0 (`MPL-2.0`).

This project uses open-source Rust crates from crates.io. A full, up-to-date list of third-party dependencies and their licenses can be inspected at any time via `cargo deny list` or `cargo metadata`.

## Direct Dependencies (`v0.1.0`)

| Crate | License | Usage |
| :--- | :--- | :--- |
| `base64` | MIT OR Apache-2.0 | OpenSSH public key decoding & SHA-256 fingerprint encoding |
| `bitflags` | MIT OR Apache-2.0 | VFS permission bitflags (`Read`, `Write`, `Delete`, `Share`) |
| `serde` | MIT OR Apache-2.0 | Serialization of core domain types |
| `serde_json` | MIT OR Apache-2.0 | Control-channel JSON message encoding and decoding |
| `sha2` | MIT OR Apache-2.0 | SHA-256 public key fingerprinting |
| `thiserror` | MIT OR Apache-2.0 | Typed domain error definitions |
| `uuid` | Apache-2.0 OR MIT | Strongly typed `UserId`, `TeamId`, `NodeId`, and `KeyId` identifiers |

## Additional Workspace & Client Dependencies (`v0.9.0`)

| Crate | License | Usage |
| :--- | :--- | :--- |
| `anyhow` | MIT OR Apache-2.0 | Application-level error context |
| `async-trait` | MIT OR Apache-2.0 | Async trait implementations for SSH client/server handlers |
| `axum` | MIT | HTTP/WebSocket server and built-in Admin WebUI |
| `directories` | MIT OR Apache-2.0 | OS-native config directory resolution for saved servers |
| `futures-util` | MIT OR Apache-2.0 | Async stream/sink adapters |
| `iced` | MIT | Cross-platform desktop GUI |
| `keyring` | MIT OR Apache-2.0 | OS keyring storage for client device keys |
| `rfd` | MIT | Native file open/save dialogs for client uploads and downloads |
| `rusqlite` | MIT | Embedded SQLite persistence |
| `russh` / `russh-sftp` | Apache-2.0 | Pure-Rust SSH and SFTP protocol implementation |
| `tokio` | MIT | Async runtime |
| `tokio-tungstenite` | MIT | Async WebSocket client/server transport (`ws://` and `wss://`) |
