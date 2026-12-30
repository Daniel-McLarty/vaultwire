# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
