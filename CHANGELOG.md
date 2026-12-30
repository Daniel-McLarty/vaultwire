# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added
- Initial 4-crate Cargo workspace (`vaultwire-core`, `vaultwire-db`, `vaultwire-server`, `vaultwire-client`) under `MPL-2.0`.
- `deny.toml` license policy, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `README.md`, and `.gitignore`.
- `vaultwire-core` domain models:
  - Strongly typed UUID wrappers (`UserId`, `TeamId`, `NodeId`, `KeyId`).
  - `Permission` bitflags (`Read`, `Write`, `Delete`, `Share`) with helper predicates and union/merge helpers.
  - `VirtualPath` normalization rejecting `..`, backslashes, null bytes, and control characters.
  - `Ed25519PublicKey` parser, canonical OpenSSH string normalization, and SHA-256 fingerprint generation.
