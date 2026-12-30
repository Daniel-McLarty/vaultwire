# Vaultwire

A self-hosted, zero-trust encrypted file-sharing system built in Rust. Vaultwire tunnels pure-Rust SSH over WebSockets (`wss://`) for end-to-end encrypted transfers behind a reverse proxy or CDN, backed by a UUID-based virtual filesystem in SQLite, a built-in internal Admin WebUI, and a cross-platform Iced desktop client.

> **Release:** `v1.0.0`. See [`SPEC.md`](SPEC.md) and [`ROADMAP.md`](ROADMAP.md) for the architecture and build plan.

## Quick Start (Server with Docker Compose)

1. Set an admin password and start the server:

```bash
export VAULTWIRE_ADMIN_PASSWORD="change-me-to-a-strong-password"
docker compose up -d
```

2. Open the built-in **Admin WebUI** on your local network or VPN at `http://<server-ip>:4780` to create users, attach device keys, and organize teams.
3. Point your reverse proxy or Cloudflare Tunnel at port `4722` for encrypted client connections (`wss://files.example.com`).

> **Security Note:** Never expose port `4780` (the Admin WebUI) to the public internet. Keep it restricted to your LAN, WireGuard/Tailscale VPN, or SSH port-forward.

### Cloudflare WebSocket Proxy Notes

- Enable **WebSockets** in your Cloudflare Network settings.
- Proxy your public hostname (e.g. `files.example.com`) to `<server-ip>:4722` (via Cloudflare Tunnel or origin reverse proxy with TLS).
- All filenames, folder structures, and file contents stay end-to-end encrypted inside the tunnel—Cloudflare only sees opaque WebSocket frames.

### Unraid Community Applications

Use [`packaging/unraid/vaultwire.xml`](packaging/unraid/vaultwire.xml) to deploy `ghcr.io/daniel-mclarty/vaultwire-server:latest`:
- **Port `4722`:** Encrypted client transport (`wss://` behind reverse proxy).
- **Port `4780`:** Internal Admin WebUI (LAN/VPN only).
- **`/data`:** Persistent volume (default `/mnt/user/appdata/vaultwire`) storing `vaultwire.db`, the server host key, and file blobs.
- **`VAULTWIRE_ADMIN_PASSWORD`:** Required password for signing in to the Admin WebUI.

### SELinux Hosts (RHEL / Fedora / AlmaLinux)

When running rootless Podman or Docker on SELinux-enforcing hosts, mount the data volume with `:Z` (already configured in `docker-compose.yml`):

```bash
podman run -d --name vaultwire-server \
  -p 4722:4722 -p 4780:4780 \
  -e VAULTWIRE_ADMIN_PASSWORD="change-me" \
  -v ./data:/data:Z \
  ghcr.io/daniel-mclarty/vaultwire-server:latest
```

## Desktop Client Installation & Verification

Download the installer for your platform from the [GitHub Releases](https://github.com/Daniel-McLarty/vaultwire/releases) page along with `SHA256SUMS.txt` (or the matching `.sha256` file), verify the checksum, and install:

### macOS (`.dmg`)
```bash
shasum -a 256 -c vaultwire-client-<version>-arm64.dmg.sha256
# Open the .dmg and drag Vaultwire.app to Applications
```

### Windows (`.msi`)
```powershell
Get-FileHash vaultwire-client-<version>-x64.msi -Algorithm SHA256
# Compare with the hash in SHA256SUMS.txt, then run:
msiexec /i vaultwire-client-<version>-x64.msi
```

### Debian / Ubuntu (`.deb`)
```bash
sha256sum -c vaultwire-client_<version>_amd64.deb.sha256
sudo apt install ./vaultwire-client_<version>_amd64.deb
```

### RHEL / Fedora (`.rpm`)
```bash
sha256sum -c vaultwire-client-<version>-1.x86_64.rpm.sha256
sudo dnf install ./vaultwire-client-<version>-1.x86_64.rpm
```

### Arch Linux (`.pkg.tar.zst`)
```bash
sha256sum -c vaultwire-client-<version>-1-x86_64.pkg.tar.zst.sha256
sudo pacman -U ./vaultwire-client-<version>-1-x86_64.pkg.tar.zst
```

### Universal Linux (`.AppImage`)
```bash
sha256sum -c vaultwire-client-<version>-x86_64.AppImage.sha256
chmod +x vaultwire-client-<version>-x86_64.AppImage
./vaultwire-client-<version>-x86_64.AppImage
```

On first launch, Vaultwire generates **Your Device Key** in your system keyring. Click **Copy Key to Send to Admin**, send it to your administrator to add in the Admin WebUI, and enter your **Server Address** (`wss://...`) to connect.

## Workspace Layout

- `crates/vaultwire-core` — Shared domain types, permissions, virtual path validation, `ed25519` key parsing, and the encrypted control-channel protocol.
- `crates/vaultwire-db` — SQLite schema, migrations, identity/team management, and virtual filesystem queries.
- `crates/vaultwire-server` — Single server binary containing the SSH-over-WebSocket daemon (`:4722`), sharded UUID blob store, and built-in internal Admin WebUI (`:4780`).
- `crates/vaultwire-client` — Cross-platform Iced desktop client with OS keyring storage, saved-server switcher, file explorer (`Your Files` / `Shared With You`), teams, and sharing controls.

## Development

```bash
# Run workspace tests
cargo test --workspace

# Run clippy lints
cargo clippy --workspace --all-targets -- -D warnings

# Build docs
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Check license compliance
cargo deny check licenses
```

## License

Licensed under the Mozilla Public License 2.0 ([`LICENSE`](LICENSE)).
