# Application Specification: Vaultwire

## 1. Overview & Purpose
**Vaultwire** is a self-hosted, zero-trust encrypted file exchange built in Rust for small studios and businesses working with external contractors. It tunnels pure-Rust SSH over WebSockets (`wss://`) so the server can sit safely behind Cloudflare (DDoS/bot protection) while keeping all filenames, metadata, and file payloads 100% end-to-end encrypted inside SSH—invisible to any reverse proxy or CDN.

## 2. Transport & Anti-Enumeration Security
- **SSH-over-WebSockets (`:4722` default):** The server exposes a WebSocket upgrade endpoint (e.g., `/ws`) on a configurable non-reserved port (`4722`). Binary WebSocket frames carry raw SSH bytes directly into the embedded `russh` server.
- **Challenge-Response & Zero Enumeration:**
  - Every connection requires an `ed25519` public-key cryptographic challenge-response before any subsystem (SFTP or Control) is opened.
  - Unknown keys, disabled users, or random probes are rejected identically and immediately—never revealing valid usernames, key existence, or server structure.
  - Standard terminal `sftp` is not a supported UX target; the Vaultwire client is the primary interface.
- **Single Encrypted Tunnel for Data + Control:**
  - **SFTP Subsystem:** Streams file uploads/downloads (with chunked progress) to and from sharded UUID blobs.
  - **Vaultwire Control Subsystem:** Runs as a second SSH subsystem over the exact same authenticated session for VFS views (`Your Files`, `Shared With You`), team membership queries, and file/folder sharing permissions.

## 3. Identity, Many-to-One Keys & Admin WebUI
- **Client-Generated Keys:** On first launch, `vaultwire-client` generates an `ed25519` keypair into the OS keyring (Windows Credential Manager, macOS Keychain, Linux Secret Service) and offers a one-click copy button for the public key.
- **Strict Many-to-One Mapping:** One user can have multiple keys (multiple PCs), but each public key maps to **exactly one** `user_id` (`UNIQUE(public_key)`).
- **Built-In Admin WebUI (`:4780` default):**
  - Always compiled and started inside `vaultwire-server` on its own non-8080 internal port (`4780` default).
  - **Scope:** Strictly user, device-key, and team management (create/disable/delete users, attach/label/revoke public keys with instant active-session disconnect, create teams and manage memberships). Not a file browser.
  - **Auth:** Simple raw string match against `VAULTWIRE_ADMIN_PASSWORD` (env / Docker config), designed strictly for internal LAN/VPN access and never exposed to the public internet.

## 4. UUID-Backed VFS & Client View Model
- **Flat Sharded Blob Storage:** All file bytes live at `<data_dir>/blobs/<first-2-hex>/<uuid>`. Human names, folder hierarchies, ownership, and sharing ACLs live exclusively in SQLite.
- **Two Top-Level Client Views:**
  1. **Your Files:** Folders and files created or owned by the logged-in user.
  2. **Shared With You:** Any folder *or* standalone individual file shared with the user (directly or via a team), surfaced directly at the top level even if its parent folder is not shared.
- **Client-Side Sharing & Team Visibility:**
  - Users can view their teams and team members.
  - Owners (and users with `Share` permission) can see exactly who has access to any file or folder, grant permissions (`Read`, `Write`, `Delete`, `Share`) to other users or teams, and revoke access directly from the client UI.

## 5. Desktop Client (`vaultwire-client`)
- Built in **Iced** as a self-contained cross-platform binary (Linux, macOS, Windows).
- **Saved Servers & Server Switcher:** Remembers previously connected servers (name + `wss://` or `ws://` address) and lets the user switch between them seamlessly using their device keypair.
- **Full File Explorer:** Navigate `Your Files` and `Shared With You`, create folders, upload/download files with progress bars, rename, move, delete, inspect access lists, and manage shares.

## 6. Deployment & Future Scope
- **Server Distribution:** Multi-arch (`linux/amd64`, `linux/arm64`) rootless Docker/OCI image published to GHCR, `docker-compose.yml`, and official Unraid Community Applications XML template (`packaging/unraid/vaultwire.xml`). Single `/data` volume mount.
- **Deferred (Post-v1.0.0):** Browser-based Web/WASM client using the same SSH-over-WebSocket transport.
