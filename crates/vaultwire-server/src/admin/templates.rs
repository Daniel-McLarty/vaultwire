// SPDX-License-Identifier: MPL-2.0

//! Server-rendered HTML templates for the Vaultwire built-in Admin WebUI.

use std::collections::HashMap;
use std::fmt::Write as _;

use uuid::Uuid;
use vaultwire_core::keys::Ed25519PublicKey;
use vaultwire_db::{TeamRecord, UserKeyRecord, UserRecord};

/// Escapes HTML special characters so user-supplied values cannot inject markup.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the admin sign-in page.
#[must_use]
pub fn render_login_page(error: Option<&str>) -> String {
    let error_html = match error {
        Some(msg) => format!(r#"<div class="alert error">{}</div>"#, escape_html(msg)),
        None => String::new(),
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vaultwire Admin — Sign In</title>
  <style>{CSS}</style>
</head>
<body class="login-body">
  <main class="login-card">
    <h1>Vaultwire Admin</h1>
    <p class="muted">Internal control plane for users, device keys, and teams.</p>
    {error_html}
    <form method="post" action="/login" class="stack">
      <label for="password">Admin Password</label>
      <input id="password" name="password" type="password" required autofocus autocomplete="current-password">
      <button type="submit" class="btn primary">Sign In</button>
    </form>
  </main>
</body>
</html>"#
    )
}

/// View model for rendering the Admin WebUI dashboard.
pub struct DashboardView<'a> {
    /// All users in the database.
    pub users: &'a [UserRecord],
    /// Device keys grouped by user ID.
    pub keys_by_user: &'a HashMap<Uuid, Vec<UserKeyRecord>>,
    /// All teams in the database.
    pub teams: &'a [TeamRecord],
    /// Team members grouped by team ID.
    pub members_by_team: &'a HashMap<Uuid, Vec<UserRecord>>,
    /// Active SSH-over-WebSocket session count.
    pub active_sessions: usize,
    /// Optional status/error banner `(message, is_error)`.
    pub notice: Option<(&'a str, bool)>,
}

/// Renders the main Admin WebUI dashboard.
#[must_use]
pub fn render_dashboard(view: &DashboardView<'_>) -> String {
    let notice_html = match view.notice {
        Some((msg, true)) => format!(r#"<div class="alert error">{}</div>"#, escape_html(msg)),
        Some((msg, false)) => format!(r#"<div class="alert ok">{}</div>"#, escape_html(msg)),
        None => String::new(),
    };

    let users_html = render_users_section(view.users, view.keys_by_user);
    let teams_html = render_teams_section(view.teams, view.members_by_team, view.users);

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vaultwire Admin</title>
  <style>{CSS}</style>
</head>
<body>
  <header class="topbar">
    <div>
      <h1>Vaultwire Admin</h1>
      <span class="muted">Active sessions: {active}</span>
    </div>
    <form method="post" action="/logout">
      <button type="submit" class="btn secondary">Sign Out</button>
    </form>
  </header>
  <main class="container">
    {notice_html}
    {users_html}
    {teams_html}
  </main>
</body>
</html>"#,
        active = view.active_sessions
    )
}

fn render_users_section(
    users: &[UserRecord],
    keys_by_user: &HashMap<Uuid, Vec<UserKeyRecord>>,
) -> String {
    let mut rows = String::new();
    if users.is_empty() {
        rows.push_str(r#"<p class="muted">No users yet. Create a user above to get started.</p>"#);
    } else {
        for user in users {
            let uid = user.id;
            let name = escape_html(&user.name);
            let (badge_cls, badge_text, toggle_action, toggle_label) = if user.is_active {
                ("badge ok", "Active", format!("/users/{uid}/disable"), "Disable")
            } else {
                ("badge warn", "Disabled", format!("/users/{uid}/enable"), "Enable")
            };

            let keys = keys_by_user.get(&uid).map(Vec::as_slice).unwrap_or(&[]);
            let mut keys_html = String::new();
            if keys.is_empty() {
                keys_html.push_str(r#"<li class="muted">No device keys attached.</li>"#);
            } else {
                for key in keys {
                    let kid = key.id;
                    let label = escape_html(&key.label);
                    let fingerprint = Ed25519PublicKey::parse_openssh(&key.public_key)
                        .map(|k| k.fingerprint_sha256())
                        .unwrap_or_else(|_| "invalid-key".to_owned());
                    let _ = write!(
                        keys_html,
                        r#"<li class="key-row">
                          <div>
                            <strong>{label}</strong>
                            <code class="fp">{fp}</code>
                          </div>
                          <form method="post" action="/keys/{kid}/revoke">
                            <button type="submit" class="btn danger small">Revoke</button>
                          </form>
                        </li>"#,
                        fp = escape_html(&fingerprint)
                    );
                }
            }

            let _ = write!(
                rows,
                r#"<article class="card">
                  <div class="card-head">
                    <div>
                      <h3>{name} <span class="{badge_cls}">{badge_text}</span></h3>
                      <code class="muted small-id">{uid}</code>
                    </div>
                    <div class="actions">
                      <form method="post" action="{toggle_action}">
                        <button type="submit" class="btn secondary small">{toggle_label}</button>
                      </form>
                      <form method="post" action="/users/{uid}/delete">
                        <button type="submit" class="btn danger small">Delete</button>
                      </form>
                    </div>
                  </div>
                  <h4>Device Keys</h4>
                  <ul class="key-list">{keys_html}</ul>
                  <form method="post" action="/users/{uid}/keys" class="inline-form">
                    <input name="label" type="text" placeholder="Device label (e.g. Studio Mac)" required>
                    <input name="public_key" type="text" placeholder="ssh-ed25519 AAAA..." required class="grow">
                    <button type="submit" class="btn primary small">Attach Key</button>
                  </form>
                </article>"#
            );
        }
    }

    format!(
        r#"<section class="panel">
          <div class="section-head">
            <h2>Users &amp; Device Keys</h2>
            <form method="post" action="/users" class="inline-form">
              <input name="name" type="text" placeholder="New user name" required>
              <button type="submit" class="btn primary">Create User</button>
            </form>
          </div>
          {rows}
        </section>"#
    )
}

fn render_teams_section(
    teams: &[TeamRecord],
    members_by_team: &HashMap<Uuid, Vec<UserRecord>>,
    all_users: &[UserRecord],
) -> String {
    let mut rows = String::new();
    if teams.is_empty() {
        rows.push_str(r#"<p class="muted">No teams yet.</p>"#);
    } else {
        for team in teams {
            let tid = team.id;
            let tname = escape_html(&team.name);
            let members = members_by_team.get(&tid).map(Vec::as_slice).unwrap_or(&[]);

            let mut members_html = String::new();
            if members.is_empty() {
                members_html.push_str(r#"<li class="muted">No members in this team.</li>"#);
            } else {
                for m in members {
                    let uid = m.id;
                    let uname = escape_html(&m.name);
                    let _ = write!(
                        members_html,
                        r#"<li class="key-row">
                          <span>{uname}</span>
                          <form method="post" action="/teams/{tid}/members/{uid}/remove">
                            <button type="submit" class="btn danger small">Remove</button>
                          </form>
                        </li>"#
                    );
                }
            }

            let mut user_options = String::new();
            for u in all_users {
                let already = members.iter().any(|m| m.id == u.id);
                if !already {
                    let _ = write!(
                        user_options,
                        r#"<option value="{id}">{name}</option>"#,
                        id = u.id,
                        name = escape_html(&u.name)
                    );
                }
            }

            let add_member_form = if user_options.is_empty() {
                String::from(r#"<p class="muted">All users are already members.</p>"#)
            } else {
                format!(
                    r#"<form method="post" action="/teams/{tid}/members" class="inline-form">
                      <select name="user_id" required>{user_options}</select>
                      <button type="submit" class="btn primary small">Add Member</button>
                    </form>"#
                )
            };

            let _ = write!(
                rows,
                r#"<article class="card">
                  <div class="card-head">
                    <div>
                      <h3>{tname}</h3>
                      <code class="muted small-id">{tid}</code>
                    </div>
                    <div class="actions">
                      <form method="post" action="/teams/{tid}/rename" class="inline-form">
                        <input name="name" type="text" placeholder="Rename team" required>
                        <button type="submit" class="btn secondary small">Rename</button>
                      </form>
                      <form method="post" action="/teams/{tid}/delete">
                        <button type="submit" class="btn danger small">Delete</button>
                      </form>
                    </div>
                  </div>
                  <h4>Members</h4>
                  <ul class="key-list">{members_html}</ul>
                  {add_member_form}
                </article>"#
            );
        }
    }

    format!(
        r#"<section class="panel">
          <div class="section-head">
            <h2>Teams</h2>
            <form method="post" action="/teams" class="inline-form">
              <input name="name" type="text" placeholder="New team name" required>
              <button type="submit" class="btn primary">Create Team</button>
            </form>
          </div>
          {rows}
        </section>"#
    )
}

const CSS: &str = r#"
:root { color-scheme: light dark; --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #f1f5f9; --muted: #94a3b8; --primary: #3b82f6; --danger: #ef4444; --ok: #22c55e; --warn: #f59e0b; }
@media (prefers-color-scheme: light) { :root { --bg: #f8fafc; --card: #ffffff; --border: #cbd5e1; --text: #0f172a; --muted: #64748b; } }
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
.login-body { display: grid; place-items: center; min-height: 100vh; padding: 1rem; }
.login-card { width: 100%; max-width: 380px; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.5rem; }
.topbar { display: flex; justify-content: space-between; align-items: center; padding: 1rem 1.5rem; border-bottom: 1px solid var(--border); background: var(--card); }
.topbar h1 { margin: 0; font-size: 1.25rem; }
.container { max-width: 980px; margin: 1.5rem auto; padding: 0 1rem; display: grid; gap: 1.5rem; }
.panel { display: grid; gap: 1rem; }
.section-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0.75rem; }
.section-head h2 { margin: 0; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; display: grid; gap: 0.75rem; }
.card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: start; gap: 0.75rem; }
.card-head h3 { margin: 0; display: flex; align-items: center; gap: 0.5rem; }
h4 { margin: 0.25rem 0 0; font-size: 0.9rem; color: var(--muted); }
.actions { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
.stack { display: grid; gap: 0.75rem; }
.inline-form { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
.grow { flex: 1 1 260px; }
input, select { padding: 0.45rem 0.65rem; border-radius: 6px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font: inherit; }
.btn { padding: 0.45rem 0.85rem; border-radius: 6px; border: 1px solid transparent; cursor: pointer; font: inherit; font-weight: 600; }
.btn.small { padding: 0.3rem 0.6rem; font-size: 0.85rem; }
.btn.primary { background: var(--primary); color: #fff; }
.btn.secondary { background: transparent; border-color: var(--border); color: var(--text); }
.btn.danger { background: var(--danger); color: #fff; }
.badge { font-size: 0.75rem; padding: 0.15rem 0.5rem; border-radius: 999px; font-weight: 600; }
.badge.ok { background: rgba(34, 197, 94, 0.2); color: var(--ok); }
.badge.warn { background: rgba(245, 158, 11, 0.2); color: var(--warn); }
.key-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 0.4rem; }
.key-row { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; padding: 0.45rem 0.65rem; border: 1px solid var(--border); border-radius: 6px; }
.fp { display: block; font-size: 0.8rem; color: var(--muted); word-break: break-all; }
.small-id { font-size: 0.75rem; }
.muted { color: var(--muted); }
.alert { padding: 0.75rem 1rem; border-radius: 8px; border: 1px solid var(--border); }
.alert.error { background: rgba(239, 68, 68, 0.15); border-color: var(--danger); }
.alert.ok { background: rgba(34, 197, 94, 0.15); border-color: var(--ok); }
"#;
