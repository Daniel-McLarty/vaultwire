// SPDX-License-Identifier: MPL-2.0

//! Built-in internal Admin WebUI for user, device-key, and team management.

pub mod auth;
pub mod handlers;
pub mod templates;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use tokio::net::TcpListener;
use vaultwire_db::Connection;

use self::auth::{require_admin, AdminAuth};
use crate::ws_ssh::registry::SessionRegistry;

/// Default Admin WebUI listen address (`VAULTWIRE_ADMIN_BIND`).
pub const DEFAULT_ADMIN_BIND: &str = "127.0.0.1:4780";

/// Shared state for the Admin WebUI `axum` router.
#[derive(Clone)]
pub struct AdminState {
    pub(crate) db: Arc<Mutex<Connection>>,
    pub(crate) registry: SessionRegistry,
    pub(crate) auth: Arc<AdminAuth>,
}

impl AdminState {
    /// Creates a new [`AdminState`] sharing the server's SQLite pool and [`SessionRegistry`].
    #[must_use]
    pub fn new(
        db: Arc<Mutex<Connection>>,
        registry: SessionRegistry,
        admin_password: String,
    ) -> Self {
        Self {
            db,
            registry,
            auth: Arc::new(AdminAuth::new(admin_password)),
        }
    }
}

/// Builds the Admin WebUI [`Router`] with authentication middleware on all management routes.
pub fn router(state: AdminState) -> Router {
    let auth = Arc::clone(&state.auth);

    let protected = Router::new()
        .route("/", get(handlers::dashboard))
        .route("/logout", post(handlers::logout_submit))
        .route("/users", post(handlers::create_user_handler))
        .route("/users/{id}/disable", post(handlers::disable_user_handler))
        .route("/users/{id}/enable", post(handlers::enable_user_handler))
        .route("/users/{id}/delete", post(handlers::delete_user_handler))
        .route("/users/{id}/keys", post(handlers::attach_key_handler))
        .route("/keys/{id}/revoke", post(handlers::revoke_key_handler))
        .route("/teams", post(handlers::create_team_handler))
        .route("/teams/{id}/rename", post(handlers::rename_team_handler))
        .route("/teams/{id}/delete", post(handlers::delete_team_handler))
        .route("/teams/{id}/members", post(handlers::add_team_member_handler))
        .route(
            "/teams/{team_id}/members/{user_id}/remove",
            post(handlers::remove_team_member_handler),
        )
        .layer(middleware::from_fn_with_state(auth, require_admin));

    Router::new()
        .route("/login", get(handlers::login_page).post(handlers::login_submit))
        .merge(protected)
        .with_state(state)
}

/// Starts the Admin WebUI HTTP server on `bind`.
pub async fn serve(bind: SocketAddr, state: AdminState) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind Admin WebUI listener on {bind}"))?;

    axum::serve(listener, router(state))
        .await
        .context("Admin WebUI server exited unexpectedly")
}
