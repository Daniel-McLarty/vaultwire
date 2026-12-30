// SPDX-License-Identifier: MPL-2.0

//! HTTP route handlers for the Vaultwire built-in Admin WebUI.

use std::collections::HashMap;

use axum::extract::{Form, Path, State};
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use uuid::Uuid;
use vaultwire_core::keys::Ed25519PublicKey;
use vaultwire_core::models::{KeyId, UserId};
use vaultwire_db::{
    attach_key, create_team, create_user, delete_team, delete_user, disable_user, enable_user,
    grant_team_membership, list_all_teams, list_team_members, list_user_keys, list_users,
    remove_team_membership, rename_team, revoke_key_by_id, DbError,
};

use super::auth::AdminAuth;
use super::templates::{render_dashboard, render_login_page, DashboardView};
use super::AdminState;

/// Form payload for `POST /login`.
#[derive(Deserialize)]
pub struct LoginForm {
    password: String,
}

/// Form payload for creating a user or creating/renaming a team.
#[derive(Deserialize)]
pub struct NameForm {
    name: String,
}

/// Form payload for attaching an `ed25519` public key to a user.
#[derive(Deserialize)]
pub struct AttachKeyForm {
    label: String,
    public_key: String,
}

/// Form payload for adding a user to a team.
#[derive(Deserialize)]
pub struct AddMemberForm {
    user_id: Uuid,
}

/// `GET /login` — renders the admin sign-in page.
pub async fn login_page() -> Html<String> {
    Html(render_login_page(None))
}

/// `POST /login` — verifies `VAULTWIRE_ADMIN_PASSWORD` and issues a signed cookie.
pub async fn login_submit(
    State(state): State<AdminState>,
    Form(form): Form<LoginForm>,
) -> Response {
    if state.auth.verify_password(&form.password) {
        let cookie = state.auth.build_session_cookie();
        (
            StatusCode::SEE_OTHER,
            [(SET_COOKIE, cookie), (LOCATION, "/".to_owned())],
        )
            .into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Html(render_login_page(Some("Invalid admin password."))),
        )
            .into_response()
    }
}

/// `POST /logout` — clears the admin session cookie and redirects to `/login`.
pub async fn logout_submit() -> Response {
    (
        StatusCode::SEE_OTHER,
        [
            (SET_COOKIE, AdminAuth::clear_session_cookie()),
            (LOCATION, "/login"),
        ],
    )
        .into_response()
}

/// `GET /` — renders the user, device-key, and team management dashboard.
pub async fn dashboard(State(state): State<AdminState>) -> Response {
    render_dashboard_response(&state, StatusCode::OK, None)
}

/// `POST /users` — creates a new user.
pub async fn create_user_handler(
    State(state): State<AdminState>,
    Form(form): Form<NameForm>,
) -> Response {
    let name = form.name.trim();
    if name.is_empty() {
        return render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some(("User name cannot be empty.", true)),
        );
    }

    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        create_user(&mut conn, name)
    };

    match result {
        Ok(_) => redirect_home(),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to create user: {e}"), true)),
        ),
    }
}

/// `POST /users/{id}/disable` — disables a user and drops active sessions.
pub async fn disable_user_handler(
    State(state): State<AdminState>,
    Path(user_id): Path<Uuid>,
) -> Response {
    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        disable_user(&mut conn, user_id)
    };

    match result {
        Ok(()) => {
            state.registry.disconnect_user(UserId::from_uuid(user_id));
            redirect_home()
        }
        Err(DbError::UserNotFound(_)) => render_dashboard_response(
            &state,
            StatusCode::NOT_FOUND,
            Some(("User not found.", true)),
        ),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to disable user: {e}"), true)),
        ),
    }
}

/// `POST /users/{id}/enable` — re-enables a disabled user.
pub async fn enable_user_handler(
    State(state): State<AdminState>,
    Path(user_id): Path<Uuid>,
) -> Response {
    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        enable_user(&mut conn, user_id)
    };

    match result {
        Ok(()) => redirect_home(),
        Err(DbError::UserNotFound(_)) => render_dashboard_response(
            &state,
            StatusCode::NOT_FOUND,
            Some(("User not found.", true)),
        ),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to enable user: {e}"), true)),
        ),
    }
}

/// `POST /users/{id}/delete` — disconnects active sessions and deletes a user.
pub async fn delete_user_handler(
    State(state): State<AdminState>,
    Path(user_id): Path<Uuid>,
) -> Response {
    state.registry.disconnect_user(UserId::from_uuid(user_id));

    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        delete_user(&mut conn, user_id)
    };

    match result {
        Ok(()) => redirect_home(),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to delete user: {e}"), true)),
        ),
    }
}

/// `POST /users/{id}/keys` — validates and attaches an `ed25519` public key.
pub async fn attach_key_handler(
    State(state): State<AdminState>,
    Path(user_id): Path<Uuid>,
    Form(form): Form<AttachKeyForm>,
) -> Response {
    let label = form.label.trim();
    if label.is_empty() {
        return render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some(("Device label cannot be empty.", true)),
        );
    }

    let parsed = match Ed25519PublicKey::parse_openssh(form.public_key.trim()) {
        Ok(k) => k,
        Err(e) => {
            return render_dashboard_response(
                &state,
                StatusCode::BAD_REQUEST,
                Some((&format!("Invalid ed25519 public key: {e}"), true)),
            );
        }
    };

    let canonical = parsed.canonical_openssh();
    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        attach_key(&mut conn, user_id, &canonical, label)
    };

    match result {
        Ok(_) => redirect_home(),
        Err(DbError::DuplicateKey(_)) => render_dashboard_response(
            &state,
            StatusCode::CONFLICT,
            Some(("That public key is already attached to a user.", true)),
        ),
        Err(DbError::UserNotFound(_)) => render_dashboard_response(
            &state,
            StatusCode::NOT_FOUND,
            Some(("User not found.", true)),
        ),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to attach key: {e}"), true)),
        ),
    }
}

/// `POST /keys/{id}/revoke` — revokes a key and immediately drops matching live sessions.
pub async fn revoke_key_handler(
    State(state): State<AdminState>,
    Path(key_id): Path<Uuid>,
) -> Response {
    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        revoke_key_by_id(&mut conn, key_id)
    };

    match result {
        Ok(_) => {
            state.registry.disconnect_key(KeyId::from_uuid(key_id));
            redirect_home()
        }
        Err(DbError::KeyNotFound(_)) => render_dashboard_response(
            &state,
            StatusCode::NOT_FOUND,
            Some(("Key not found.", true)),
        ),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to revoke key: {e}"), true)),
        ),
    }
}

/// `POST /teams` — creates a new team.
pub async fn create_team_handler(
    State(state): State<AdminState>,
    Form(form): Form<NameForm>,
) -> Response {
    let name = form.name.trim();
    if name.is_empty() {
        return render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some(("Team name cannot be empty.", true)),
        );
    }

    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        create_team(&mut conn, name)
    };

    match result {
        Ok(_) => redirect_home(),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to create team: {e}"), true)),
        ),
    }
}

/// `POST /teams/{id}/rename` — renames an existing team.
pub async fn rename_team_handler(
    State(state): State<AdminState>,
    Path(team_id): Path<Uuid>,
    Form(form): Form<NameForm>,
) -> Response {
    let name = form.name.trim();
    if name.is_empty() {
        return render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some(("Team name cannot be empty.", true)),
        );
    }

    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        rename_team(&mut conn, team_id, name)
    };

    match result {
        Ok(()) => redirect_home(),
        Err(DbError::TeamNotFound(_)) => render_dashboard_response(
            &state,
            StatusCode::NOT_FOUND,
            Some(("Team not found.", true)),
        ),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to rename team: {e}"), true)),
        ),
    }
}

/// `POST /teams/{id}/delete` — deletes a team.
pub async fn delete_team_handler(
    State(state): State<AdminState>,
    Path(team_id): Path<Uuid>,
) -> Response {
    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        delete_team(&mut conn, team_id)
    };

    match result {
        Ok(()) => redirect_home(),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to delete team: {e}"), true)),
        ),
    }
}

/// `POST /teams/{id}/members` — adds a user to a team.
pub async fn add_team_member_handler(
    State(state): State<AdminState>,
    Path(team_id): Path<Uuid>,
    Form(form): Form<AddMemberForm>,
) -> Response {
    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        grant_team_membership(&mut conn, team_id, form.user_id)
    };

    match result {
        Ok(_) => redirect_home(),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to add team member: {e}"), true)),
        ),
    }
}

/// `POST /teams/{team_id}/members/{user_id}/remove` — removes a user from a team.
pub async fn remove_team_member_handler(
    State(state): State<AdminState>,
    Path((team_id, user_id)): Path<(Uuid, Uuid)>,
) -> Response {
    let result = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };
        remove_team_membership(&mut conn, team_id, user_id)
    };

    match result {
        Ok(()) => redirect_home(),
        Err(e) => render_dashboard_response(
            &state,
            StatusCode::BAD_REQUEST,
            Some((&format!("Failed to remove team member: {e}"), true)),
        ),
    }
}

fn redirect_home() -> Response {
    (StatusCode::SEE_OTHER, [(LOCATION, "/")]).into_response()
}

fn internal_error(msg: &str) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, msg.to_owned()).into_response()
}

fn render_dashboard_response(
    state: &AdminState,
    status: StatusCode,
    notice: Option<(&str, bool)>,
) -> Response {
    let data = {
        let Ok(mut conn) = state.db.lock() else {
            return internal_error("Database lock unavailable");
        };

        let users = match list_users(&mut conn) {
            Ok(u) => u,
            Err(e) => return internal_error(&format!("Failed to load users: {e}")),
        };

        let mut keys_by_user = HashMap::with_capacity(users.len());
        for user in &users {
            let keys = match list_user_keys(&mut conn, user.id) {
                Ok(k) => k,
                Err(e) => return internal_error(&format!("Failed to load keys: {e}")),
            };
            keys_by_user.insert(user.id, keys);
        }

        let teams = match list_all_teams(&conn) {
            Ok(t) => t,
            Err(e) => return internal_error(&format!("Failed to load teams: {e}")),
        };

        let mut members_by_team = HashMap::with_capacity(teams.len());
        for team in &teams {
            let members = match list_team_members(&conn, team.id) {
                Ok(m) => m,
                Err(e) => return internal_error(&format!("Failed to load team members: {e}")),
            };
            members_by_team.insert(team.id, members);
        }

        (users, keys_by_user, teams, members_by_team)
    };

    let (users, keys_by_user, teams, members_by_team) = data;
    let html = render_dashboard(&DashboardView {
        users: &users,
        keys_by_user: &keys_by_user,
        teams: &teams,
        members_by_team: &members_by_team,
        active_sessions: state.registry.active_count(),
        notice,
    });

    (status, Html(html)).into_response()
}
