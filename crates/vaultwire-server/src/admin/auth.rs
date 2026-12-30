// SPDX-License-Identifier: MPL-2.0

//! Authentication and signed HTTP-only session cookie middleware for the Admin WebUI.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::header::{COOKIE, LOCATION};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Name of the HTTP-only signed cookie used for admin sessions.
pub const ADMIN_COOKIE_NAME: &str = "vaultwire_admin_session";

/// Session lifetime in seconds (12 hours).
const SESSION_TTL_SECS: u64 = 12 * 60 * 60;

/// Admin authentication state holding the configured password and ephemeral HMAC key.
#[derive(Clone)]
pub struct AdminAuth {
    admin_password: String,
    signing_secret: [u8; 32],
}

impl AdminAuth {
    /// Creates a new [`AdminAuth`] with the given `VAULTWIRE_ADMIN_PASSWORD`.
    ///
    /// Uses two OS-backed UUIDv4 values hashed with SHA-256 to derive an ephemeral
    /// signing secret so forged cookies are rejected across restarts.
    #[must_use]
    pub fn new(admin_password: String) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(Uuid::new_v4().as_bytes());
        hasher.update(Uuid::new_v4().as_bytes());
        let signing_secret: [u8; 32] = hasher.finalize().into();

        Self {
            admin_password,
            signing_secret,
        }
    }

    /// Performs a raw string comparison against `VAULTWIRE_ADMIN_PASSWORD`.
    #[must_use]
    pub fn verify_password(&self, candidate: &str) -> bool {
        !self.admin_password.is_empty() && candidate == self.admin_password
    }

    /// Issues a signed session token valid for `SESSION_TTL_SECS`.
    #[must_use]
    pub fn issue_session_token(&self) -> String {
        let expires_at = now_secs().saturating_add(SESSION_TTL_SECS);
        let payload = expires_at.to_string();
        let mac = hmac_sha256(&self.signing_secret, payload.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac);
        format!("{payload}.{sig}")
    }

    /// Validates a signed session token's signature and expiration timestamp.
    #[must_use]
    pub fn verify_session_token(&self, token: &str) -> bool {
        let Some((payload, sig_b64)) = token.split_once('.') else {
            return false;
        };
        let Ok(expires_at) = payload.parse::<u64>() else {
            return false;
        };
        if now_secs() > expires_at {
            return false;
        }
        let Ok(provided_mac) = URL_SAFE_NO_PAD.decode(sig_b64) else {
            return false;
        };
        let expected_mac = hmac_sha256(&self.signing_secret, payload.as_bytes());
        constant_time_eq(&provided_mac, &expected_mac)
    }

    /// Formats the `Set-Cookie` header value for an authenticated admin session.
    #[must_use]
    pub fn build_session_cookie(&self) -> String {
        let token = self.issue_session_token();
        format!("{ADMIN_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}")
    }

    /// Formats the `Set-Cookie` header value that clears the admin session cookie.
    #[must_use]
    pub fn clear_session_cookie() -> &'static str {
        "vaultwire_admin_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    }
}

/// Axum middleware requiring a valid signed admin session cookie.
///
/// Unauthenticated `GET` requests redirect (`303 See Other`) to `/login`;
/// unauthenticated state-changing requests are rejected with `401 Unauthorized`.
pub async fn require_admin(
    State(auth): State<Arc<AdminAuth>>,
    request: Request,
    next: Next,
) -> Response {
    let authenticated = request
        .headers()
        .get_all(COOKIE)
        .iter()
        .filter_map(|val| val.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(name, value)| name == ADMIN_COOKIE_NAME && auth.verify_session_token(value));

    if authenticated {
        return next.run(request).await;
    }

    if *request.method() == Method::GET {
        (StatusCode::SEE_OTHER, [(LOCATION, "/login")]).into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "Authentication required").into_response()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
