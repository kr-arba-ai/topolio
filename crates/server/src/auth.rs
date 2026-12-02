//! Who is making a request: the login session cookie.
//!
//! Logging in creates a session in the [`Database`] and hands its random
//! token to the browser as an HttpOnly cookie; every request (including the
//! WebSocket upgrade) is matched to its user through that cookie.

use crate::db::{Database, SESSION_DAYS};
use crate::domain::User;
use axum::http::{header, HeaderMap, HeaderValue};

pub const SESSION_COOKIE: &str = "netsim_session";

/// The session token from the `Cookie` header, if any.
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value.to_string())
}

pub fn current_user(db: &dyn Database, headers: &HeaderMap) -> Option<User> {
    let token = session_token(headers)?;
    db.session_user(&token).ok().flatten()
}

/// `Set-Cookie` that logs the browser in.
pub fn login_cookie(token: &str) -> HeaderValue {
    let max_age = SESSION_DAYS * 86_400;
    HeaderValue::from_str(&format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"))
        .expect("token is hex")
}

/// `Set-Cookie` that logs the browser out.
pub fn logout_cookie() -> HeaderValue {
    HeaderValue::from_static("netsim_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}
