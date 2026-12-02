//! Who is making a request, and what they may open.
//!
//! Phase 1 has no login: everyone is the local user and owns the default
//! workspace. When login arrives, `current_user` reads a session cookie and
//! `can_open_workspace` checks membership; callers stay the same.

use crate::domain::{Slug, User, WorkspaceId};
use axum::http::HeaderMap;

pub const DEFAULT_WORKSPACE: &str = "default";

pub fn current_user(_headers: &HeaderMap) -> Option<User> {
    Some(User {
        id: Slug::parse("local").expect("valid slug"),
        display_name: "Local user".into(),
    })
}

pub fn can_open_workspace(_user: &User, workspace: &WorkspaceId) -> bool {
    workspace.as_str() == DEFAULT_WORKSPACE
}
