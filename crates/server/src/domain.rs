//! Identifiers for the ownership hierarchy: user → workspace → topology.
//!
//! Phase 1 has one built-in user and one workspace, but every request
//! already names its workspace and topology so login and multiple
//! workspaces can be added without changing the protocol.

use serde::Serialize;
use std::fmt;

/// An id safe to use in URLs and file names: 1–64 of `[A-Za-z0-9_-]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct Slug(String);

impl Slug {
    pub fn parse(s: &str) -> Option<Slug> {
        let ok = !s.is_empty()
            && s.len() <= 64
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        ok.then(|| Slug(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Slug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub type UserId = Slug;
pub type WorkspaceId = Slug;
pub type TopologyId = Slug;

/// A topology is addressed by the workspace it lives in plus its own id.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TopologyKey {
    pub workspace: WorkspaceId,
    pub topology: TopologyId,
}

#[derive(Clone, Debug, Serialize)]
pub struct User {
    pub id: UserId,
    pub display_name: String,
}
