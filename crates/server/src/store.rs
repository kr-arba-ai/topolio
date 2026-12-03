//! Saving and loading topologies.
//!
//! `TopologyStore` is the seam for persistence. Phase 1 writes JSON files
//! under `data/workspaces/<workspace>/topologies/<id>.json`; a database
//! implementation can replace it later without touching the rest.

use crate::domain::{Slug, TopologyKey, WorkspaceId};
use topolio_sim::Topology;
use serde::Serialize;
use std::io;
use std::path::PathBuf;

#[derive(Serialize)]
pub struct TopologyMeta {
    pub id: Slug,
    pub name: String,
}

pub trait TopologyStore: Send + Sync {
    fn load(&self, key: &TopologyKey) -> io::Result<Option<Topology>>;
    fn save(&self, key: &TopologyKey, topology: &Topology) -> io::Result<()>;
    fn list(&self, workspace: &WorkspaceId) -> io::Result<Vec<TopologyMeta>>;
}

pub struct FileStore {
    root: PathBuf,
}

impl FileStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        FileStore { root: root.into() }
    }

    fn dir(&self, workspace: &WorkspaceId) -> PathBuf {
        // Slugs cannot contain path separators, so this stays inside `root`.
        self.root.join("workspaces").join(workspace.as_str()).join("topologies")
    }

    fn path(&self, key: &TopologyKey) -> PathBuf {
        self.dir(&key.workspace).join(format!("{}.json", key.topology))
    }
}

impl TopologyStore for FileStore {
    fn load(&self, key: &TopologyKey) -> io::Result<Option<Topology>> {
        match std::fs::read(self.path(key)) {
            Ok(bytes) => {
                let mut topo: Topology = serde_json::from_slice(&bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                topo.after_load();
                Ok(Some(topo))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn save(&self, key: &TopologyKey, topology: &Topology) -> io::Result<()> {
        let path = self.path(key);
        std::fs::create_dir_all(self.dir(&key.workspace))?;
        let json = serde_json::to_vec_pretty(topology).map_err(io::Error::other)?;
        // Write then rename so a crash never leaves a half-written file.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(tmp, path)
    }

    fn list(&self, workspace: &WorkspaceId) -> io::Result<Vec<TopologyMeta>> {
        let mut out = Vec::new();
        let entries = match std::fs::read_dir(self.dir(workspace)) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|s| s.to_str()).and_then(Slug::parse) else { continue };
            let name = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(String::from))
                .unwrap_or_else(|| id.to_string());
            out.push(TopologyMeta { id, name });
        }
        out.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        Ok(out)
    }
}
