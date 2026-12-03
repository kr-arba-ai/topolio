//! Copies every workspace of one user to other users.
//!
//! ```text
//! cargo run -p topolio-server --example copy_workspaces -- [data dir] [from] [to...]
//! cargo run -p topolio-server --example copy_workspaces -- data user1 user2 user3
//! ```
//!
//! With no target users it copies to user2 … user10. A copy of workspace
//! `wlab-rt-ospf` for user2 gets the id `wlab-rt-ospf-user2`, the same name
//! and the same order in the list, and all of its topology files. Running it
//! again refreshes the copies (their old files are replaced). Workspaces the
//! target users made themselves are left alone. Stop the server first: it
//! keeps open topologies in memory and would save over the new files.

use rusqlite::{params, Connection};
use std::path::Path;

fn main() {
    let mut args = std::env::args().skip(1);
    let data_dir = args.next().unwrap_or_else(|| "data".into());
    let from = args.next().unwrap_or_else(|| "user1".into());
    let mut targets: Vec<String> = args.collect();
    if targets.is_empty() {
        targets = (2..=10).map(|n| format!("user{n}")).collect();
    }

    let db = {
        // Before the server's first start under the new name the file is still netsim.db.
        let dir = Path::new(&data_dir);
        let path = if !dir.join("topolio.db").exists() && dir.join("netsim.db").exists() { dir.join("netsim.db") } else { dir.join("topolio.db") };
        Connection::open(&path).expect("open the database")
    };
    let mut query = db
        .prepare("SELECT id, name, created_at FROM workspaces WHERE owner = ?1 ORDER BY created_at, id")
        .expect("prepare");
    let workspaces: Vec<(String, String, i64)> = query
        .query_map(params![from], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("read workspaces")
        .collect::<Result<_, _>>()
        .expect("read workspaces");
    if workspaces.is_empty() {
        eprintln!("{from} has no workspaces");
        std::process::exit(1);
    }

    let root = Path::new(&data_dir).join("workspaces");
    for user in &targets {
        let exists: i64 = db
            .query_row("SELECT COUNT(*) FROM users WHERE username = ?1", params![user], |r| r.get(0))
            .expect("read users");
        if exists == 0 {
            eprintln!("skipping {user}: no such user");
            continue;
        }
        for (id, name, created_at) in &workspaces {
            let copy_id = format!("{id}-{user}");
            if copy_id.len() > 64 {
                eprintln!("skipping {id} for {user}: id too long");
                continue;
            }
            db.execute(
                "INSERT INTO workspaces (id, owner, name, created_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET owner = excluded.owner, name = excluded.name, created_at = excluded.created_at",
                params![copy_id, user, name, created_at],
            )
            .expect("save workspace");

            let target = root.join(&copy_id);
            if target.exists() {
                std::fs::remove_dir_all(&target).expect("remove old copy");
            }
            let source = root.join(id);
            if source.exists() {
                copy_dir(&source, &target);
            }
        }
        println!("{user}: {} workspaces copied from {from}", workspaces.len());
    }
}

/// Copies a folder with everything in it.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create folder");
    for entry in std::fs::read_dir(from).expect("read folder") {
        let entry = entry.expect("read folder entry");
        let path = entry.path();
        let dest = to.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &dest);
        } else {
            std::fs::copy(&path, &dest).expect("copy file");
        }
    }
}
