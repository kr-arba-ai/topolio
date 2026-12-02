//! Accounts, login sessions and workspaces.
//!
//! [`Database`] is the seam: the rest of the server only talks to the
//! trait. [`SqliteDb`] is the test database (one file next to the saved
//! topologies); a server database such as PostgreSQL can implement the
//! same trait later without touching the handlers.
//!
//! Topologies themselves stay in [`crate::store`]; the database only knows
//! which workspaces exist and who owns them.

use crate::domain::{Slug, User, WorkspaceId};
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// How long a login lasts.
pub const SESSION_DAYS: u64 = 30;
/// Test accounts created in an empty database: user1 … user10.
const TEST_USERS: u32 = 10;
const TEST_PASSWORD: &str = "1234";
/// The workspace that existed before accounts did; given to user1.
const LEGACY_WORKSPACE: &str = "default";

pub type DbResult<T> = Result<T, DbError>;

#[derive(Debug)]
pub enum DbError {
    /// Sign-up with a username that is already in use.
    UsernameTaken,
    Other(String),
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::UsernameTaken => f.write_str("이미 사용 중인 아이디입니다."),
            DbError::Other(e) => write!(f, "데이터베이스 오류: {e}"),
        }
    }
}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        DbError::Other(e.to_string())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Workspace {
    pub id: WorkspaceId,
    pub name: String,
    /// Unix seconds.
    pub created_at: u64,
}

pub trait Database: Send + Sync {
    /// The user if the username exists and the password matches.
    fn check_login(&self, username: &str, password: &str) -> DbResult<Option<User>>;
    fn create_user(&self, username: &Slug, display_name: &str, password: &str) -> DbResult<User>;

    /// Starts a login session and returns its secret token (the cookie value).
    fn create_session(&self, user: &User) -> DbResult<String>;
    fn session_user(&self, token: &str) -> DbResult<Option<User>>;
    fn delete_session(&self, token: &str) -> DbResult<()>;

    fn workspaces(&self, user: &User) -> DbResult<Vec<Workspace>>;
    fn create_workspace(&self, user: &User, name: &str) -> DbResult<Workspace>;
    /// The workspace if it exists and the user may open it.
    fn workspace(&self, user: &User, id: &WorkspaceId) -> DbResult<Option<Workspace>>;
}

pub struct SqliteDb {
    conn: Mutex<Connection>,
}

impl SqliteDb {
    /// Opens (or creates) the database file, creating the tables and the
    /// test accounts on first use.
    pub fn open(path: &Path) -> DbResult<SqliteDb> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| DbError::Other(e.to_string()))?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS users (
                 username      TEXT PRIMARY KEY,
                 display_name  TEXT NOT NULL,
                 password_hash TEXT NOT NULL,
                 created_at    INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sessions (
                 token      TEXT PRIMARY KEY,
                 username   TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS workspaces (
                 id         TEXT PRIMARY KEY,
                 owner      TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                 name       TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );",
        )?;
        let db = SqliteDb { conn: Mutex::new(conn) };
        db.seed()?;
        Ok(db)
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Test data for an empty database: user1..user10 with password 1234,
    /// and the pre-login `default` workspace owned by user1.
    fn seed(&self) -> DbResult<()> {
        let count: i64 = self.conn().query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        if count > 0 {
            return Ok(());
        }
        for n in 1..=TEST_USERS {
            let name = format!("user{n}");
            self.create_user(&Slug::parse(&name).expect("valid"), &name, TEST_PASSWORD)?;
        }
        self.conn().execute(
            "INSERT OR IGNORE INTO workspaces (id, owner, name, created_at) VALUES (?1, 'user1', ?2, ?3)",
            params![LEGACY_WORKSPACE, "기본 작업공간", now()],
        )?;
        tracing::info!("created test accounts user1..user{TEST_USERS} (password {TEST_PASSWORD})");
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hash_password(password: &str) -> DbResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| DbError::Other(e.to_string()))
}

fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// 32 random bytes as hex.
fn random_token() -> String {
    let bytes: [u8; 32] = rand::thread_rng().gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn user_from(username: String, display_name: String) -> Option<User> {
    Some(User { id: Slug::parse(&username)?, display_name })
}

impl Database for SqliteDb {
    fn check_login(&self, username: &str, password: &str) -> DbResult<Option<User>> {
        let row: Option<(String, String, String)> = self
            .conn()
            .query_row(
                "SELECT username, display_name, password_hash FROM users WHERE username = ?1",
                [username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        // Hashing happens outside the lock: it is deliberately slow.
        Ok(row.and_then(|(name, display, hash)| {
            verify_password(password, &hash).then(|| user_from(name, display)).flatten()
        }))
    }

    fn create_user(&self, username: &Slug, display_name: &str, password: &str) -> DbResult<User> {
        let hash = hash_password(password)?;
        let inserted = self.conn().execute(
            "INSERT OR IGNORE INTO users (username, display_name, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![username.as_str(), display_name, hash, now()],
        )?;
        if inserted == 0 {
            return Err(DbError::UsernameTaken);
        }
        Ok(User { id: username.clone(), display_name: display_name.to_string() })
    }

    fn create_session(&self, user: &User) -> DbResult<String> {
        let token = random_token();
        let conn = self.conn();
        conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [now()])?;
        conn.execute(
            "INSERT INTO sessions (token, username, expires_at) VALUES (?1, ?2, ?3)",
            params![token, user.id.as_str(), now() + SESSION_DAYS * 86_400],
        )?;
        Ok(token)
    }

    fn session_user(&self, token: &str) -> DbResult<Option<User>> {
        let row: Option<(String, String)> = self
            .conn()
            .query_row(
                "SELECT u.username, u.display_name FROM sessions s JOIN users u ON u.username = s.username
                 WHERE s.token = ?1 AND s.expires_at >= ?2",
                params![token, now()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(name, display)| user_from(name, display)))
    }

    fn delete_session(&self, token: &str) -> DbResult<()> {
        self.conn().execute("DELETE FROM sessions WHERE token = ?1", [token])?;
        Ok(())
    }

    fn workspaces(&self, user: &User) -> DbResult<Vec<Workspace>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT id, name, created_at FROM workspaces WHERE owner = ?1 ORDER BY created_at, id")?;
        let rows = stmt.query_map([user.id.as_str()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, u64>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, created_at) = row?;
            if let Some(id) = Slug::parse(&id) {
                out.push(Workspace { id, name, created_at });
            }
        }
        Ok(out)
    }

    fn create_workspace(&self, user: &User, name: &str) -> DbResult<Workspace> {
        // A short random id: it names the folder the topologies are saved in.
        let id = Slug::parse(&format!("w{}", &random_token()[..10])).expect("valid slug");
        let created_at = now();
        self.conn().execute(
            "INSERT INTO workspaces (id, owner, name, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id.as_str(), user.id.as_str(), name, created_at],
        )?;
        Ok(Workspace { id, name: name.to_string(), created_at })
    }

    fn workspace(&self, user: &User, id: &WorkspaceId) -> DbResult<Option<Workspace>> {
        let row: Option<(String, u64)> = self
            .conn()
            .query_row(
                "SELECT name, created_at FROM workspaces WHERE id = ?1 AND owner = ?2",
                params![id.as_str(), user.id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(name, created_at)| Workspace { id: id.clone(), name, created_at }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_accounts_sessions_and_workspaces() {
        let dir = std::env::temp_dir().join(format!("netsim-db-test-{}", random_token()));
        let db = SqliteDb::open(&dir.join("netsim.db")).unwrap();

        assert!(db.check_login("user3", "1234").unwrap().is_some());
        assert!(db.check_login("user3", "wrong").unwrap().is_none());
        assert!(db.check_login("nobody", "1234").unwrap().is_none());

        let user1 = db.check_login("user1", "1234").unwrap().unwrap();
        let token = db.create_session(&user1).unwrap();
        assert_eq!(db.session_user(&token).unwrap().unwrap().id, user1.id);
        db.delete_session(&token).unwrap();
        assert!(db.session_user(&token).unwrap().is_none());

        // user1 owns the workspace from before accounts existed; others don't see it.
        let legacy = Slug::parse(LEGACY_WORKSPACE).unwrap();
        assert!(db.workspace(&user1, &legacy).unwrap().is_some());
        let user2 = db.check_login("user2", "1234").unwrap().unwrap();
        assert!(db.workspace(&user2, &legacy).unwrap().is_none());
        let made = db.create_workspace(&user2, "실습").unwrap();
        assert_eq!(db.workspaces(&user2).unwrap().len(), 1);
        assert!(db.workspace(&user1, &made.id).unwrap().is_none());

        let name = Slug::parse("newbie").unwrap();
        db.create_user(&name, "New", "pw12").unwrap();
        assert!(matches!(db.create_user(&name, "Again", "x"), Err(DbError::UsernameTaken)));

        // Reopening keeps the data and does not seed twice.
        drop(db);
        let db = SqliteDb::open(&dir.join("netsim.db")).unwrap();
        assert!(db.check_login("newbie", "pw12").unwrap().is_some());
        let _ = std::fs::remove_dir_all(dir);
    }
}
