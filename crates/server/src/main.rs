//! Topolio server.
//!
//! * `POST /api/auth/login`, `/api/auth/signup`, `/api/auth/logout`
//! * `GET  /api/auth/providers`                       configured SNS logins
//! * `GET  /api/auth/oauth/{provider}/start?next=`    go to the provider
//! * `GET  /api/auth/oauth/{provider}/callback`       back from the provider
//! * `GET  /api/me`                                   current user
//! * `GET  /api/workspaces`, `POST /api/workspaces`   the user's workspaces
//! * `GET  /api/workspaces/{ws}`                      one workspace
//! * `PATCH /api/workspaces/{ws}`                     rename it (owner only)
//! * `GET  /api/workspaces/{ws}/topologies`           saved topologies
//! * `GET  /api/workspaces/{ws}/topologies/{id}/document`  the topology document (live state)
//! * `GET|PUT|DELETE /api/workspaces/{ws}/topologies/{id}/answer-key`  the answer key (검증값)
//! * `POST /api/workspaces/{ws}/topologies/{id}/check`  grade against the answer key
//! * `GET  /ws/workspaces/{ws}/topologies/{id}`       live session (WebSocket)
//! * everything else: the built web client (`web/dist`)
//!
//! Configuration (environment variables):
//! * `TOPOLIO_ADDR`     listen address, default `0.0.0.0:8080` (all interfaces, reachable from outside;
//!                    use `127.0.0.1:8080` for local-only)
//! * `TOPOLIO_WEB_DIR`  built client directory, default `<repo>/web/dist`
//! * `TOPOLIO_DATA_DIR` where topologies are saved, default `./data`
//! * `TOPOLIO_DB`       SQLite file with accounts and workspaces,
//!   default `<data dir>/topolio.db` (test accounts user1..user10 / 1234)
//! * `TOPOLIO_PUBLIC_URL` address browsers use, for SNS login callbacks,
//!   default `http://<TOPOLIO_ADDR>`
//! * `TOPOLIO_OAUTH_<PROVIDER>_CLIENT_ID` / `_CLIENT_SECRET` turn on an SNS
//!   login (GOOGLE, KAKAO, NAVER, GITHUB); see `oauth.rs`
//!
//! The old `NETSIM_*` names are still read when the `TOPOLIO_*` one is unset,
//! and an old `<data dir>/netsim.db` is renamed to `topolio.db` on first start.

mod auth;
mod db;
mod domain;
mod oauth;
mod protocol;
mod session;
mod store;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use db::{Database, DbError, OAuthState, SqliteDb};
use domain::{Slug, TopologyKey, User};
use futures_util::{SinkExt, StreamExt};
use protocol::{ClientMsg, ServerMsg};
use serde::Deserialize;
use session::{Session, Sessions};
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
struct App {
    sessions: Arc<Sessions>,
    db: Arc<dyn Database>,
    oauth: Arc<oauth::Providers>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let addr = env_var("TOPOLIO_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let web_dir = env_var("TOPOLIO_WEB_DIR")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/dist").into());
    let data_dir = env_var("TOPOLIO_DATA_DIR").unwrap_or_else(|_| "data".into());
    let db_path = env_var("TOPOLIO_DB").unwrap_or_else(|_| {
        migrate_old_db(std::path::Path::new(&data_dir));
        format!("{data_dir}/topolio.db")
    });

    let db = SqliteDb::open(std::path::Path::new(&db_path)).expect("cannot open the database");
    let store = Arc::new(store::FileStore::new(data_dir));
    let public_url = env_var("TOPOLIO_PUBLIC_URL").unwrap_or_else(|_| format!("http://{}", addr.replace("0.0.0.0", "127.0.0.1")));
    let oauth = oauth::Providers::from_env(&public_url);
    for p in oauth.list() {
        tracing::info!("SNS login enabled: {} ({public_url}/api/auth/oauth/{}/callback)", p.name, p.id);
    }
    let app = App { sessions: Arc::new(Sessions::new(store)), db: Arc::new(db), oauth: Arc::new(oauth) };

    // Unknown paths fall back to index.html so client-side routes work.
    let client = ServeDir::new(&web_dir).fallback(ServeFile::new(format!("{web_dir}/index.html")));

    let router = Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/signup", post(signup))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/providers", get(oauth_providers))
        .route("/api/auth/oauth/{provider}/start", get(oauth_start))
        .route("/api/auth/oauth/{provider}/callback", get(oauth_callback))
        .route("/api/me", get(me))
        .route("/api/workspaces", get(list_workspaces).post(create_workspace))
        .route("/api/workspaces/{ws}", get(get_workspace).patch(rename_workspace))
        .route("/api/workspaces/{ws}/topologies", get(list_topologies))
        .route("/api/workspaces/{ws}/topologies/{id}/document", get(topology_document))
        .route(
            "/api/workspaces/{ws}/topologies/{id}/answer-key",
            get(get_answer_key).put(put_answer_key).delete(delete_answer_key),
        )
        .route("/api/workspaces/{ws}/topologies/{id}/check", post(check_topology))
        .route("/ws/workspaces/{ws}/topologies/{id}", get(open_topology))
        // Answer keys are whole topology documents.
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024))
        .fallback_service(client)
        .with_state(app);

    let listener = tokio::net::TcpListener::bind(&addr).await.expect("cannot bind address");
    tracing::info!("Topolio listening on http://{addr} (client from {web_dir}, database {db_path})");
    axum::serve(listener, router).await.expect("server error");
}

/// `TOPOLIO_<name>`, falling back to the pre-rename `NETSIM_<name>`.
pub(crate) fn env_var(name: &str) -> Result<String, std::env::VarError> {
    std::env::var(name).or_else(|e| match name.strip_prefix("TOPOLIO_") {
        Some(rest) => std::env::var(format!("NETSIM_{rest}")),
        None => Err(e),
    })
}

/// Renames `netsim.db` (and its `-wal` / `-shm` files) from before the
/// rename to `topolio.db`, unless a `topolio.db` already exists.
fn migrate_old_db(data_dir: &std::path::Path) {
    let new = data_dir.join("topolio.db");
    let old = data_dir.join("netsim.db");
    if new.exists() || !old.exists() {
        return;
    }
    for suffix in ["", "-wal", "-shm"] {
        let from = data_dir.join(format!("netsim.db{suffix}"));
        let to = data_dir.join(format!("topolio.db{suffix}"));
        if from.exists() {
            match std::fs::rename(&from, &to) {
                Ok(()) => tracing::info!("renamed {} to {}", from.display(), to.display()),
                Err(e) => tracing::warn!("cannot rename {}: {e}", from.display()),
            }
        }
    }
}

// ----- errors ---------------------------------------------------------------

/// A JSON `{ "error": "..." }` response.
fn error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": message.into() }))).into_response()
}

fn db_error(e: DbError) -> Response {
    tracing::error!("{e}");
    error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn unauthorized() -> Response {
    error(StatusCode::UNAUTHORIZED, "로그인이 필요합니다.")
}

/// The logged-in user, or a 401 response.
fn require_user(app: &App, headers: &HeaderMap) -> Result<User, Response> {
    auth::current_user(app.db.as_ref(), headers).ok_or_else(unauthorized)
}

// ----- accounts ---------------------------------------------------------------

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct SignupForm {
    username: String,
    password: String,
    #[serde(default)]
    display_name: String,
}

/// Logs the user in: a session cookie plus the user as JSON.
fn logged_in(app: &App, user: User) -> Response {
    match app.db.create_session(&user) {
        Ok(token) => ([(header::SET_COOKIE, auth::login_cookie(&token))], Json(user)).into_response(),
        Err(e) => db_error(e),
    }
}

async fn login(State(app): State<App>, Json(form): Json<LoginForm>) -> Response {
    let db = app.db.clone();
    let username = form.username.trim().to_lowercase();
    // Checking a password hash is deliberately slow; keep it off the async workers.
    let checked = tokio::task::spawn_blocking(move || db.check_login(&username, &form.password)).await;
    match checked {
        Ok(Ok(Some(user))) => logged_in(&app, user),
        Ok(Ok(None)) => error(StatusCode::UNAUTHORIZED, "아이디 또는 비밀번호가 올바르지 않습니다."),
        Ok(Err(e)) => db_error(e),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn signup(State(app): State<App>, Json(form): Json<SignupForm>) -> Response {
    let username = form.username.trim().to_lowercase();
    let valid_name = (3..=32).contains(&username.len())
        && username.starts_with(|c: char| c.is_ascii_lowercase())
        && username.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    let Some(username) = Slug::parse(&username).filter(|_| valid_name) else {
        return error(StatusCode::BAD_REQUEST, "아이디는 영문 소문자로 시작하는 3~32자(영문 소문자, 숫자, -, _)여야 합니다.");
    };
    if form.password.chars().count() < 4 {
        return error(StatusCode::BAD_REQUEST, "비밀번호는 4자 이상이어야 합니다.");
    }
    let display_name = match form.display_name.trim() {
        "" => username.to_string(),
        name => name.chars().take(40).collect(),
    };
    let db = app.db.clone();
    let created = tokio::task::spawn_blocking(move || db.create_user(&username, &display_name, &form.password)).await;
    match created {
        Ok(Ok(user)) => logged_in(&app, user),
        Ok(Err(DbError::UsernameTaken)) => error(StatusCode::CONFLICT, DbError::UsernameTaken.to_string()),
        Ok(Err(e)) => db_error(e),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn logout(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(token) = auth::session_token(&headers) {
        let _ = app.db.delete_session(&token);
    }
    ([(header::SET_COOKIE, auth::logout_cookie()), (header::SET_COOKIE, auth::logout_old_cookie())], StatusCode::NO_CONTENT).into_response()
}

async fn me(State(app): State<App>, headers: HeaderMap) -> Response {
    match require_user(&app, &headers) {
        Ok(user) => Json(user).into_response(),
        Err(r) => r,
    }
}

// ----- SNS login (OAuth 2.0) -------------------------------------------------

async fn oauth_providers(State(app): State<App>) -> Response {
    Json(app.oauth.list()).into_response()
}

#[derive(Deserialize)]
struct StartQuery {
    next: Option<String>,
}

/// Sends the browser to the provider's login page.
async fn oauth_start(State(app): State<App>, Path(provider): Path<String>, Query(q): Query<StartQuery>) -> Response {
    let Some(p) = app.oauth.get(&provider) else {
        return login_failed("사용할 수 없는 로그인 방식입니다.");
    };
    let pkce = oauth::Pkce::new();
    let state = OAuthState {
        state: oauth::random_string(),
        provider: p.id.to_string(),
        verifier: pkce.verifier.clone(),
        next: oauth::safe_next(q.next.as_deref()),
    };
    if let Err(e) = app.db.save_oauth_state(&state) {
        tracing::error!("{e}");
        return login_failed("로그인을 시작하지 못했습니다.");
    }
    Redirect::to(&p.authorize_url(&state.state, &pkce)).into_response()
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    /// Set when the user cancelled or the provider refused.
    error: Option<String>,
}

/// The provider sends the browser back here. Logs in the linked account,
/// links the identity to the user who is already logged in, or creates a
/// new account on a first SNS login.
async fn oauth_callback(
    State(app): State<App>,
    Path(provider): Path<String>,
    Query(q): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let saved = match q.state.as_deref().map(|s| app.db.take_oauth_state(s)) {
        Some(Ok(Some(saved))) if saved.provider == provider => saved,
        Some(Err(e)) => return db_error(e),
        _ => return login_failed("로그인 요청이 만료되었거나 올바르지 않습니다. 다시 시도해 주세요."),
    };
    if q.error.is_some() {
        return login_failed("SNS 로그인이 취소되었습니다.");
    }
    let (Some(p), Some(code)) = (app.oauth.get(&provider), q.code) else {
        return login_failed("SNS 로그인에 실패했습니다.");
    };
    let identity = match p.fetch_identity(app.oauth.http(), &code, &saved.verifier).await {
        Ok(identity) => identity,
        Err(e) => {
            tracing::warn!("{} login failed: {e}", p.id);
            return login_failed(&format!("{} 로그인에 실패했습니다.", p.name));
        }
    };

    let user = match auth::current_user(app.db.as_ref(), &headers) {
        Some(user) => app.db.link_identity(&user, &identity).map(|_| user),
        None => match app.db.identity_user(&identity.provider, &identity.subject) {
            Ok(Some(user)) => Ok(user),
            Ok(None) => app.db.create_identity_user(&identity),
            Err(e) => Err(e),
        },
    };
    let user = match user {
        Ok(user) => user,
        Err(DbError::IdentityTaken) => return login_failed(&DbError::IdentityTaken.to_string()),
        Err(e) => return db_error(e),
    };
    match app.db.create_session(&user) {
        Ok(token) => ([(header::SET_COOKIE, auth::login_cookie(&token))], Redirect::to(&saved.next)).into_response(),
        Err(e) => db_error(e),
    }
}

/// Back to the login page with a message it shows.
fn login_failed(message: &str) -> Response {
    let url = reqwest::Url::parse_with_params("http://x/login", [("error", message)]).expect("valid url");
    Redirect::to(&format!("/login?{}", url.query().unwrap_or_default())).into_response()
}

// ----- workspaces -------------------------------------------------------------

/// Body of creating or renaming a workspace.
#[derive(Deserialize)]
struct WorkspaceName {
    name: String,
}

/// The trimmed name if it is 1 to 40 characters, else an error response.
fn workspace_name(form: &WorkspaceName) -> Result<&str, Response> {
    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 40 {
        return Err(error(StatusCode::BAD_REQUEST, "작업공간 이름은 1~40자로 입력하세요."));
    }
    Ok(name)
}

async fn list_workspaces(State(app): State<App>, headers: HeaderMap) -> Response {
    let user = match require_user(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match app.db.workspaces(&user) {
        Ok(list) => Json(list).into_response(),
        Err(e) => db_error(e),
    }
}

async fn create_workspace(State(app): State<App>, headers: HeaderMap, Json(form): Json<WorkspaceName>) -> Response {
    let user = match require_user(&app, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let name = match workspace_name(&form) {
        Ok(name) => name,
        Err(r) => return r,
    };
    match app.db.create_workspace(&user, name) {
        Ok(ws) => (StatusCode::CREATED, Json(ws)).into_response(),
        Err(e) => db_error(e),
    }
}

/// The workspace if the logged-in user may open it, else an error response.
fn open_workspace(app: &App, headers: &HeaderMap, ws: &str) -> Result<(User, db::Workspace), Response> {
    let user = require_user(app, headers)?;
    let not_found = || error(StatusCode::NOT_FOUND, "작업공간을 찾을 수 없습니다.");
    let id = Slug::parse(ws).ok_or_else(not_found)?;
    match app.db.workspace(&user, &id) {
        Ok(Some(ws)) => Ok((user, ws)),
        Ok(None) => Err(not_found()),
        Err(e) => Err(db_error(e)),
    }
}

async fn get_workspace(State(app): State<App>, Path(ws): Path<String>, headers: HeaderMap) -> Response {
    match open_workspace(&app, &headers, &ws) {
        Ok((_, ws)) => Json(ws).into_response(),
        Err(r) => r,
    }
}

async fn rename_workspace(
    State(app): State<App>,
    Path(ws): Path<String>,
    headers: HeaderMap,
    Json(form): Json<WorkspaceName>,
) -> Response {
    // open_workspace checks the login and that the user owns it (404 otherwise).
    let (user, ws) = match open_workspace(&app, &headers, &ws) {
        Ok(found) => found,
        Err(r) => return r,
    };
    let name = match workspace_name(&form) {
        Ok(name) => name,
        Err(r) => return r,
    };
    match app.db.rename_workspace(&user, &ws.id, name) {
        Ok(Some(ws)) => Json(ws).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "작업공간을 찾을 수 없습니다."),
        Err(e) => db_error(e),
    }
}

async fn list_topologies(State(app): State<App>, Path(ws): Path<String>, headers: HeaderMap) -> Response {
    let ws = match open_workspace(&app, &headers, &ws) {
        Ok((_, ws)) => ws,
        Err(r) => return r,
    };
    match app.sessions.store().list(&ws.id) {
        Ok(list) => Json(list).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ----- answer key and grading -------------------------------------------------

/// Runs `f` on the topology's session, loading it first when no tab has it
/// open (it is unloaded again a little later, like after a tab leaves).
fn with_topology<T>(app: &App, headers: &HeaderMap, ws: &str, id: &str, f: impl FnOnce(&Session) -> T) -> Result<T, Response> {
    let (_, workspace) = open_workspace(app, headers, ws)?;
    let topology = Slug::parse(id).ok_or_else(|| error(StatusCode::NOT_FOUND, "토폴로지를 찾을 수 없습니다."))?;
    let key = TopologyKey { workspace: workspace.id, topology };
    let session = app.sessions.join(key).map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let out = f(&session);
    app.sessions.leave(session);
    Ok(out)
}

fn no_answer_key() -> Response {
    error(StatusCode::NOT_FOUND, "등록된 검증값이 없어요. 설정 메뉴의 '검증값 등록'에서 먼저 등록하세요.")
}

async fn topology_document(State(app): State<App>, Path((ws, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    match with_topology(&app, &headers, &ws, &id, |s| s.document()) {
        Ok(doc) => ([(header::CONTENT_TYPE, "application/json")], doc).into_response(),
        Err(r) => r,
    }
}

async fn get_answer_key(State(app): State<App>, Path((ws, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    match with_topology(&app, &headers, &ws, &id, |s| s.answer_key()) {
        Ok(Some(key)) => Json(key).into_response(),
        Ok(None) => no_answer_key(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct AnswerKeyForm {
    /// The solved topology document; a JSON string of it is accepted too.
    reference: serde_json::Value,
    #[serde(default)]
    explanation: String,
}

async fn put_answer_key(
    State(app): State<App>,
    Path((ws, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(form): Json<AnswerKeyForm>,
) -> Response {
    let reference = match form.reference {
        serde_json::Value::String(text) => match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => return error(StatusCode::BAD_REQUEST, format!("정답 JSON을 읽을 수 없어요: {e}")),
        },
        v => v,
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let key = match topolio_sim::grade::AnswerKey::new(reference, form.explanation, now) {
        Ok(key) => key,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    let result = with_topology(&app, &headers, &ws, &id, |s| s.set_answer_key(Some(key.clone())));
    match result {
        Ok(Ok(())) => Json(key).into_response(),
        Ok(Err(e)) => error(StatusCode::INTERNAL_SERVER_ERROR, format!("저장 실패: {e}")),
        Err(r) => r,
    }
}

async fn delete_answer_key(State(app): State<App>, Path((ws, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    match with_topology(&app, &headers, &ws, &id, |s| s.set_answer_key(None)) {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => error(StatusCode::INTERNAL_SERVER_ERROR, format!("저장 실패: {e}")),
        Err(r) => r,
    }
}

async fn check_topology(State(app): State<App>, Path((ws, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    match with_topology(&app, &headers, &ws, &id, |s| s.grade()) {
        Ok(Some(Ok((report, explanation)))) => {
            Json(serde_json::json!({ "report": report, "explanation": explanation })).into_response()
        }
        Ok(Some(Err(message))) => error(StatusCode::UNPROCESSABLE_ENTITY, message),
        Ok(None) => no_answer_key(),
        Err(r) => r,
    }
}

async fn open_topology(
    State(app): State<App>,
    Path((ws, id)): Path<(String, String)>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let (user, workspace) = match open_workspace(&app, &headers, &ws) {
        Ok(found) => found,
        Err(r) => return r,
    };
    let Some(topology) = Slug::parse(&id) else { return StatusCode::BAD_REQUEST.into_response() };
    let key = TopologyKey { workspace: workspace.id.clone(), topology };
    let hello = ServerMsg::Hello {
        user,
        workspace: key.workspace.to_string(),
        workspace_name: workspace.name,
        topology: key.topology.to_string(),
        link_delay_ms: topolio_sim::LINK_DELAY_MS,
    };
    let sessions = app.sessions.clone();
    // The topology is loaded when the first tab connects and unloaded some
    // time after the last one leaves (see `Sessions::leave`).
    upgrade.on_upgrade(move |socket| async move {
        let session = match sessions.join(key) {
            Ok(s) => s,
            Err(e) => return tracing::error!("cannot open topology: {e}"),
        };
        client_loop(socket, session.clone(), hello).await;
        sessions.leave(session);
    })
}

/// Relays between one browser tab and its session.
/// Sends one message; false once the connection is gone.
async fn send(sink: &mut (impl SinkExt<Message> + Unpin), msg: &ServerMsg) -> bool {
    match serde_json::to_string(msg) {
        Ok(json) => sink.send(Message::Text(json.into())).await.is_ok(),
        Err(_) => true,
    }
}

async fn client_loop(socket: WebSocket, session: Arc<Session>, hello: ServerMsg) {
    let (mut sink, mut stream) = socket.split();
    let mut updates = session.subscribe();

    if !send(&mut sink, &hello).await || !send(&mut sink, &session.snapshot()).await {
        return;
    }

    // Packet capture is per tab and starts off until the tab asks for it.
    let mut capture = false;
    relay_messages(&mut sink, &mut stream, &mut updates, &session, &mut capture).await;
    if capture {
        session.set_capturing(false);
    }
}

/// Passes the tab's requests to the session and the session's updates to the
/// tab until either side goes away.
async fn relay_messages(
    sink: &mut (impl SinkExt<Message> + Unpin),
    stream: &mut (impl StreamExt<Item = Result<Message, axum::Error>> + Unpin),
    updates: &mut tokio::sync::broadcast::Receiver<session::Update>,
    session: &Session,
    capture: &mut bool,
) {
    loop {
        tokio::select! {
            incoming = stream.next() => {
                let text = match incoming {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                };
                let replies = match serde_json::from_str::<ClientMsg>(&text) {
                    Ok(ClientMsg::Capture { on }) => {
                        if on != *capture {
                            *capture = on;
                            session.set_capturing(on);
                        }
                        Vec::new()
                    }
                    Ok(msg) => session.handle(msg),
                    Err(e) => vec![ServerMsg::Error { message: format!("잘못된 요청: {e}") }],
                };
                for reply in &replies {
                    if !send(sink, reply).await {
                        return;
                    }
                }
            }
            update = updates.recv() => match update {
                Ok(update) => {
                    if update.packet && !*capture {
                        continue;
                    }
                    if sink.send(Message::Text(update.json.as_ref().into())).await.is_err() {
                        break;
                    }
                }
                // Fell behind: resend the full state instead of the missed updates.
                Err(RecvError::Lagged(_)) => {
                    if !send(sink, &session.snapshot()).await {
                        break;
                    }
                }
                Err(RecvError::Closed) => break,
            },
        }
    }
}
