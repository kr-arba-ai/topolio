//! NetSim server.
//!
//! * `GET  /api/me`                                   current user
//! * `GET  /api/workspaces/{ws}/topologies`           saved topologies
//! * `GET  /ws/workspaces/{ws}/topologies/{id}`       live session (WebSocket)
//! * everything else: the built web client (`web/dist`)
//!
//! Configuration (environment variables):
//! * `NETSIM_ADDR`     listen address, default `127.0.0.1:8080`
//! * `NETSIM_WEB_DIR`  built client directory, default `<repo>/web/dist`
//! * `NETSIM_DATA_DIR` where topologies are saved, default `./data`

mod auth;
mod domain;
mod protocol;
mod session;
mod store;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use domain::{Slug, TopologyKey};
use futures_util::{SinkExt, StreamExt};
use protocol::{ClientMsg, ServerMsg};
use session::{Session, Sessions};
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
struct App {
    sessions: Arc<Sessions>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let addr = std::env::var("NETSIM_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let web_dir = std::env::var("NETSIM_WEB_DIR")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/dist").into());
    let data_dir = std::env::var("NETSIM_DATA_DIR").unwrap_or_else(|_| "data".into());

    let store = Arc::new(store::FileStore::new(data_dir));
    let app = App { sessions: Arc::new(Sessions::new(store)) };

    // Unknown paths fall back to index.html so client-side routes work.
    let client = ServeDir::new(&web_dir).fallback(ServeFile::new(format!("{web_dir}/index.html")));

    let router = Router::new()
        .route("/api/me", get(me))
        .route("/api/workspaces/{ws}/topologies", get(list_topologies))
        .route("/ws/workspaces/{ws}/topologies/{id}", get(open_topology))
        .fallback_service(client)
        .with_state(app);

    let listener = tokio::net::TcpListener::bind(&addr).await.expect("cannot bind address");
    tracing::info!("NetSim listening on http://{addr} (client from {web_dir})");
    axum::serve(listener, router).await.expect("server error");
}

async fn me(headers: HeaderMap) -> Response {
    match auth::current_user(&headers) {
        Some(user) => Json(user).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn list_topologies(State(app): State<App>, Path(ws): Path<String>, headers: HeaderMap) -> Response {
    let Some(user) = auth::current_user(&headers) else { return StatusCode::UNAUTHORIZED.into_response() };
    let Some(ws) = Slug::parse(&ws).filter(|w| auth::can_open_workspace(&user, w)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match app.sessions.store().list(&ws) {
        Ok(list) => Json(list).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn open_topology(
    State(app): State<App>,
    Path((ws, id)): Path<(String, String)>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some(user) = auth::current_user(&headers) else { return StatusCode::UNAUTHORIZED.into_response() };
    let (Some(workspace), Some(topology)) = (Slug::parse(&ws), Slug::parse(&id)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !auth::can_open_workspace(&user, &workspace) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let session = match app.sessions.get_or_open(TopologyKey { workspace, topology }) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let hello = ServerMsg::Hello {
        user,
        workspace: session.key.workspace.to_string(),
        topology: session.key.topology.to_string(),
        link_delay_ms: netsim_sim::LINK_DELAY_MS,
    };
    upgrade.on_upgrade(move |socket| client_loop(socket, session, hello))
}

/// Relays between one browser tab and its session.
async fn client_loop(socket: WebSocket, session: Arc<Session>, hello: ServerMsg) {
    let (mut sink, mut stream) = socket.split();
    let mut updates = session.subscribe();

    async fn send(sink: &mut (impl SinkExt<Message> + Unpin), msg: &ServerMsg) -> bool {
        match serde_json::to_string(msg) {
            Ok(json) => sink.send(Message::Text(json.into())).await.is_ok(),
            Err(_) => true,
        }
    }

    if !send(&mut sink, &hello).await || !send(&mut sink, &session.snapshot()).await {
        return;
    }

    loop {
        tokio::select! {
            incoming = stream.next() => {
                let text = match incoming {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                };
                let replies = match serde_json::from_str::<ClientMsg>(&text) {
                    Ok(msg) => session.handle(msg),
                    Err(e) => vec![ServerMsg::Error { message: format!("잘못된 요청: {e}") }],
                };
                for reply in &replies {
                    if !send(&mut sink, reply).await {
                        return;
                    }
                }
            }
            update = updates.recv() => match update {
                Ok(json) => {
                    if sink.send(Message::Text(json.as_ref().into())).await.is_err() {
                        break;
                    }
                }
                // Fell behind: resend the full state instead of the missed updates.
                Err(RecvError::Lagged(_)) => {
                    if !send(&mut sink, &session.snapshot()).await {
                        break;
                    }
                }
                Err(RecvError::Closed) => break,
            },
        }
    }
}
