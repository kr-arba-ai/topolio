//! A running topology shared by every client that has it open.
//!
//! The session owns the [`Topology`], advances its clock on a timer, and
//! broadcasts what happened (console text, packets, new snapshots) to all
//! connected clients. Each client sends edits through [`Session::handle`].

use crate::domain::TopologyKey;
use crate::protocol::{ClientMsg, ServerMsg};
use crate::store::TopologyStore;
use topolio_sim::grade::{grade, AnswerKey, GradeOptions, GradeReport};
use topolio_sim::undo::{Op, UndoHistory};
use topolio_sim::{NoteFrame, SimEvent, Topology};
use std::net::Ipv4Addr;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

const TICK: Duration = Duration::from_millis(15);
const AUTOSAVE_AFTER: Duration = Duration::from_secs(5);
/// A topology nobody has open is saved and unloaded after this long. The
/// wait lets a page reload reconnect without restarting the simulation.
const UNLOAD_AFTER: Duration = Duration::from_secs(30);

/// A message for every connected tab, encoded once for all of them.
#[derive(Clone)]
pub struct Update {
    pub json: Arc<str>,
    /// Packet events only go to tabs with packet capture on.
    pub packet: bool,
}

pub struct Session {
    pub key: TopologyKey,
    state: Mutex<State>,
    tx: broadcast::Sender<Update>,
    started: Instant,
    store: Arc<dyn TopologyStore>,
    /// Browser tabs connected right now.
    clients: AtomicUsize,
    /// Tabs with packet capture on. With none, packet events are not even
    /// encoded: the simulation runs, but nothing about packets is kept.
    capturing: AtomicUsize,
}

struct State {
    topology: Topology,
    /// Canvas edits that can be undone (shared by everyone editing).
    history: UndoHistory,
    /// When the first unsaved change happened.
    unsaved_since: Option<Instant>,
}

impl Session {
    fn new(key: TopologyKey, topology: Topology, store: Arc<dyn TopologyStore>) -> Arc<Self> {
        let (tx, _) = broadcast::channel(4096);
        Arc::new(Session {
            key,
            state: Mutex::new(State { topology, history: UndoHistory::default(), unsaved_since: None }),
            tx,
            started: Instant::now(),
            store,
            clients: AtomicUsize::new(0),
            capturing: AtomicUsize::new(0),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Update> {
        self.tx.subscribe()
    }

    /// A tab turned packet capture on or off.
    pub fn set_capturing(&self, on: bool) {
        if on {
            self.capturing.fetch_add(1, Ordering::SeqCst);
        } else {
            self.capturing.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic while holding the lock would be a bug in the engine; keep
        // serving the last good state instead of poisoning every client.
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn snapshot(&self) -> ServerMsg {
        State::snapshot(&self.lock())
    }

    /// Applies one client message. Returns replies meant only for that
    /// client; everything else is broadcast.
    pub fn handle(&self, msg: ClientMsg) -> Vec<ServerMsg> {
        let mut state = self.lock();
        state.topology.advance_to(self.now_ms());
        let mut replies = Vec::new();
        let mut changed = true;

        let State { topology: topo, history, .. } = &mut *state;
        match msg {
            ClientMsg::AddDevice { kind, x, y } => {
                let id = topo.add_device(kind, x, y);
                history.record(Op::TakeDevice { id });
            }
            ClientMsg::MoveDevice { id, x, y } => {
                if let Some(reverse) = topo.run_op(Op::Move { id, x, y }) {
                    history.record(reverse);
                }
            }
            ClientMsg::MoveDevices { moves, notes } => {
                let mut ops: Vec<Op> = moves.into_iter().map(|m| Op::Move { id: m.id, x: m.x, y: m.y }).collect();
                // A note keeps its size; only its corner moves.
                for m in notes {
                    if let Some(n) = topo.note(m.id) {
                        ops.push(Op::NoteFrame { id: m.id, frame: NoteFrame { x: m.x, y: m.y, w: n.w, h: n.h } });
                    }
                }
                if let Some(reverse) = topo.run_op(Op::Group(ops)) {
                    history.record(reverse);
                }
            }
            ClientMsg::ResizeDevice { id, size } => {
                if let Some(reverse) = topo.run_op(Op::Resize { id, size }) {
                    history.record(reverse);
                }
            }
            ClientMsg::RenameDevice { id, name } => {
                if let Some(reverse) = topo.run_op(Op::Rename { id, name }) {
                    history.record(reverse);
                }
            }
            ClientMsg::DeleteDevice { id } => {
                if let Some(reverse) = topo.run_op(Op::TakeDevice { id }) {
                    history.record(reverse);
                }
            }
            ClientMsg::DeleteDevices { ids, notes } => {
                let mut ops: Vec<Op> = ids.into_iter().map(|id| Op::TakeDevice { id }).collect();
                ops.extend(notes.into_iter().map(|id| Op::TakeNote { id }));
                if let Some(reverse) = topo.run_op(Op::Group(ops)) {
                    history.record(reverse);
                }
            }
            ClientMsg::Connect { a, b, cable } => match topo.connect(a, b, cable) {
                Ok(id) => history.record(Op::TakeLink { id }),
                Err(message) => {
                    replies.push(ServerMsg::Error { message });
                    changed = false;
                }
            },
            ClientMsg::DeleteLink { id } => {
                if let Some(reverse) = topo.run_op(Op::TakeLink { id }) {
                    history.record(reverse);
                }
            }
            ClientMsg::AddNote { x, y, w, h, text } => {
                let id = topo.add_note(x, y, w, h, &text);
                history.record(Op::TakeNote { id });
            }
            ClientMsg::NoteText { id, text } => {
                if let Some(reverse) = topo.run_op(Op::NoteText { id, text }) {
                    history.record(reverse);
                }
            }
            ClientMsg::NoteFrame { id, x, y, w, h } => {
                if let Some(reverse) = topo.run_op(Op::NoteFrame { id, frame: NoteFrame { x, y, w, h } }) {
                    history.record(reverse);
                }
            }
            ClientMsg::NoteColor { id, color } => {
                if let Some(reverse) = topo.run_op(Op::NoteColor { id, color }) {
                    history.record(reverse);
                }
            }
            ClientMsg::DeleteNote { id } => {
                if let Some(reverse) = topo.run_op(Op::TakeNote { id }) {
                    history.record(reverse);
                }
            }
            // Per tab; handled by the connection loop in main.rs.
            ClientMsg::Capture { .. } => changed = false,
            ClientMsg::Undo => changed = history.undo(topo),
            ClientMsg::Redo => changed = history.redo(topo),
            ClientMsg::ConsoleOpen { device } => {
                changed = false;
                if let Some(c) = topo.console_snapshot(device) {
                    replies.push(ServerMsg::ConsoleSnapshot {
                        device,
                        text: c.text,
                        prompt: c.prompt,
                        busy: c.busy,
                        hidden: c.hidden,
                        history: c.history,
                    });
                }
            }
            ClientMsg::ConsoleInput { device, line } => {
                if let Some(line) = topo.console_input(device, &line) {
                    replies.push(ServerMsg::Completion { device, line });
                }
            }
            ClientMsg::ConsoleComplete { device, line } => {
                changed = false;
                if let Some(line) = topo.console_complete(device, &line) {
                    replies.push(ServerMsg::Completion { device, line });
                }
            }
            ClientMsg::ConsoleBreak { device } => {
                changed = false;
                topo.console_interrupt(device);
            }
            ClientMsg::SetPcIp { device, ip, mask, gateway, dns } => {
                let result = (|| {
                    let ip = parse_optional_ip(&ip, "IP 주소")?;
                    let mask = parse_optional_ip(&mask, "서브넷 마스크")?;
                    let gateway = parse_optional_ip(&gateway, "기본 게이트웨이")?;
                    let dns = parse_optional_ip(&dns, "DNS 서버")?;
                    topo.set_host_ip(device, ip, mask, gateway, dns)
                })();
                if let Err(message) = result {
                    replies.push(ServerMsg::Error { message });
                    changed = false;
                }
            }
            ClientMsg::SetServices { device, services } => {
                if let Err(message) = topo.set_services(device, services) {
                    replies.push(ServerMsg::Error { message });
                    changed = false;
                }
            }
            ClientMsg::Browse { device, url } => {
                changed = false;
                if let Err(message) = topo.browse(device, &url) {
                    replies.push(ServerMsg::Error { message });
                }
            }
            ClientMsg::Snmp { device, request } => {
                changed = false;
                if let Err(message) = topo.snmp_request(device, request) {
                    replies.push(ServerMsg::Error { message });
                }
            }
            ClientMsg::ClearSyslog { device } => topo.clear_syslog(device),
            ClientMsg::UsePcDhcp { device } => {
                if let Err(message) = topo.set_pc_dhcp(device) {
                    replies.push(ServerMsg::Error { message });
                    changed = false;
                }
            }
            ClientMsg::Save => {
                changed = false;
                match self.store.save(&self.key, &state.topology) {
                    Ok(()) => {
                        state.unsaved_since = None;
                        replies.push(ServerMsg::Saved);
                    }
                    Err(e) => replies.push(ServerMsg::Error { message: format!("저장 실패: {e}") }),
                }
            }
        }

        if changed && state.unsaved_since.is_none() {
            state.unsaved_since = Some(Instant::now());
        }
        self.flush(&mut state);
        replies
    }

    /// The whole topology document as it is right now, as it gets saved
    /// (field order kept, pretty-printed).
    pub fn document(&self) -> String {
        let mut state = self.lock();
        state.topology.advance_to(self.now_ms());
        serde_json::to_string_pretty(&state.topology).unwrap_or_default()
    }

    pub fn answer_key(&self) -> Option<AnswerKey> {
        self.lock().topology.answer_key.clone()
    }

    /// Registers (or with `None` removes) the answer key and saves at once.
    /// It is not a canvas edit, so it stays out of undo/redo.
    pub fn set_answer_key(&self, key: Option<AnswerKey>) -> std::io::Result<()> {
        let mut state = self.lock();
        state.topology.answer_key = key;
        self.store.save(&self.key, &state.topology)?;
        state.unsaved_since = None;
        Ok(())
    }

    /// Grades the live topology against its answer key. `None` without a key.
    pub fn grade(&self) -> Option<Result<(GradeReport, String), String>> {
        let mut state = self.lock();
        state.topology.advance_to(self.now_ms());
        let key = state.topology.answer_key.clone()?;
        Some(key.reference_topology().map(|reference| {
            let report = grade(&reference, &state.topology, &GradeOptions::default());
            (report, key.explanation)
        }))
    }

    /// Saves now if anything changed since the last save.
    fn save_if_unsaved(&self) {
        let mut state = self.lock();
        if state.unsaved_since.is_none() {
            return;
        }
        match self.store.save(&self.key, &state.topology) {
            Ok(()) => state.unsaved_since = None,
            Err(e) => tracing::warn!("saving {:?} failed: {e}", self.key),
        }
    }

    /// Advances the clock and broadcasts the results; also autosaves.
    fn tick(&self) {
        let mut state = self.lock();
        state.topology.advance_to(self.now_ms());
        self.flush(&mut state);

        if state.unsaved_since.is_some_and(|t| t.elapsed() >= AUTOSAVE_AFTER) {
            match self.store.save(&self.key, &state.topology) {
                Ok(()) => {
                    state.unsaved_since = None;
                    self.broadcast(&ServerMsg::Saved);
                }
                Err(e) => tracing::warn!("autosave of {:?} failed: {e}", self.key),
            }
        }
    }

    fn flush(&self, state: &mut State) {
        for event in state.topology.drain_events() {
            let msg = match event {
                SimEvent::Console { device, text } => ServerMsg::Console { device, text },
                SimEvent::ConsoleClear { device } => ServerMsg::ConsoleClear { device },
                SimEvent::ConsoleState { device, prompt, busy, hidden } => ServerMsg::ConsoleState { device, prompt, busy, hidden },
                SimEvent::Packet(_) if self.capturing.load(Ordering::SeqCst) == 0 => continue,
                SimEvent::Packet(p) => ServerMsg::Packet(p),
                SimEvent::Browser { device, page } => ServerMsg::Browser { device, page },
                SimEvent::Snmp { device, result } => ServerMsg::Snmp { device, result },
            };
            self.broadcast(&msg);
        }
        if state.topology.take_dirty() {
            self.broadcast(&State::snapshot(state));
        }
    }

    fn broadcast(&self, msg: &ServerMsg) {
        if self.tx.receiver_count() == 0 {
            return;
        }
        match serde_json::to_string(msg) {
            Ok(json) => {
                let packet = matches!(msg, ServerMsg::Packet(_));
                let _ = self.tx.send(Update { json: json.into(), packet });
            }
            Err(e) => tracing::error!("cannot encode message: {e}"),
        }
    }
}

impl State {
    fn snapshot(&self) -> ServerMsg {
        ServerMsg::Snapshot {
            topology: self.topology.view(),
            can_undo: self.history.can_undo(),
            can_redo: self.history.can_redo(),
        }
    }
}

/// Empty means "not set"; anything else must be a dotted IPv4 address.
fn parse_optional_ip(text: &str, field: &str) -> Result<Option<Ipv4Addr>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse().map(Some).map_err(|_| format!("{field} 형식이 올바르지 않습니다: {text}"))
}

/// All topologies currently loaded in memory.
pub struct Sessions {
    store: Arc<dyn TopologyStore>,
    open: Mutex<HashMap<TopologyKey, Arc<Session>>>,
}

impl Sessions {
    pub fn new(store: Arc<dyn TopologyStore>) -> Self {
        Sessions { store, open: Mutex::new(HashMap::new()) }
    }

    pub fn store(&self) -> &Arc<dyn TopologyStore> {
        &self.store
    }

    /// A browser tab connected: returns the running session, loading or
    /// creating the topology first. Pair with [`Sessions::leave`].
    pub fn join(&self, key: TopologyKey) -> std::io::Result<Arc<Session>> {
        let session = self.get_or_open(key)?;
        session.clients.fetch_add(1, Ordering::SeqCst);
        Ok(session)
    }

    /// A browser tab disconnected. When nobody is left, the topology is
    /// saved and dropped from memory a little later, which also stops its
    /// clock: nothing is simulated for a topology no one has open.
    pub fn leave(self: &Arc<Self>, session: Arc<Session>) {
        if session.clients.fetch_sub(1, Ordering::SeqCst) != 1 {
            return;
        }
        let sessions = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(UNLOAD_AFTER).await;
            let mut open = sessions.open.lock().unwrap_or_else(|p| p.into_inner());
            // Someone may have come back meanwhile.
            if session.clients.load(Ordering::SeqCst) > 0 {
                return;
            }
            session.save_if_unsaved();
            if open.get(&session.key).is_some_and(|s| Arc::ptr_eq(s, &session)) {
                open.remove(&session.key);
                tracing::info!("unloaded {:?} (no one connected)", session.key);
            }
        });
    }

    /// Returns the running session, loading or creating the topology first.
    fn get_or_open(&self, key: TopologyKey) -> std::io::Result<Arc<Session>> {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = open.get(&key) {
            return Ok(s.clone());
        }
        let topology = match self.store.load(&key)? {
            Some(t) => t,
            None => Topology::new(key.topology.to_string()),
        };
        let session = Session::new(key.clone(), topology, self.store.clone());
        spawn_clock(Arc::downgrade(&session));
        open.insert(key, session.clone());
        Ok(session)
    }
}

/// Drives a session's clock until the session is dropped.
fn spawn_clock(session: std::sync::Weak<Session>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let Some(s) = session.upgrade() else { break };
            s.tick();
        }
    });
}
