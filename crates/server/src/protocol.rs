//! WebSocket messages. Every message is JSON with a `type` field.
//! The TypeScript mirror lives in `web/src/api/protocol.ts`.

use crate::domain::User;
use topolio_sim::pc::{BrowserPage, SnmpRequest, SnmpResult};
use topolio_sim::services::Services;
use topolio_sim::{CableChoice, DeviceId, DeviceKind, Endpoint, LinkId, NoteId, PacketEvent, TopologyView};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    AddDevice { kind: DeviceKind, x: f64, y: f64 },
    MoveDevice { id: DeviceId, x: f64, y: f64 },
    /// A multi-selection dragged together: one undo step. Text notes in
    /// the selection move with it (their top-left corner).
    MoveDevices {
        moves: Vec<DeviceMove>,
        #[serde(default)]
        notes: Vec<NoteMove>,
    },
    /// A node's tile size, from its resize handle.
    ResizeDevice { id: DeviceId, size: f64 },
    /// A device's canvas label, from F2 inline rename.
    RenameDevice { id: DeviceId, name: String },
    DeleteDevice { id: DeviceId },
    /// A multi-selection deleted together: one undo step. Text notes in
    /// the selection go with it.
    DeleteDevices {
        ids: Vec<DeviceId>,
        #[serde(default)]
        notes: Vec<NoteId>,
    },
    Connect { a: Endpoint, b: Endpoint, cable: CableChoice },
    DeleteLink { id: LinkId },
    /// Ask for a console's scroll-back when its window opens.
    ConsoleOpen { device: DeviceId },
    ConsoleInput { device: DeviceId, line: String },
    ConsoleComplete { device: DeviceId, line: String },
    /// Ctrl+C: stop a running ping or tracert.
    ConsoleBreak { device: DeviceId },
    /// A PC's IP configuration form. Empty strings clear a field.
    SetPcIp {
        device: DeviceId,
        ip: String,
        mask: String,
        gateway: String,
        #[serde(default)]
        dns: String,
    },
    /// A server's Services tab (DNS, DHCP, HTTP, NTP), the whole configuration.
    SetServices { device: DeviceId, services: Services },
    /// Open a URL in a PC's (or server's) web browser.
    Browse { device: DeviceId, url: String },
    /// Switch a PC to DHCP and ask for an address.
    UsePcDhcp { device: DeviceId },
    /// The MIB browser of a PC or server sends an SNMP request.
    Snmp { device: DeviceId, request: SnmpRequest },
    /// Empty a server's received syslog messages.
    ClearSyslog { device: DeviceId },
    /// A text note on the canvas: add, edit its text, move/resize, delete.
    AddNote { x: f64, y: f64, w: f64, h: f64, text: String },
    NoteText { id: NoteId, text: String },
    NoteFrame { id: NoteId, x: f64, y: f64, w: f64, h: f64 },
    /// One of the note colours (`topolio_sim::note::NOTE_COLORS`).
    NoteColor { id: NoteId, color: String },
    DeleteNote { id: NoteId },
    /// Packet capture on or off for this tab. Off (the default until the
    /// tab says otherwise) means no packet events are sent to it.
    Capture { on: bool },
    /// Ctrl+Z / Ctrl+Y: canvas edits (devices, positions, cables).
    Undo,
    Redo,
    Save,
}

#[derive(Debug, Deserialize)]
pub struct DeviceMove {
    pub id: DeviceId,
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Deserialize)]
pub struct NoteMove {
    pub id: NoteId,
    pub x: f64,
    pub y: f64,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Hello { user: User, workspace: String, workspace_name: String, topology: String, link_delay_ms: u64 },
    /// The whole topology, and whether there is anything to undo/redo.
    Snapshot { topology: TopologyView, can_undo: bool, can_redo: bool },
    Console { device: DeviceId, text: String },
    ConsoleClear { device: DeviceId },
    /// `hidden`: the prompt asks for a password (input not shown).
    ConsoleState { device: DeviceId, prompt: String, busy: bool, hidden: bool },
    ConsoleSnapshot { device: DeviceId, text: String, prompt: String, busy: bool, hidden: bool, history: Vec<String> },
    Completion { device: DeviceId, line: String },
    Packet(PacketEvent),
    /// A web browser finished loading a page (or failed).
    Browser { device: DeviceId, page: BrowserPage },
    /// The MIB browser's answer.
    Snmp { device: DeviceId, result: SnmpResult },
    Saved,
    Error { message: String },
}
