//! A topology: devices, cables between them, and the simulated clock.

use crate::addr::MacAddr;
use crate::device::{Action, DeviceKind, Node, Timer};
use crate::events::{Layer, PacketEvent, SimEvent};
use crate::interface::{IfaceAddr, Interface};
use crate::packet::Frame;
use crate::pc::{Pc, PC_MODEL, SERVER_MODEL};
use crate::router::{Router, ROUTER_MODEL};
use crate::switch::{Switch, L3_SWITCH_MODEL, SWITCH_MODEL};
use crate::{DeviceId, LinkId};
use std::net::Ipv4Addr;
use serde::{Deserialize, Serialize};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap};

/// Time a frame takes to cross a cable. Deliberately slow so packet
/// movement is visible; ping round-trip times are reported in this scale.
pub const LINK_DELAY_MS: u64 = 300;
/// How long a dropped packet's marker stays on the canvas.
pub const DROP_DISPLAY_MS: u64 = 900;
const CONSOLE_LOG_LIMIT: usize = 64 * 1024;

/// A device on the canvas.
#[derive(Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub model: String,
    /// Canvas label ("Router0"). Independent from the configured hostname.
    pub name: String,
    pub x: f64,
    pub y: f64,
    /// Tile size on the canvas in px, set with the node's resize handle.
    #[serde(default = "default_node_size")]
    pub size: f64,
    /// The type-specific part, saved as a `router`, `switch` or `pc` field.
    #[serde(flatten)]
    pub node: Node,
    /// Console port (`Console` on IOS devices, `RS 232` on PCs) for the
    /// console cable. Derived from the links, never saved.
    #[serde(skip)]
    pub console: Option<Interface>,
}

/// Endpoint index of a device's console port (not one of its ports).
pub const CONSOLE_PORT: usize = 1000;

/// Tile size of a new device, and of devices saved before sizes existed.
pub const NODE_SIZE_DEFAULT: f64 = 64.0;
pub const NODE_SIZE_MIN: f64 = 40.0;
pub const NODE_SIZE_MAX: f64 = 160.0;
/// Longest canvas label a device can get (F2 rename).
pub const DEVICE_NAME_MAX: usize = 40;

fn default_node_size() -> f64 {
    NODE_SIZE_DEFAULT
}

impl Device {
    pub fn kind(&self) -> DeviceKind {
        self.node.kind()
    }

    /// Creates the console port (after adding or loading the device).
    fn init_console(&mut self) {
        let name = if matches!(self.node, Node::Pc(_)) { "RS 232" } else { "Console" };
        self.console = Some(Interface::new(name.into(), MacAddr::ZERO, true));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub device: DeviceId,
    pub iface: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CableType {
    Straight,
    Crossover,
    /// Rollover cable from a PC's RS 232 port to a device's console port.
    Console,
}

/// What the user picked in the palette; `Auto` picks the correct cable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CableChoice {
    Auto,
    Straight,
    Crossover,
    Console,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Link {
    pub id: LinkId,
    pub a: Endpoint,
    pub b: Endpoint,
    pub cable: CableType,
}

impl Link {
    pub fn other(&self, end: Endpoint) -> Option<Endpoint> {
        if end == self.a {
            Some(self.b)
        } else if end == self.b {
            Some(self.a)
        } else {
            None
        }
    }

    pub fn touches(&self, device: DeviceId) -> bool {
        self.a.device == device || self.b.device == device
    }
}

pub struct ConsoleSnapshot {
    /// Scroll-back since the server started (not saved).
    pub text: String,
    pub prompt: String,
    pub busy: bool,
    /// The prompt asks for a password.
    pub hidden: bool,
    /// Saved command history, oldest first.
    pub history: Vec<String>,
}

enum Task {
    Deliver { link: LinkId, to: Endpoint, frame: Frame },
    Timer { device: DeviceId, timer: Timer },
}

struct Scheduled {
    at: u64,
    seq: u64,
    task: Task,
}

// Ordered by time, then by insertion so equal times run first-in first-out.
impl Ord for Scheduled {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.at, self.seq).cmp(&(other.at, other.seq))
    }
}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Scheduled {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Scheduled {}

/// Simulation state that is rebuilt on load rather than saved.
#[derive(Default)]
struct Runtime {
    now_ms: u64,
    queue: BinaryHeap<Reverse<Scheduled>>,
    seq: u64,
    next_packet_id: u64,
    events: Vec<SimEvent>,
    dirty: bool,
    /// Console scroll-back per device, so a newly opened window shows it.
    consoles: BTreeMap<DeviceId, String>,
}

#[derive(Serialize, Deserialize)]
pub struct Topology {
    pub name: String,
    pub(crate) devices: BTreeMap<DeviceId, Device>,
    pub(crate) links: BTreeMap<LinkId, Link>,
    /// Text notes on the canvas (see `note.rs`).
    #[serde(default)]
    pub(crate) notes: BTreeMap<crate::note::NoteId, crate::note::Note>,
    next_device_id: DeviceId,
    next_link_id: LinkId,
    next_mac: u64,
    #[serde(default = "first_id")]
    pub(crate) next_note_id: crate::note::NoteId,
    /// The workspace's answer key (`검증값`), saved with the document.
    /// Not part of undo/redo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_key: Option<crate::grade::AnswerKey>,
    #[serde(skip)]
    rt: Runtime,
}

fn first_id() -> crate::note::NoteId {
    1
}

impl Topology {
    /// Something the clients see changed; a new snapshot goes out.
    pub(crate) fn mark_dirty(&mut self) {
        self.rt.dirty = true;
    }

    pub fn new(name: impl Into<String>) -> Self {
        Topology {
            name: name.into(),
            devices: BTreeMap::new(),
            links: BTreeMap::new(),
            notes: BTreeMap::new(),
            next_device_id: 1,
            next_link_id: 1,
            next_mac: 0,
            next_note_id: 1,
            answer_key: None,
            rt: Runtime::default(),
        }
    }

    /// Call after deserializing: derives link states without console noise.
    pub fn after_load(&mut self) {
        for dev in self.devices.values_mut() {
            dev.node.after_load();
            dev.init_console();
        }
        let console_ends: Vec<(Endpoint, LinkId)> = self
            .links
            .values()
            .flat_map(|l| [(l.a, l.id), (l.b, l.id)])
            .filter(|(e, _)| e.iface == CONSOLE_PORT)
            .collect();
        for (end, id) in console_ends {
            if let Some(ifc) = self.iface_mut(end) {
                ifc.link = Some(id);
            }
        }
        let ids: Vec<DeviceId> = self.devices.keys().copied().collect();
        for &id in &ids {
            self.console_write(id, self.devices[&id].node.boot_banner());
        }
        self.update_link_states(false);
        for id in ids {
            let timers = self.devices[&id].node.start_timers();
            self.apply(id, timers);
        }
        self.rt.dirty = false;
    }

    pub fn now_ms(&self) -> u64 {
        self.rt.now_ms
    }

    // ----- editing -------------------------------------------------------

    pub fn add_device(&mut self, kind: DeviceKind, x: f64, y: f64) -> DeviceId {
        let id = self.next_device_id;
        self.next_device_id += 1;

        let mut counter = self.next_mac;
        let next_mac = || {
            counter += 1;
            MacAddr::from_counter(counter)
        };
        let (node, model, prefix) = match kind {
            DeviceKind::Router => (Node::Router(Router::new(next_mac)), ROUTER_MODEL, "Router"),
            DeviceKind::Switch => (Node::Switch(Switch::new(next_mac)), SWITCH_MODEL, "Switch"),
            DeviceKind::L3Switch => (Node::Switch(Switch::new_layer3(next_mac)), L3_SWITCH_MODEL, "L3Switch"),
            DeviceKind::Pc => (Node::Pc(Pc::new(next_mac)), PC_MODEL, "PC"),
            DeviceKind::Server => (Node::Pc(Pc::new_server(next_mac)), SERVER_MODEL, "Server"),
            DeviceKind::Firewall => (Node::Router(Router::new_firewall(next_mac)), crate::asa::FIREWALL_MODEL, "Firewall"),
        };
        self.next_mac = counter;

        let name = self.free_name(prefix);
        let banner = node.boot_banner();
        let mut device = Device { id, model: model.into(), name, x, y, size: NODE_SIZE_DEFAULT, node, console: None };
        device.init_console();
        self.devices.insert(id, device);
        self.console_write(id, banner);
        self.rt.dirty = true;
        // A new switch takes part in spanning tree right away.
        self.update_link_states(false);
        let timers = self.devices[&id].node.start_timers();
        self.apply(id, timers);
        id
    }

    /// First unused "Router0", "Router1", ... label.
    fn free_name(&self, prefix: &str) -> String {
        (0..)
            .map(|n| format!("{prefix}{n}"))
            .find(|name| !self.devices.values().any(|d| &d.name == name))
            .unwrap_or_default()
    }

    pub fn move_device(&mut self, id: DeviceId, x: f64, y: f64) {
        if let Some(d) = self.devices.get_mut(&id) {
            d.x = x;
            d.y = y;
            self.rt.dirty = true;
        }
    }

    pub fn delete_device(&mut self, id: DeviceId) {
        self.take_device(id);
    }

    /// Removes a device and its cables, returning everything needed to put
    /// it back exactly as it was (see [`Topology::put_device`]).
    pub(crate) fn take_device(&mut self, id: DeviceId) -> Option<(serde_json::Value, Vec<Link>, String)> {
        let saved = serde_json::to_value(self.devices.get(&id)?).ok()?;
        let attached: Vec<Link> = self.links.values().filter(|l| l.touches(id)).cloned().collect();
        for link in &attached {
            self.delete_link(link.id);
        }
        self.devices.remove(&id);
        let console = self.rt.consoles.remove(&id).unwrap_or_default();
        self.rt.dirty = true;
        self.update_link_states(true);
        Some((saved, attached, console))
    }

    /// Puts back a device removed with [`Topology::take_device`], with its
    /// cables (those whose other end is still there and free).
    pub(crate) fn put_device(&mut self, saved: serde_json::Value, links: Vec<Link>, console: String) -> Option<DeviceId> {
        let mut device: Device = serde_json::from_value(saved).ok()?;
        if self.devices.contains_key(&device.id) {
            return None;
        }
        for port in device.node.ports_mut() {
            port.link = None;
        }
        device.node.after_load();
        device.init_console();
        let id = device.id;
        self.devices.insert(id, device);
        self.rt.consoles.insert(id, console);
        for link in links {
            self.put_link(link);
        }
        self.rt.dirty = true;
        self.update_link_states(true);
        let timers = self.devices[&id].node.start_timers();
        self.apply(id, timers);
        Some(id)
    }

    /// Re-inserts a cable removed earlier. Fails if a port is gone or taken.
    pub(crate) fn put_link(&mut self, link: Link) -> bool {
        let free = |t: &Self, e| t.iface(e).is_some_and(|i| i.link.is_none());
        if self.links.contains_key(&link.id) || !free(self, link.a) || !free(self, link.b) {
            return false;
        }
        for end in [link.a, link.b] {
            if let Some(ifc) = self.iface_mut(end) {
                ifc.link = Some(link.id);
            }
        }
        self.links.insert(link.id, link);
        self.rt.dirty = true;
        self.update_link_states(true);
        true
    }

    /// Changes a device's canvas label (not its configured hostname) and
    /// returns the label it had. The name is trimmed and cut to
    /// [`DEVICE_NAME_MAX`] characters; an empty name changes nothing.
    pub fn rename_device(&mut self, id: DeviceId, name: &str) -> Option<String> {
        let name: String = name.trim().chars().take(DEVICE_NAME_MAX).collect();
        if name.is_empty() {
            return None;
        }
        let d = self.devices.get_mut(&id)?;
        let old = std::mem::replace(&mut d.name, name);
        self.rt.dirty = true;
        Some(old)
    }

    /// Sets a device's tile size (clamped) and returns the size it had.
    pub fn resize_device(&mut self, id: DeviceId, size: f64) -> Option<f64> {
        let d = self.devices.get_mut(&id)?;
        let old = d.size;
        d.size = if size.is_finite() { size.clamp(NODE_SIZE_MIN, NODE_SIZE_MAX) } else { NODE_SIZE_DEFAULT };
        self.rt.dirty = true;
        Some(old)
    }

    pub fn device_position(&self, id: DeviceId) -> Option<(f64, f64)> {
        self.devices.get(&id).map(|d| (d.x, d.y))
    }

    pub fn connect(&mut self, a: Endpoint, b: Endpoint, choice: CableChoice) -> Result<LinkId, String> {
        if a.device == b.device {
            return Err("같은 장치의 포트끼리는 연결할 수 없습니다.".into());
        }
        for end in [a, b] {
            let ifc = self.iface(end).ok_or("존재하지 않는 장치나 포트입니다.")?;
            if ifc.link.is_some() {
                return Err(format!("{} 포트는 이미 사용 중입니다.", ifc.name));
            }
        }
        let console = choice == CableChoice::Console || a.iface == CONSOLE_PORT || b.iface == CONSOLE_PORT;
        if console {
            let is_pc = |e: Endpoint| self.devices.get(&e.device).is_some_and(|d| matches!(d.node, Node::Pc(_)));
            if a.iface != CONSOLE_PORT || b.iface != CONSOLE_PORT {
                return Err("콘솔 케이블은 PC의 RS 232 포트와 장비의 Console 포트를 연결해요.".into());
            }
            if is_pc(a) == is_pc(b) {
                return Err("콘솔 케이블은 PC(또는 서버) 하나와 라우터/스위치/방화벽 하나를 연결해요.".into());
            }
        }
        let cable = match choice {
            _ if console => CableType::Console,
            CableChoice::Straight => CableType::Straight,
            CableChoice::Crossover => CableType::Crossover,
            CableChoice::Auto | CableChoice::Console => self.correct_cable(a.device, b.device),
        };

        let id = self.next_link_id;
        self.next_link_id += 1;
        self.links.insert(id, Link { id, a, b, cable });
        for end in [a, b] {
            if let Some(ifc) = self.iface_mut(end) {
                ifc.link = Some(id);
            }
        }
        self.rt.dirty = true;
        self.update_link_states(true);
        Ok(id)
    }

    pub fn delete_link(&mut self, id: LinkId) {
        self.take_link(id);
    }

    pub(crate) fn take_link(&mut self, id: LinkId) -> Option<Link> {
        let link = self.links.remove(&id)?;
        for end in [link.a, link.b] {
            if let Some(ifc) = self.iface_mut(end) {
                ifc.link = None;
            }
        }
        self.rt.dirty = true;
        self.update_link_states(true);
        Some(link)
    }

    /// Devices of the same class need a crossover cable, different classes
    /// a straight-through one. Routers and PCs are one class (their ports
    /// transmit on the same pins), switches the other.
    fn correct_cable(&self, a: DeviceId, b: DeviceId) -> CableType {
        let is_switch =
            |id| self.devices.get(&id).is_some_and(|d| matches!(d.kind(), DeviceKind::Switch | DeviceKind::L3Switch));
        if is_switch(a) == is_switch(b) {
            CableType::Crossover
        } else {
            CableType::Straight
        }
    }

    fn cable_works(&self, link: &Link) -> bool {
        link.cable == self.correct_cable(link.a.device, link.b.device)
    }

    // ----- console -------------------------------------------------------

    /// Returns the text to put back in the input box after `?` help.
    pub fn console_input(&mut self, device: DeviceId, line: &str) -> Option<String> {
        let now = self.rt.now_ms;
        let outcome = self.devices.get_mut(&device)?.node.console_input(line, now);
        self.apply(device, outcome.actions);
        self.emit_console_state(device);
        outcome.refill
    }

    pub fn console_complete(&self, device: DeviceId, line: &str) -> Option<String> {
        self.devices.get(&device)?.node.console_complete(line)
    }

    /// The device a PC's console cable leads to (its Terminal app).
    pub fn terminal_target(&self, pc: DeviceId) -> Option<DeviceId> {
        let link = self.devices.get(&pc)?.console.as_ref()?.link?;
        self.links.get(&link)?.other(Endpoint { device: pc, iface: CONSOLE_PORT }).map(|e| e.device)
    }

    /// Ctrl+C in a console window.
    pub fn console_interrupt(&mut self, device: DeviceId) {
        let Some(dev) = self.devices.get_mut(&device) else { return };
        let actions = dev.node.interrupt();
        self.apply(device, actions);
    }

    /// Everything a console window needs when it opens.
    pub fn console_snapshot(&self, device: DeviceId) -> Option<ConsoleSnapshot> {
        let node = &self.devices.get(&device)?.node;
        Some(ConsoleSnapshot {
            text: self.rt.consoles.get(&device).cloned().unwrap_or_default(),
            prompt: node.prompt(),
            busy: node.is_busy(),
            hidden: node.console_hidden(),
            history: node.history().iter().cloned().collect(),
        })
    }

    /// Sets a PC's IP address, mask and default gateway (all `None` clears it).
    pub fn set_pc_ip(
        &mut self,
        device: DeviceId,
        ip: Option<Ipv4Addr>,
        mask: Option<Ipv4Addr>,
        gateway: Option<Ipv4Addr>,
    ) -> Result<(), String> {
        self.set_host_ip(device, ip, mask, gateway, None)
    }

    /// Sets a PC's or server's IP address, mask, default gateway and DNS server.
    pub fn set_host_ip(
        &mut self,
        device: DeviceId,
        ip: Option<Ipv4Addr>,
        mask: Option<Ipv4Addr>,
        gateway: Option<Ipv4Addr>,
        dns: Option<Ipv4Addr>,
    ) -> Result<(), String> {
        let Some(Node::Pc(pc)) = self.devices.get_mut(&device).map(|d| &mut d.node) else {
            return Err("PC가 아닙니다.".into());
        };
        let addr = match (ip, mask) {
            (Some(ip), Some(mask)) => Some(IfaceAddr { ip, mask }),
            (None, None) => None,
            _ => return Err("IP 주소와 서브넷 마스크를 함께 입력하세요.".into()),
        };
        pc.set_ip(addr, gateway).map_err(|e| e.message().to_string())?;
        pc.dns_server = dns;
        self.rt.dirty = true;
        Ok(())
    }

    /// Replaces a server's service configuration (Services tab). DHCP
    /// leases already handed out are kept.
    pub fn set_services(&mut self, device: DeviceId, mut services: crate::services::Services) -> Result<(), String> {
        services.validate()?;
        let Some(Node::Pc(pc)) = self.devices.get_mut(&device).map(|d| &mut d.node) else {
            return Err("서버가 아닙니다.".into());
        };
        let Some(current) = pc.services.as_mut() else {
            return Err("서버가 아닙니다.".into());
        };
        services.dhcp.leases = std::mem::take(&mut current.dhcp.leases);
        // Received syslog messages are kept (cleared only with clear_syslog).
        services.syslog.entries = std::mem::take(&mut current.syslog.entries);
        // Leases of pools that were removed are given up.
        let pools: Vec<String> = services.dhcp.pools.iter().map(|p| p.name.clone()).collect();
        services.dhcp.leases.retain(|l| pools.contains(&l.pool));
        **current = services;
        self.rt.dirty = true;
        Ok(())
    }

    /// Opens a URL in a PC's (or server's) web browser.
    pub fn browse(&mut self, device: DeviceId, url: &str) -> Result<(), String> {
        let Some(Node::Pc(pc)) = self.devices.get_mut(&device).map(|d| &mut d.node) else {
            return Err("웹 브라우저는 PC와 서버에만 있어요.".into());
        };
        let actions = pc.browse(url);
        self.apply(device, actions);
        Ok(())
    }

    /// Empties a server's list of received syslog messages.
    pub fn clear_syslog(&mut self, device: DeviceId) {
        if let Some(Node::Pc(pc)) = self.devices.get_mut(&device).map(|d| &mut d.node) {
            if let Some(services) = pc.services.as_mut() {
                services.syslog.entries.clear();
                self.rt.dirty = true;
            }
        }
    }

    /// The MIB browser of a PC or server sends an SNMP request.
    pub fn snmp_request(&mut self, device: DeviceId, request: crate::pc::SnmpRequest) -> Result<(), String> {
        let Some(Node::Pc(pc)) = self.devices.get_mut(&device).map(|d| &mut d.node) else {
            return Err("MIB 브라우저는 PC와 서버에만 있어요.".into());
        };
        let actions = pc.snmp_start(request);
        self.apply(device, actions);
        Ok(())
    }

    /// Switches a PC to DHCP and asks for an address right away.
    pub fn set_pc_dhcp(&mut self, device: DeviceId) -> Result<(), String> {
        let Some(Node::Pc(pc)) = self.devices.get_mut(&device).map(|d| &mut d.node) else {
            return Err("PC가 아닙니다.".into());
        };
        let actions = pc.use_dhcp(false);
        self.apply(device, actions);
        Ok(())
    }

    fn console_write(&mut self, device: DeviceId, text: String) {
        if !self.devices.contains_key(&device) {
            return;
        }
        let log = self.rt.consoles.entry(device).or_default();
        log.push_str(&text);
        if log.len() > CONSOLE_LOG_LIMIT {
            let mut cut = log.len() - CONSOLE_LOG_LIMIT;
            while !log.is_char_boundary(cut) {
                cut += 1;
            }
            log.drain(..cut);
        }
        self.rt.events.push(SimEvent::Console { device, text });
    }

    fn console_clear(&mut self, device: DeviceId) {
        self.rt.consoles.remove(&device);
        self.rt.events.push(SimEvent::ConsoleClear { device });
    }

    fn emit_console_state(&mut self, device: DeviceId) {
        let Some(dev) = self.devices.get(&device) else { return };
        let (prompt, busy, hidden) = (dev.node.prompt(), dev.node.is_busy(), dev.node.console_hidden());
        self.rt.events.push(SimEvent::ConsoleState { device, prompt, busy, hidden });
    }

    // ----- clock ---------------------------------------------------------

    /// Runs every scheduled task due at or before `now_ms`.
    pub fn advance_to(&mut self, now_ms: u64) {
        while let Some(Reverse(next)) = self.rt.queue.peek() {
            if next.at > now_ms {
                break;
            }
            let Some(Reverse(task)) = self.rt.queue.pop() else { break };
            self.rt.now_ms = self.rt.now_ms.max(task.at);
            self.run_task(task.task);
        }
        self.rt.now_ms = self.rt.now_ms.max(now_ms);
    }

    pub fn drain_events(&mut self) -> Vec<SimEvent> {
        std::mem::take(&mut self.rt.events)
    }

    /// True once after anything visible on the canvas changed.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.rt.dirty)
    }

    fn schedule(&mut self, delay_ms: u64, task: Task) {
        self.rt.seq += 1;
        let at = self.rt.now_ms + delay_ms;
        self.rt.queue.push(Reverse(Scheduled { at, seq: self.rt.seq, task }));
    }

    fn run_task(&mut self, task: Task) {
        let now = self.rt.now_ms;
        match task {
            Task::Deliver { link, to, frame } => {
                // The cable may have been unplugged while the frame was on it.
                if !self.links.contains_key(&link) {
                    return;
                }
                let Some(dev) = self.devices.get_mut(&to.device) else { return };
                let actions = dev.node.receive(to.iface, frame, now);
                self.apply(to.device, actions);
            }
            Task::Timer { device, timer } => {
                let Some(dev) = self.devices.get_mut(&device) else { return };
                let actions = dev.node.on_timer(timer, now);
                self.apply(device, actions);
            }
        }
    }

    pub(crate) fn apply(&mut self, device: DeviceId, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Send { iface, frame } => self.transmit(Endpoint { device, iface }, frame),
                Action::Console(text) => self.device_output(device, text),
                Action::ClearConsole => self.console_clear(device),
                Action::Schedule { delay_ms, timer } => self.schedule(delay_ms, Task::Timer { device, timer }),
                Action::ConfigChanged => {
                    self.rt.dirty = true;
                    self.update_link_states(true);
                }
                Action::ConsoleStateChanged => self.emit_console_state(device),
                Action::ViewChanged => self.rt.dirty = true,
                Action::Browser(page) => self.rt.events.push(SimEvent::Browser { device, page }),
                Action::Snmp(result) => self.rt.events.push(SimEvent::Snmp { device, result }),
                Action::Dropped { iface, frame, reason } => self.report_drop(Endpoint { device, iface }, frame, reason),
                Action::Log(text) => self.device_log(device, text),
                // Handled by the device itself (see `mgmt.rs`); never reaches here.
                Action::Mgmt { .. } => {}
            }
        }
    }

    /// Shows a dropped frame in the packet list. It "flies" nowhere: the
    /// event starts and ends at the device that dropped it.
    fn report_drop(&mut self, at: Endpoint, frame: Frame, reason: String) {
        let Some(ifc) = self.iface(at) else { return };
        let Some(link) = ifc.link else { return };
        let iface = ifc.name.clone();
        let mut layers = vec![Layer::new("Dropped").field("Reason", &reason).field("Device", &iface)];
        layers.extend(frame.layers());
        self.rt.next_packet_id += 1;
        self.rt.events.push(SimEvent::Packet(PacketEvent {
            id: self.rt.next_packet_id,
            time_ms: self.rt.now_ms,
            kind: if reason.starts_with(crate::firewall::DROP_PREFIX) { crate::PacketKind::Firewall } else { crate::PacketKind::Drop },
            link,
            from_device: at.device,
            from_iface: iface.clone(),
            to_device: at.device,
            to_iface: iface,
            duration_ms: DROP_DISPLAY_MS,
            summary: format!("{reason} | {}", frame.summary()),
            layers,
        }));
    }

    fn transmit(&mut self, from: Endpoint, frame: Frame) {
        let Some(ifc) = self.iface(from) else { return };
        let (true, Some(link)) = (ifc.oper_up, ifc.link) else { return };
        let from_iface = ifc.name.clone();
        let Some(to) = self.links.get(&link).and_then(|l| l.other(from)) else { return };
        let to_iface = self.iface(to).map(|i| i.name.clone()).unwrap_or_default();

        self.rt.next_packet_id += 1;
        self.rt.events.push(SimEvent::Packet(PacketEvent {
            id: self.rt.next_packet_id,
            time_ms: self.rt.now_ms,
            kind: frame.kind(),
            link,
            from_device: from.device,
            from_iface,
            to_device: to.device,
            to_iface,
            duration_ms: LINK_DELAY_MS,
            summary: frame.summary(),
            layers: frame.layers(),
        }));
        self.schedule(LINK_DELAY_MS, Task::Deliver { link, to, frame });
    }
}

mod links;

#[cfg(test)]
mod tests;

mod logging;
