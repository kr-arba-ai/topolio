//! A topology: devices, cables between them, and the simulated clock.

use crate::addr::MacAddr;
use crate::device::{Action, DeviceKind, Node, Timer};
use crate::events::{PacketEvent, SimEvent};
use crate::interface::{IfaceAddr, Interface, LinkReport};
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
}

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
}

/// What the user picked in the palette; `Auto` picks the correct cable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CableChoice {
    Auto,
    Straight,
    Crossover,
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
            rt: Runtime::default(),
        }
    }

    /// Call after deserializing: derives link states without console noise.
    pub fn after_load(&mut self) {
        for dev in self.devices.values_mut() {
            dev.node.after_load();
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
        };
        self.next_mac = counter;

        let name = self.free_name(prefix);
        let banner = node.boot_banner();
        self.devices.insert(id, Device { id, model: model.into(), name, x, y, size: NODE_SIZE_DEFAULT, node });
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
        let cable = match choice {
            CableChoice::Straight => CableType::Straight,
            CableChoice::Crossover => CableType::Crossover,
            CableChoice::Auto => self.correct_cable(a.device, b.device),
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
        let (prompt, busy) = (dev.node.prompt(), dev.node.is_busy());
        self.rt.events.push(SimEvent::ConsoleState { device, prompt, busy });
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
                Action::Console(text) => self.console_write(device, text),
                Action::ClearConsole => self.console_clear(device),
                Action::Schedule { delay_ms, timer } => self.schedule(delay_ms, Task::Timer { device, timer }),
                Action::ConfigChanged => {
                    self.rt.dirty = true;
                    self.update_link_states(true);
                }
                Action::ConsoleStateChanged => self.emit_console_state(device),
                Action::Browser(page) => self.rt.events.push(SimEvent::Browser { device, page }),
            }
        }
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

    // ----- link state ----------------------------------------------------

    pub(crate) fn iface(&self, end: Endpoint) -> Option<&Interface> {
        self.devices.get(&end.device)?.node.ports().get(end.iface)
    }

    fn iface_mut(&mut self, end: Endpoint) -> Option<&mut Interface> {
        self.devices.get_mut(&end.device)?.node.ports_mut().get_mut(end.iface)
    }

    /// Re-derives which ports are up and, when `announce` is set, prints
    /// `%LINK` / `%LINEPROTO` messages on consoles whose ports changed.
    /// Then recomputes spanning tree.
    fn update_link_states(&mut self, announce: bool) {
        let mut wanted = Vec::new();
        for dev in self.devices.values() {
            for (i, ifc) in dev.node.ports().iter().enumerate() {
                let here = Endpoint { device: dev.id, iface: i };
                let up = ifc.admin_up
                    && ifc.link.and_then(|l| self.links.get(&l)).is_some_and(|link| {
                        let peer_up = link
                            .other(here)
                            .and_then(|p| self.iface(p))
                            .is_some_and(|p| p.admin_up);
                        peer_up && self.cable_works(link)
                    });
                wanted.push((here, up));
            }
        }

        let mut messages = Vec::new();
        for (end, up) in wanted {
            let Some(dev) = self.devices.get_mut(&end.device) else { continue };
            let speaks = dev.node.announces_link_changes();
            let ifc = &mut dev.node.ports_mut()[end.iface];
            if ifc.oper_up != up {
                self.rt.dirty = true;
            }
            ifc.oper_up = up;
            let report = match (ifc.admin_up, up) {
                (false, _) => LinkReport::AdminDown,
                (true, true) => LinkReport::Up,
                (true, false) => LinkReport::Down,
            };
            if report != ifc.reported {
                if announce && speaks {
                    messages.push((end.device, link_change_message(&ifc.name, ifc.reported, report)));
                }
                ifc.reported = report;
            }
            if !up {
                dev.node.port_went_down(end.iface);
            }
        }
        for (device, text) in messages {
            self.console_write(device, text);
        }
        if self.update_spanning_tree(!announce) {
            self.rt.dirty = true;
        }
        // Let devices react (router subinterfaces follow their port, a DHCP
        // PC asks for an address once its cable is up).
        for id in self.devices.keys().copied().collect::<Vec<_>>() {
            let Some(dev) = self.devices.get_mut(&id) else { continue };
            let actions = dev.node.links_updated();
            self.apply(id, actions);
        }
    }
}

fn link_change_message(name: &str, from: LinkReport, to: LinkReport) -> String {
    let link = |state: &str| format!("\n%LINK-5-CHANGED: Interface {name}, changed state to {state}\n");
    let proto = |state: &str| {
        format!("\n%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to {state}\n")
    };
    match to {
        LinkReport::Up => link("up") + &proto("up"),
        LinkReport::Down if from == LinkReport::Up => link("down") + &proto("down"),
        LinkReport::Down => link("down"),
        LinkReport::AdminDown if from == LinkReport::Up => link("administratively down") + &proto("down"),
        LinkReport::AdminDown => link("administratively down"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::PacketKind;

    fn type_lines(t: &mut Topology, dev: DeviceId, lines: &[&str]) {
        for l in lines {
            t.console_input(dev, l);
        }
    }

    fn log(t: &Topology, dev: DeviceId) -> String {
        t.console_snapshot(dev).unwrap().text
    }

    fn two_routers(cable: CableChoice) -> (Topology, DeviceId, DeviceId) {
        let mut t = Topology::new("test");
        let r1 = t.add_device(DeviceKind::Router, 0.0, 0.0);
        let r2 = t.add_device(DeviceKind::Router, 100.0, 0.0);
        t.connect(Endpoint { device: r1, iface: 0 }, Endpoint { device: r2, iface: 0 }, cable)
            .unwrap();
        for (dev, ip) in [(r1, "10.0.0.1"), (r2, "10.0.0.2")] {
            let addr = format!("ip address {ip} 255.255.255.0");
            type_lines(&mut t, dev, &["enable", "conf t", "int g0/0", &addr, "no shut", "end"]);
        }
        (t, r1, r2)
    }

    fn run_for(t: &mut Topology, ms: u64) {
        let end = t.now_ms() + ms;
        while t.now_ms() < end {
            let step = t.now_ms() + 10;
            t.advance_to(step);
        }
    }

    #[test]
    fn ping_between_two_routers() {
        let (mut t, r1, r2) = two_routers(CableChoice::Auto);
        assert!(log(&t, r1).contains("changed state to up"));

        t.console_input(r1, "ping 10.0.0.2");
        run_for(&mut t, 20_000);
        let out = log(&t, r1);
        assert!(out.contains(".!!!!"), "{out}");
        assert!(out.contains("Success rate is 80 percent (4/5)"), "{out}");

        // ARP is now cached, so a second ping is fully successful.
        t.console_input(r1, "ping 10.0.0.2");
        run_for(&mut t, 20_000);
        assert!(log(&t, r1).contains("Success rate is 100 percent (5/5)"));
        assert!(log(&t, r2).contains("changed state to up"));

        let events = t.drain_events();
        let packets = events.iter().filter(|e| matches!(e, SimEvent::Packet(_))).count();
        assert_eq!(packets, 2 + 4 * 2 + 5 * 2); // ARP req/rep + echoes
    }

    #[test]
    fn straight_cable_between_routers_stays_down() {
        let (mut t, r1, _) = two_routers(CableChoice::Straight);
        t.console_input(r1, "ping 10.0.0.2");
        run_for(&mut t, 40_000);
        assert!(log(&t, r1).contains("Success rate is 0 percent (0/5)"));
    }

    #[test]
    fn static_route_through_middle_router() {
        let mut t = Topology::new("test");
        let (a, b, c) = (t.add_device(DeviceKind::Router, 0.0, 0.0), t.add_device(DeviceKind::Router, 1.0, 0.0), t.add_device(DeviceKind::Router, 2.0, 0.0));
        let ep = |device, iface| Endpoint { device, iface };
        t.connect(ep(a, 0), ep(b, 0), CableChoice::Auto).unwrap();
        t.connect(ep(b, 1), ep(c, 0), CableChoice::Auto).unwrap();
        type_lines(&mut t, a, &["en", "conf t", "int g0/0", "ip add 10.0.0.1 255.255.255.0", "no sh", "exit", "ip route 0.0.0.0 0.0.0.0 10.0.0.2", "end"]);
        type_lines(&mut t, b, &["en", "conf t", "int g0/0", "ip add 10.0.0.2 255.255.255.0", "no sh", "int g0/1", "ip add 10.1.0.1 255.255.255.0", "no sh", "end"]);
        type_lines(&mut t, c, &["en", "conf t", "int g0/0", "ip add 10.1.0.2 255.255.255.0", "no sh", "ip route 10.0.0.0 255.255.255.0 10.1.0.1", "end"]);

        for _ in 0..2 {
            t.console_input(a, "ping 10.1.0.2");
            run_for(&mut t, 20_000);
        }
        assert!(log(&t, a).contains("Success rate is 100 percent (5/5)"), "{}", log(&t, a));
    }

    #[test]
    fn cli_errors_look_like_ios() {
        let mut t = Topology::new("test");
        let r = t.add_device(DeviceKind::Router, 0.0, 0.0);
        type_lines(&mut t, r, &["enable", "show ipx route", "conf t", "hostname R1", "int g0/0", "ip address 10.0.0.1 255.0.255.0"]);
        let out = log(&t, r);
        assert!(out.contains("% Invalid input detected at '^' marker."));
        assert!(out.contains("Bad mask 0xFF00FF00 for address 10.0.0.1"));
        assert_eq!(t.console_snapshot(r).unwrap().prompt, "R1(config-if)#");
    }

    #[test]
    fn history_is_saved_and_capped() {
        let mut t = Topology::new("test");
        let r = t.add_device(DeviceKind::Router, 0.0, 0.0);
        type_lines(&mut t, r, &["enable", "enable", "show ?", "conf t"]);
        // Repeats and `?` help are not recorded.
        assert_eq!(t.console_snapshot(r).unwrap().history, ["enable", "conf t"]);

        for i in 0..150 {
            t.console_input(r, &format!("hostname R{i}"));
        }
        let json = serde_json::to_string(&t).unwrap();
        let mut loaded: Topology = serde_json::from_str(&json).unwrap();
        loaded.after_load();
        let history = loaded.console_snapshot(r).unwrap().history;
        assert_eq!(history.len(), crate::device::HISTORY_LIMIT);
        assert_eq!(history.last().map(String::as_str), Some("hostname R149"));
    }

    fn ep(device: DeviceId, iface: usize) -> Endpoint {
        Endpoint { device, iface }
    }

    fn pc_with_ip(t: &mut Topology, ip: &str, gateway: Option<&str>) -> DeviceId {
        let pc = t.add_device(DeviceKind::Pc, 0.0, 0.0);
        let gw = gateway.map(|g| g.parse().unwrap());
        t.set_pc_ip(pc, Some(ip.parse().unwrap()), Some("255.255.255.0".parse().unwrap()), gw).unwrap();
        pc
    }

    #[test]
    fn pcs_ping_through_a_switch() {
        let mut t = Topology::new("test");
        let sw = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        let a = pc_with_ip(&mut t, "192.168.1.10", None);
        let b = pc_with_ip(&mut t, "192.168.1.11", None);
        // Auto picks straight-through between a PC and a switch.
        let link = t.connect(ep(a, 0), ep(sw, 0), CableChoice::Auto).unwrap();
        assert_eq!(t.links[&link].cable, CableType::Straight);
        t.connect(ep(b, 0), ep(sw, 1), CableChoice::Auto).unwrap();
        // Classic STP: the new ports listen and learn for 30 s first.
        assert!(t.view().devices[0].interfaces[0].blocking);
        run_for(&mut t, 30_000);
        assert!(!t.view().devices[0].interfaces[0].blocking);

        t.console_input(a, "ping 192.168.1.11");
        run_for(&mut t, 30_000);
        let out = log(&t, a);
        // PCs hold the packet during ARP, so nothing is lost.
        assert!(out.contains("Received = 4, Lost = 0 (0% loss)"), "{out}");
        assert!(out.contains("Reply from 192.168.1.11: bytes=32 time=1200ms TTL=128"), "{out}");

        t.console_input(sw, "show mac address-table");
        let table = log(&t, sw);
        assert!(table.contains("Fa0/1") && table.contains("Fa0/2"), "{table}");
        // The switch PC0 is not plugged into must not have flooded the echoes:
        // after learning, unicast frames only go out of one port.
        let events = t.drain_events();
        let to_b = events
            .iter()
            .filter(|e| matches!(e, SimEvent::Packet(p) if p.to_device == b && p.kind == crate::PacketKind::Icmp))
            .count();
        assert_eq!(to_b, 4);
    }

    #[test]
    fn crossover_between_pc_and_switch_stays_down() {
        let mut t = Topology::new("test");
        let sw = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        let pc = t.add_device(DeviceKind::Pc, 0.0, 0.0);
        let r = t.add_device(DeviceKind::Router, 0.0, 0.0);
        let link = t.connect(ep(pc, 0), ep(sw, 0), CableChoice::Crossover).unwrap();
        assert!(!t.view().links.iter().find(|l| l.id == link).unwrap().up);
        // A PC talks to a router directly over a crossover cable.
        let link = t.connect(ep(r, 0), ep(sw, 1), CableChoice::Auto).unwrap();
        assert_eq!(t.links[&link].cable, CableType::Straight);
        let pc2 = t.add_device(DeviceKind::Pc, 0.0, 0.0);
        let link = t.connect(ep(r, 1), ep(pc2, 0), CableChoice::Auto).unwrap();
        assert_eq!(t.links[&link].cable, CableType::Crossover);
    }

    #[test]
    fn spanning_tree_blocks_a_loop() {
        let mut t = Topology::new("test");
        let s1 = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        let s2 = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        let s3 = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        t.connect(ep(s1, 0), ep(s2, 0), CableChoice::Auto).unwrap();
        t.connect(ep(s2, 1), ep(s3, 0), CableChoice::Auto).unwrap();
        t.connect(ep(s3, 1), ep(s1, 1), CableChoice::Auto).unwrap();
        let a = pc_with_ip(&mut t, "10.0.0.1", None);
        let b = pc_with_ip(&mut t, "10.0.0.2", None);
        t.connect(ep(a, 0), ep(s2, 5), CableChoice::Auto).unwrap();
        t.connect(ep(b, 0), ep(s3, 5), CableChoice::Auto).unwrap();
        run_for(&mut t, 30_000);

        // s1 has the lowest bridge address, so it is root; the s2-s3 link
        // is redundant and exactly one end of it blocks.
        let blocked: Vec<_> = t
            .devices
            .values()
            .flat_map(|d| d.node.ports().iter().filter(|p| p.blocking).map(move |p| (d.id, p.name.clone())))
            .collect();
        assert_eq!(blocked, vec![(s3, "FastEthernet0/1".to_string())], "{blocked:?}");

        t.console_input(a, "ping 10.0.0.2");
        run_for(&mut t, 40_000);
        assert!(log(&t, a).contains("Lost = 0 (0% loss)"), "{}", log(&t, a));
        // A broadcast storm would produce thousands of frames.
        let data_frames = t.drain_events().iter().filter(|e| !matches!(e, SimEvent::Packet(p) if p.kind == PacketKind::Stp)).count();
        assert!(data_frames < 200, "{data_frames}");

        t.console_input(s3, "show spanning-tree");
        let out = log(&t, s3);
        assert!(out.contains("Fa0/1            Altn BLK"), "{out}");
    }

    #[test]
    fn pc_tracert_through_a_router() {
        let mut t = Topology::new("test");
        let r = t.add_device(DeviceKind::Router, 0.0, 0.0);
        let a = pc_with_ip(&mut t, "10.0.0.10", Some("10.0.0.1"));
        let b = pc_with_ip(&mut t, "10.1.0.10", Some("10.1.0.1"));
        t.connect(ep(a, 0), ep(r, 0), CableChoice::Auto).unwrap();
        t.connect(ep(b, 0), ep(r, 1), CableChoice::Auto).unwrap();
        type_lines(&mut t, r, &["en", "conf t", "int g0/0", "ip add 10.0.0.1 255.255.255.0", "no sh", "int g0/1", "ip add 10.1.0.1 255.255.255.0", "no sh", "end"]);

        t.console_input(a, "tracert 10.1.0.10");
        run_for(&mut t, 30_000);
        let out = log(&t, a);
        // Hop 1 includes the PC's ARP for its gateway; the router drops the
        // first probe of hop 2 while it ARPs for PC1, as IOS does.
        assert!(out.contains("  1   1200 ms   600 ms    600 ms    10.0.0.1\n"), "{out}");
        assert!(out.contains("  2   *         1200 ms   1200 ms   10.1.0.10\n\nTrace complete."), "{out}");

        t.console_input(a, "ping 10.1.0.10");
        run_for(&mut t, 30_000);
        assert!(log(&t, a).contains("TTL=127"), "{}", log(&t, a));

        // No gateway: transmit fails right away.
        t.set_pc_ip(a, Some("10.0.0.10".parse().unwrap()), Some("255.255.255.0".parse().unwrap()), None).unwrap();
        t.console_input(a, "ping -n 1 10.1.0.10");
        run_for(&mut t, 5_000);
        assert!(log(&t, a).contains("PING: transmit failed"), "{}", log(&t, a));
    }

    #[test]
    fn ctrl_c_stops_a_ping() {
        let mut t = Topology::new("test");
        let a = pc_with_ip(&mut t, "10.0.0.10", None);
        t.console_input(a, "ping -t 10.0.0.99");
        run_for(&mut t, 20_000);
        assert!(t.console_snapshot(a).unwrap().busy);
        t.console_interrupt(a);
        assert!(!t.console_snapshot(a).unwrap().busy);
        assert!(log(&t, a).contains("Control-C"));
        t.console_input(a, "cls");
        assert_eq!(log(&t, a), "");
    }

    #[test]
    fn pc_ip_config_is_validated_and_saved() {
        let mut t = Topology::new("test");
        let pc = t.add_device(DeviceKind::Pc, 0.0, 0.0);
        let ip = |s: &str| Some(s.parse().unwrap());
        assert!(t.set_pc_ip(pc, ip("10.0.0.0"), ip("255.255.255.0"), None).is_err());
        assert!(t.set_pc_ip(pc, ip("10.0.0.5"), ip("255.0.255.0"), None).is_err());
        assert!(t.set_pc_ip(pc, ip("10.0.0.5"), ip("255.255.255.0"), ip("10.9.0.1")).is_err());
        t.set_pc_ip(pc, ip("10.0.0.5"), ip("255.255.255.0"), ip("10.0.0.1")).unwrap();

        t.console_input(pc, "ipconfig 10.0.0.6 255.255.255.0 10.0.0.254");
        let json = serde_json::to_string(&t).unwrap();
        let mut loaded: Topology = serde_json::from_str(&json).unwrap();
        loaded.after_load();
        let view = loaded.view();
        let dev = &view.devices[0];
        assert_eq!(dev.interfaces[0].ip.as_deref(), Some("10.0.0.6"));
        assert_eq!(dev.gateway.as_deref(), Some("10.0.0.254"));
        assert_eq!(loaded.console_snapshot(pc).unwrap().history, ["ipconfig 10.0.0.6 255.255.255.0 10.0.0.254"]);
    }

    #[test]
    fn loads_topologies_saved_before_switches_existed() {
        // The phase 1 file format: `kind` + `router` fields on each device.
        let old = r#"{"name":"t","devices":{"1":{"id":1,"kind":"router","model":"NR-1000","name":"Router0","x":1.0,"y":2.0,
            "router":{"hostname":"R1","interfaces":[{"name":"GigabitEthernet0/0","mac":[2,78,83,0,0,1],"addr":null,"admin_up":true,"description":null,"link":null}],
            "static_routes":[],"startup_config":null,"history":["enable"]}}},
            "links":{},"next_device_id":2,"next_link_id":1,"next_mac":3}"#;
        let mut t: Topology = serde_json::from_str(old).unwrap();
        t.after_load();
        let view = t.view();
        assert_eq!(view.devices[0].hostname, "R1");
        assert_eq!(view.devices[0].kind, DeviceKind::Router);
        assert_eq!(t.console_snapshot(1).unwrap().history, ["enable"]);
    }

    fn pc_addr(t: &Topology, pc: DeviceId) -> Option<String> {
        match &t.devices[&pc].node {
            Node::Pc(p) => p.addr().map(|a| a.ip.to_string()),
            _ => None,
        }
    }

    fn packets(t: &mut Topology) -> Vec<PacketEvent> {
        t.drain_events()
            .into_iter()
            .filter_map(|e| match e {
                SimEvent::Packet(p) => Some(p),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn vlan_lab_gets_addresses_and_routes_between_vlans() {
        let mut t = crate::lab::vlan_lab();
        crate::lab::run_for(&mut t, 10_000);
        let (router, switch, pcs) = (1, 2, [3, 4, 5]);
        let addrs: Vec<_> = pcs.iter().map(|&pc| pc_addr(&t, pc)).collect();
        assert_eq!(
            addrs,
            [Some("192.168.10.10".into()), Some("192.168.20.10".into()), Some("192.168.30.10".into())]
        );

        let seen = packets(&mut t);
        assert!(seen.iter().any(|p| p.kind == PacketKind::Dhcp && p.summary.starts_with("[VLAN 20]")));
        assert!(seen.iter().any(|p| p.kind == PacketKind::Stp && p.summary.contains("RSTP")), "BPDU hellos");

        t.console_input(pcs[0], "ping 192.168.30.10");
        crate::lab::run_for(&mut t, 20_000);
        // The first echo is lost while the router ARPs for PC2, as on real gear.
        assert!(log(&t, pcs[0]).contains("Received = 3, Lost = 1 (25% loss)"), "{}", log(&t, pcs[0]));
        let seen = packets(&mut t);
        // Inter-VLAN traffic crosses the trunk tagged with both VLANs.
        assert!(seen.iter().any(|p| p.kind == PacketKind::Icmp && p.summary.starts_with("[VLAN 10]")));
        assert!(seen.iter().any(|p| p.kind == PacketKind::Icmp && p.summary.starts_with("[VLAN 30]")));

        type_lines(&mut t, router, &["show ip dhcp binding", "show running-config"]);
        let out = log(&t, router);
        assert!(out.contains("192.168.20.10"), "{out}");
        assert!(out.contains("interface GigabitEthernet0/0.30\n description VLAN30 gateway\n encapsulation dot1Q 30\n ip address 192.168.30.1 255.255.255.0"), "{out}");
        assert!(out.contains("ip dhcp pool VLAN10\n network 192.168.10.0 255.255.255.0\n default-router 192.168.10.1"), "{out}");

        type_lines(&mut t, switch, &["show vlan brief", "show interfaces trunk", "show spanning-tree", "show mac address-table"]);
        let out = log(&t, switch);
        assert!(out.contains("10   SALES                            active    Fa0/1"), "{out}");
        assert!(out.contains("Gi0/1       on           802.1q         trunking      1"), "{out}");
        assert!(out.contains("VLAN0030\n  Spanning tree enabled protocol rstp"), "{out}");
        assert!(out.contains("  30    "), "{out}");

        // Survives a save and reload with the addresses kept.
        let json = serde_json::to_string(&t).unwrap();
        let mut loaded: Topology = serde_json::from_str(&json).unwrap();
        loaded.after_load();
        assert_eq!(pc_addr(&loaded, pcs[2]).as_deref(), Some("192.168.30.10"));
        assert_eq!(loaded.view().devices[4].dhcp_status.as_deref(), Some("bound"));
        assert_eq!(loaded.view().devices[0].interfaces.len(), 6, "3 physical ports + 3 subinterfaces");
    }

    #[test]
    fn access_ports_in_different_vlans_are_isolated() {
        let mut t = Topology::new("test");
        let s = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        let a = pc_with_ip(&mut t, "10.0.0.1", None);
        let b = pc_with_ip(&mut t, "10.0.0.2", None);
        t.connect(ep(a, 0), ep(s, 0), CableChoice::Auto).unwrap();
        t.connect(ep(b, 0), ep(s, 1), CableChoice::Auto).unwrap();
        type_lines(&mut t, s, &["en", "conf t", "int fa0/2", "switchport access vlan 20"]);
        assert!(log(&t, s).contains("% Access VLAN does not exist. Creating vlan 20"));

        t.console_input(a, "ping 10.0.0.2");
        run_for(&mut t, 40_000);

        assert!(log(&t, a).contains("Lost = 4 (100% loss)"), "{}", log(&t, a));

        type_lines(&mut t, s, &["switchport access vlan 1"]);
        t.console_input(a, "ping 10.0.0.2");
        run_for(&mut t, 40_000);
        assert!(log(&t, a).contains("Received = 4, Lost = 0 (0% loss)"), "{}", log(&t, a));
    }

    #[test]
    fn vlan_basics_lab_same_vlan_pings_across_the_trunk_other_vlan_does_not() {
        let mut t = crate::lab::vlan_basics_lab();
        run_for(&mut t, 3_000);
        let id = |name: &str| t.view().devices.iter().find(|d| d.name == name).unwrap().id;
        let (pc10_1, pc20_2) = (id("PC10-1"), id("PC20-2"));

        t.console_input(pc10_1, "ping 192.168.1.12");
        run_for(&mut t, 20_000);
        assert!(log(&t, pc10_1).contains("Received = 4, Lost = 0 (0% loss)"), "{}", log(&t, pc10_1));

        t.console_input(pc10_1, "ping 192.168.1.21");
        run_for(&mut t, 40_000);
        assert!(log(&t, pc10_1).contains("Lost = 4 (100% loss)"), "{}", log(&t, pc10_1));

        // VLAN 20 works the same way on its own.
        t.console_input(pc20_2, "ping 192.168.1.21");
        run_for(&mut t, 20_000);
        assert!(log(&t, pc20_2).contains("Received = 4, Lost = 0 (0% loss)"), "{}", log(&t, pc20_2));
        assert_eq!(t.view().notes.len(), 1, "the lab carries its test steps");
    }

    #[test]
    fn dhcp_without_a_server_fails_and_static_ip_still_works() {
        let mut t = Topology::new("test");
        let s = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        let pc = t.add_device(DeviceKind::Pc, 0.0, 0.0);
        t.connect(ep(pc, 0), ep(s, 0), CableChoice::Auto).unwrap();
        t.set_pc_dhcp(pc).unwrap();
        assert_eq!(t.view().devices[1].dhcp_status.as_deref(), Some("requesting"));
        // Tries after 0, 4, 12 and 28 s, then gives up at 60 s.
        run_for(&mut t, 50_000);
        assert_eq!(t.view().devices[1].dhcp_status.as_deref(), Some("requesting"));
        run_for(&mut t, 15_000);
        assert_eq!(t.view().devices[1].dhcp_status.as_deref(), Some("failed"));
        t.set_pc_ip(pc, "10.0.0.5".parse().ok(), "255.255.255.0".parse().ok(), None).unwrap();
        assert!(!t.view().devices[1].dhcp);
    }

    #[test]
    fn subinterface_needs_encapsulation_before_an_address() {
        let mut t = Topology::new("test");
        let r = t.add_device(DeviceKind::Router, 0.0, 0.0);
        type_lines(&mut t, r, &["en", "conf t", "int g0/0.5", "ip address 10.5.0.1 255.255.255.0"]);
        assert!(log(&t, r).contains("is only allowed if that"), "{}", log(&t, r));
        type_lines(&mut t, r, &["encapsulation dot1q 5", "ip address 10.5.0.1 255.255.255.0", "exit", "no interface g0/0.5"]);
        assert_eq!(t.view().devices[0].interfaces.len(), 3);
        assert!(log(&t, r).contains("R"));
    }

    fn blocked_ports(t: &Topology) -> Vec<(DeviceId, String)> {
        t.devices
            .values()
            .flat_map(|d| d.node.ports().iter().filter(|p| p.blocking).map(move |p| (d.id, p.name.clone())))
            .collect()
    }

    /// Runs `ping -t`, does `change` halfway and returns the lost count.
    fn timeouts_while(t: &mut Topology, pc: DeviceId, change: impl FnOnce(&mut Topology)) -> usize {
        let before = log(t, pc).matches("Request timed out").count();
        t.console_input(pc, "ping -t 10.0.0.2");
        run_for(t, 10_000);
        change(t);
        run_for(t, 50_000);
        t.console_interrupt(pc);
        let out = log(t, pc);
        assert!(out.ends_with("Control-C\n^C\nC:\\>") || out.contains("Ping statistics"), "{out}");
        out.matches("Request timed out").count() - before
    }

    #[test]
    fn rstp_lab_reconverges_at_once_and_classic_stp_takes_30_seconds() {
        let mut t = crate::lab::rstp_lab();
        crate::lab::run_for(&mut t, 3_000);
        let (sw2, sw3, pc0) = (2, 3, 4);
        assert_eq!(blocked_ports(&t), [(sw3, "GigabitEthernet0/2".to_string())]);

        // RSTP: SW3's alternate port takes over as soon as its root port dies.
        let lost = timeouts_while(&mut t, pc0, |t| type_lines(t, sw3, &["conf t", "int g0/1", "shutdown"]));
        assert!(lost <= 1, "{lost}\n{}", log(&t, pc0));
        assert_eq!(blocked_ports(&t), []);
        type_lines(&mut t, sw3, &["do show spanning-tree"]);
        assert!(log(&t, sw3).contains("Gi0/2            Root FWD"), "{}", log(&t, sw3));

        // Classic STP: the same failure keeps the new root port listening and
        // learning for 30 s.
        for sw in [1, sw2, sw3] {
            type_lines(&mut t, sw, &["end", "conf t", "spanning-tree mode pvst"]);
        }
        type_lines(&mut t, sw3, &["int g0/1", "no shutdown"]);
        run_for(&mut t, 40_000);
        assert_eq!(blocked_ports(&t), [(sw3, "GigabitEthernet0/2".to_string())]);
        let lost = timeouts_while(&mut t, pc0, |t| {
            type_lines(t, sw3, &["shutdown", "do show spanning-tree"]);
        });
        assert!(log(&t, sw3).contains("Gi0/2            Root LIS"), "{}", log(&t, sw3));
        assert!((3..=6).contains(&lost), "{lost}\n{}", log(&t, pc0));
    }

    fn link_states(t: &Topology) -> Vec<(LinkId, bool)> {
        t.view().links.iter().map(|l| (l.id, l.up)).collect()
    }

    #[test]
    fn undo_and_redo_restore_cables_devices_and_link_state() {
        use crate::undo::{Op, UndoHistory};
        let mut t = crate::lab::rstp_lab();
        crate::lab::run_for(&mut t, 3_000);
        let (sw3, pc1) = (3, 5);
        let mut history = UndoHistory::default();
        let original_links = link_states(&t);
        let original_blocked = blocked_ports(&t);

        // Unplug SW1-SW3: SW3's blocked port takes over.
        let link = t.links.values().find(|l| l.a.device == 1 && l.b.device == sw3).unwrap().id;
        history.record(t.run_op(Op::TakeLink { id: link }).unwrap());
        assert_eq!(blocked_ports(&t), []);
        assert!(history.undo(&mut t));
        assert_eq!(link_states(&t), original_links);
        assert_eq!(blocked_ports(&t), original_blocked);
        assert!(history.redo(&mut t));
        assert_eq!(blocked_ports(&t), []);
        assert!(history.undo(&mut t));

        // Delete SW3 with its three cables, then bring it back configured.
        history.record(t.run_op(Op::TakeDevice { id: sw3 }).unwrap());
        assert!(t.view().devices.iter().all(|d| d.id != sw3));
        assert_eq!(t.links.len(), 2);
        assert!(history.undo(&mut t));
        assert_eq!(link_states(&t), original_links);
        assert_eq!(blocked_ports(&t), original_blocked);
        assert_eq!(t.view().devices.iter().find(|d| d.id == sw3).unwrap().hostname, "SW3");
        assert!(log(&t, sw3).contains("SW3#"), "console scroll-back kept");
        t.console_input(4, "ping 10.0.0.2");
        run_for(&mut t, 20_000);
        assert!(log(&t, 4).contains("Received = 4"), "{}", log(&t, 4));

        // Moving is undone too; redo is cleared by a new edit.
        let before = t.device_position(pc1).unwrap();
        history.record(t.run_op(Op::Move { id: pc1, x: 10.0, y: 20.0 }).unwrap());
        assert!(history.undo(&mut t));
        assert_eq!(t.device_position(pc1), Some(before));
        assert!(history.can_redo());
        history.record(t.run_op(Op::Move { id: pc1, x: 1.0, y: 1.0 }).unwrap());
        assert!(!history.can_redo());

        // Resizing is undone too, and kept within limits.
        history.record(t.run_op(Op::Resize { id: pc1, size: 500.0 }).unwrap());
        assert_eq!(t.devices[&pc1].size, NODE_SIZE_MAX);
        assert!(history.undo(&mut t));
        assert_eq!(t.devices[&pc1].size, NODE_SIZE_DEFAULT);

        // Renaming (F2) is undone and redone; blank names are refused.
        let old = t.devices[&pc1].name.clone();
        history.record(t.run_op(Op::Rename { id: pc1, name: "  사무실 PC  ".into() }).unwrap());
        assert_eq!(t.devices[&pc1].name, "사무실 PC");
        assert!(t.run_op(Op::Rename { id: pc1, name: "   ".into() }).is_none());
        assert!(history.undo(&mut t));
        assert_eq!(t.devices[&pc1].name, old);
        assert!(history.redo(&mut t));
        assert_eq!(t.devices[&pc1].name, "사무실 PC");
    }

    #[test]
    fn notes_are_saved_and_undone() {
        use crate::note::NoteFrame;
        use crate::undo::{Op, UndoHistory};
        let mut t = Topology::new("notes");
        let mut history = UndoHistory::default();
        let id = t.add_note(10.0, 20.0, 200.0, 80.0, "1. PC0 → PC1 ping");
        history.record(Op::TakeNote { id });

        history.record(t.run_op(Op::NoteText { id, text: "바뀐 글".into() }).unwrap());
        let frame = NoteFrame { x: 50.0, y: 60.0, w: 5.0, h: 300.0 };
        history.record(t.run_op(Op::NoteFrame { id, frame }).unwrap());
        assert_eq!(t.view().notes[0].w, crate::note::NOTE_MIN_SIZE, "size is clamped");

        let saved: Topology = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(saved.view().notes, t.view().notes);

        assert!(history.undo(&mut t));
        assert_eq!((t.view().notes[0].x, t.view().notes[0].w), (10.0, 200.0));
        assert!(history.undo(&mut t));
        assert_eq!(t.view().notes[0].text, "1. PC0 → PC1 ping");
        history.record(t.run_op(Op::TakeNote { id }).unwrap());
        assert!(t.view().notes.is_empty());
        assert!(history.undo(&mut t));
        assert_eq!(t.view().notes[0].id, id);
        // A new note after the restore does not reuse the id.
        assert_ne!(t.add_note(0.0, 0.0, 100.0, 100.0, ""), id);
    }

    #[test]
    fn devices_saved_before_sizes_existed_get_the_default_size() {
        let t = crate::lab::rstp_lab();
        let mut json = serde_json::to_value(&t).unwrap();
        let devices: Vec<&mut serde_json::Value> = match &mut json["devices"] {
            serde_json::Value::Object(map) => map.values_mut().collect(),
            serde_json::Value::Array(list) => list.iter_mut().collect(),
            other => panic!("unexpected devices: {other}"),
        };
        for d in devices {
            d.as_object_mut().unwrap().remove("size");
        }
        let loaded: Topology = serde_json::from_value(json).unwrap();
        assert!(loaded.devices.values().all(|d| d.size == NODE_SIZE_DEFAULT));
    }

    #[test]
    fn a_multi_selection_moves_and_deletes_as_one_undo_step() {
        use crate::undo::{Op, UndoHistory};
        let mut t = crate::lab::rstp_lab();
        crate::lab::run_for(&mut t, 3_000);
        let mut history = UndoHistory::default();
        let original_links = link_states(&t);
        let (sw1, sw2, sw3) = (1, 2, 3);
        let start: Vec<_> = [sw1, sw2].iter().map(|&id| t.device_position(id).unwrap()).collect();

        let moves = vec![Op::Move { id: sw1, x: 5.0, y: 5.0 }, Op::Move { id: sw2, x: 50.0, y: 5.0 }];
        history.record(t.run_op(Op::Group(moves)).unwrap());
        assert!(history.undo(&mut t));
        assert_eq!(t.device_position(sw1), Some(start[0]));
        assert_eq!(t.device_position(sw2), Some(start[1]));

        // Two switches that share a cable, deleted together and restored.
        let deletes = vec![Op::TakeDevice { id: sw1 }, Op::TakeDevice { id: sw3 }];
        history.record(t.run_op(Op::Group(deletes)).unwrap());
        assert_eq!(t.view().devices.len(), 3);
        assert_eq!(t.links.len(), 1, "only SW2-PC0 is left");
        assert!(history.undo(&mut t));
        assert_eq!(t.view().devices.len(), 5);
        assert_eq!(link_states(&t), original_links);
        assert!(history.redo(&mut t));
        assert_eq!(t.view().devices.len(), 3);
    }

    #[test]
    fn notes_join_a_group_move_and_change_colour_with_undo() {
        use crate::note::NoteFrame;
        use crate::undo::{Op, UndoHistory};
        let mut t = crate::lab::rstp_lab();
        let mut history = UndoHistory::default();
        let note = t.add_note(10.0, 20.0, 200.0, 80.0, "memo");
        let start = t.device_position(1).unwrap();
        let ops = vec![
            Op::Move { id: 1, x: 500.0, y: 500.0 },
            Op::NoteFrame { id: note, frame: NoteFrame { x: 300.0, y: 300.0, w: 200.0, h: 80.0 } },
        ];
        history.record(t.run_op(Op::Group(ops)).unwrap());
        assert!(history.undo(&mut t));
        assert_eq!(t.device_position(1), Some(start));
        assert_eq!((t.note(note).unwrap().x, t.note(note).unwrap().y), (10.0, 20.0));

        assert_eq!(t.note(note).unwrap().color, "yellow");
        history.record(t.run_op(Op::NoteColor { id: note, color: "blue".into() }).unwrap());
        assert_eq!(t.note(note).unwrap().color, "blue");
        t.run_op(Op::NoteColor { id: note, color: "nonsense".into() });
        assert_eq!(t.note(note).unwrap().color, "yellow", "unknown colours fall back");
        t.run_op(Op::NoteColor { id: note, color: "blue".into() });
        assert!(history.undo(&mut t));
        assert_eq!(t.note(note).unwrap().color, "yellow");

        // Notes saved before colours existed load as yellow.
        let json = serde_json::json!({"id": 9, "x": 0.0, "y": 0.0, "w": 100.0, "h": 50.0, "text": ""});
        let old: crate::note::Note = serde_json::from_value(json).unwrap();
        assert_eq!(old.color, "yellow");
    }

    fn device_id(t: &Topology, name: &str) -> DeviceId {
        t.view().devices.iter().find(|d| d.name == name).unwrap().id
    }

    fn switch(t: &Topology, id: DeviceId) -> &Switch {
        match &t.devices[&id].node {
            Node::Switch(s) => s,
            _ => panic!("not a switch"),
        }
    }

    fn ping_ok(t: &mut Topology, pc: DeviceId, ip: &str) -> String {
        t.console_input(pc, &format!("ping {ip}"));
        run_for(t, 40_000);
        let out = log(t, pc);
        let last = out.rsplit("Pinging").next().unwrap_or_default().to_string();
        last
    }

    #[test]
    fn l2_lacp_lab_bundles_both_links_and_survives_losing_one() {
        let mut t = crate::lab::lacp_l2_lab();
        run_for(&mut t, 10_000);
        let (sw1, sw2, pc1) = (device_id(&t, "SW1"), device_id(&t, "SW2"), device_id(&t, "PC1"));
        assert_eq!(switch(&t, sw1).bundled_ports(1).len(), 2, "both links bundled on SW1");
        assert_eq!(switch(&t, sw2).bundled_ports(1).len(), 2, "both links bundled on SW2");
        assert!(blocked_ports(&t).is_empty(), "no port blocked: {:?}", blocked_ports(&t));
        assert!(packets(&mut t).iter().any(|p| p.kind == PacketKind::Lacp));

        type_lines(&mut t, sw1, &["show etherchannel summary", "show lacp neighbor", "show spanning-tree", "show running-config"]);
        let out = log(&t, sw1);
        assert!(out.contains("1      Po1(SU)       LACP        Gi0/1(P) Gi0/2(P)"), "{out}");
        assert!(out.contains("SP     bndl"), "{out}");
        assert!(out.contains("Po1              Desg FWD 3"), "{out}");
        assert!(out.contains("interface Port-channel1\n description to peer switch\n switchport mode trunk"), "{out}");
        assert!(out.contains(" switchport mode trunk\n channel-group 1 mode active"), "{out}");

        let out = ping_ok(&mut t, pc1, "192.168.10.12");
        assert!(out.contains("Lost = 0"), "{out}");

        // Losing one member keeps the channel up on the other.
        type_lines(&mut t, sw1, &["conf t", "int g0/1", "shutdown", "end"]);
        run_for(&mut t, 1_000);
        assert_eq!(switch(&t, sw1).bundled_ports(1).len(), 1);
        let out = ping_ok(&mut t, pc1, "192.168.10.12");
        assert!(out.contains("Lost = 0"), "{out}");

        // passive on both sides: nobody starts LACP, no bundle, STP blocks one link.
        type_lines(&mut t, sw1, &["conf t", "int g0/1", "no shutdown", "channel-group 1 mode passive", "int g0/2", "channel-group 1 mode passive", "end"]);
        run_for(&mut t, 12_000);
        assert!(switch(&t, sw1).bundled_ports(1).is_empty());
        assert_eq!(blocked_ports(&t).len(), 1, "{:?}", blocked_ports(&t));
        let out = ping_ok(&mut t, pc1, "192.168.10.12");
        assert!(out.contains("Lost = 0"), "{out}");

        // Back to active: bundled again, nothing blocked.
        type_lines(&mut t, sw1, &["conf t", "int g0/1", "channel-group 1 mode active", "int g0/2", "channel-group 1 mode active", "end"]);
        run_for(&mut t, 8_000);
        assert_eq!(switch(&t, sw1).bundled_ports(1).len(), 2);
        assert!(blocked_ports(&t).is_empty());

        // Mixing LACP and "on" in one group is refused.
        type_lines(&mut t, sw1, &["conf t", "int g0/1", "channel-group 1 mode on", "end"]);
        assert!(log(&t, sw1).contains("Invalid EtherChannel mode"));
    }

    #[test]
    fn l3_svi_lab_routes_between_vlans_and_serves_dhcp() {
        let mut t = crate::lab::l3_svi_lab();
        run_for(&mut t, 8_000);
        let (l3, pc10, pc30) = (device_id(&t, "L3SW1"), device_id(&t, "PC10"), device_id(&t, "PC30"));
        assert_eq!(t.view().devices.iter().find(|d| d.id == l3).unwrap().kind, DeviceKind::L3Switch);
        assert_eq!(pc_addr(&t, pc30).as_deref(), Some("192.168.30.10"));

        let out = ping_ok(&mut t, pc10, "192.168.20.11");
        assert!(out.contains("Received = 3, Lost = 1") || out.contains("Lost = 0"), "{out}");
        let out = ping_ok(&mut t, pc10, "192.168.30.10");
        assert!(out.contains("Received = 4") || out.contains("Received = 3"), "{out}");

        type_lines(&mut t, l3, &["show ip interface brief", "show ip route", "show running-config"]);
        let out = log(&t, l3);
        assert!(out.contains("Vlan10                 192.168.10.1    YES manual up"), "{out}");
        assert!(out.contains("C       192.168.20.0/24 is directly connected, Vlan20"), "{out}");
        assert!(out.contains("interface Vlan30\n description MGMT gateway\n ip address 192.168.30.1 255.255.255.0\n!"), "{out}");
        assert!(out.contains("ip routing\n!"), "{out}");

        // The switch pings from its SVI.
        t.console_input(l3, "ping 192.168.10.11");
        run_for(&mut t, 20_000);
        assert!(log(&t, l3).contains("Success rate is 100 percent (5/5)"), "{}", log(&t, l3));

        // Without ip routing the VLANs are cut off from each other.
        type_lines(&mut t, l3, &["conf t", "no ip routing", "end"]);
        let out = ping_ok(&mut t, pc10, "192.168.20.11");
        assert!(out.contains("Received = 0"), "{out}");
        type_lines(&mut t, l3, &["conf t", "ip routing", "end"]);
        let out = ping_ok(&mut t, pc10, "192.168.20.11");
        assert!(out.contains("Lost = 0"), "{out}");

        // Saved and loaded, the SVIs come back.
        let json = serde_json::to_string(&t).unwrap();
        let mut loaded: Topology = serde_json::from_str(&json).unwrap();
        loaded.after_load();
        run_for(&mut loaded, 3_000);
        let out = ping_ok(&mut loaded, pc10, "192.168.20.11");
        assert!(out.contains("Received = 3") || out.contains("Received = 4"), "{out}");
    }

    fn hsrp_state(t: &Topology, sw: DeviceId, vlan: u16) -> String {
        let s = switch(t, sw);
        let engine = s.l3.as_ref().unwrap();
        let name = format!("Vlan{vlan}");
        engine.rt.hsrp.iter().find(|((i, _), _)| *i == name).map(|(_, r)| r.state.label().to_string()).unwrap_or("Init".into())
    }

    #[test]
    fn hsrp_lab_shares_load_fails_over_and_preempts() {
        let mut t = crate::lab::l3_hsrp_lab();
        run_for(&mut t, 15_000);
        let (d1, d2, pc10) = (device_id(&t, "DSW1"), device_id(&t, "DSW2"), device_id(&t, "PC10"));
        assert_eq!(hsrp_state(&t, d1, 10), "Active");
        assert_eq!(hsrp_state(&t, d2, 10), "Standby");
        assert_eq!(hsrp_state(&t, d1, 20), "Standby");
        assert_eq!(hsrp_state(&t, d2, 20), "Active");
        assert!(packets(&mut t).iter().any(|p| p.kind == PacketKind::Hsrp));

        // The first echoes are lost while the PC, DSW1 and PC20 resolve ARP.
        let out = ping_ok(&mut t, pc10, "192.168.20.11");
        assert!(out.contains("Received = 2") || out.contains("Received = 3"), "{out}");
        let out = ping_ok(&mut t, pc10, "192.168.10.1");
        assert!(out.contains("Lost = 0"), "{out}");
        t.console_input(pc10, "arp -a");
        assert!(log(&t, pc10).contains("0000.0c07.ac0a") || log(&t, pc10).contains("00-00-0c-07-ac-0a"), "{}", log(&t, pc10));

        type_lines(&mut t, d1, &["show standby brief", "show running-config"]);
        let out = log(&t, d1);
        assert!(out.contains("Vl10        10   110 P Active  local           192.168.10.3    192.168.10.1"), "{out}");
        assert!(out.contains(" standby 10 ip 192.168.10.1\n standby 10 priority 110\n standby 10 preempt"), "{out}");

        // DSW1 loses VLAN 10: DSW2 takes over after the hold time.
        type_lines(&mut t, d1, &["conf t", "interface vlan 10", "shutdown", "end"]);
        run_for(&mut t, 14_000);
        assert_eq!(hsrp_state(&t, d2, 10), "Active");
        assert!(log(&t, d2).contains("Vlan10 Grp 10 state Standby -> Active"));
        let out = ping_ok(&mut t, pc10, "192.168.20.11");
        assert!(out.contains("Lost = 0"), "{out}");

        // Back up: preempt makes DSW1 active again.
        type_lines(&mut t, d1, &["conf t", "interface vlan 10", "no shutdown", "end"]);
        run_for(&mut t, 8_000);
        assert_eq!(hsrp_state(&t, d1, 10), "Active");
        assert_eq!(hsrp_state(&t, d2, 10), "Standby");
        let out = ping_ok(&mut t, pc10, "192.168.20.11");
        assert!(out.contains("Lost = 0"), "{out}");
    }

    #[test]
    fn l3_lacp_lab_routes_over_the_bundle() {
        let mut t = crate::lab::l3_lacp_lab();
        run_for(&mut t, 10_000);
        let (d1, pc1) = (device_id(&t, "DSW1"), device_id(&t, "PC1"));
        assert_eq!(switch(&t, d1).bundled_ports(1).len(), 2);
        let out = ping_ok(&mut t, pc1, "192.168.20.11");
        assert!(out.contains("Received = 2") || out.contains("Received = 3") || out.contains("Received = 4"), "{out}");
        let out = ping_ok(&mut t, pc1, "192.168.20.11");
        assert!(out.contains("Lost = 0"), "{out}");

        type_lines(&mut t, d1, &["show ip route", "conf t", "int g0/2", "shutdown", "end", "show etherchannel summary"]);
        run_for(&mut t, 1_000);
        let out = log(&t, d1);
        assert!(out.contains("S    192.168.20.0/24 [1/0] via 10.0.99.2"), "{out}");
        assert!(out.contains("Gi0/1(P) Gi0/2(D)"), "{out}");
        let out = ping_ok(&mut t, pc1, "192.168.20.11");
        assert!(out.contains("Lost = 0"), "{out}");
    }

    #[test]
    fn interface_range_configures_every_port() {
        let mut t = Topology::new("test");
        let s = t.add_device(DeviceKind::Switch, 0.0, 0.0);
        type_lines(&mut t, s, &["en", "conf t", "int range fa0/1 - 4 , fa0/6", "switchport access vlan 20", "description users", "end"]);
        let out = log(&t, s);
        assert!(out.contains("Switch(config-if-range)#"), "{out}");
        let sw = switch(&t, s);
        let in_20: Vec<usize> = (0..sw.interfaces.len()).filter(|&p| sw.switchports[p].access_vlan == 20).collect();
        assert_eq!(in_20, [0, 1, 2, 3, 5]);
        assert_eq!(sw.interfaces[5].description.as_deref(), Some("users"));

        type_lines(&mut t, s, &["conf t", "interface range g0/1-2", "channel-group 1 mode active", "end"]);
        assert_eq!(switch(&t, s).channel_members(1).len(), 2);
        type_lines(&mut t, s, &["conf t", "interface range GigabitEthernet0/1 - GigabitEthernet0/2", "shutdown", "end"]);
        assert!(!switch(&t, s).interfaces[24].admin_up && !switch(&t, s).interfaces[25].admin_up);
        type_lines(&mut t, s, &["conf t", "int range fa0/5 - 3"]);
        assert!(log(&t, s).contains("% Invalid interface range"));
    }
}
