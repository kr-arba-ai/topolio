//! A topology: devices, cables between them, and the simulated clock.

use crate::addr::MacAddr;
use crate::events::{PacketEvent, SimEvent};
use crate::packet::Frame;
use crate::router::{Action, LinkReport, Router, Timer, ROUTER_MODEL};
use crate::{DeviceId, LinkId};
use serde::{Deserialize, Serialize};
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap};

/// Time a frame takes to cross a cable. Deliberately slow so packet
/// movement is visible; ping round-trip times are reported in this scale.
pub const LINK_DELAY_MS: u64 = 400;
const CONSOLE_LOG_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Router,
}

/// A device on the canvas. Phase 1 only has routers; switches and PCs will
/// add their own state next to `router` (or replace it with an enum).
#[derive(Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub kind: DeviceKind,
    pub model: String,
    /// Canvas label ("Router0"). Independent from the configured hostname.
    pub name: String,
    pub x: f64,
    pub y: f64,
    pub router: Router,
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

#[derive(Debug, Serialize, Deserialize)]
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
}

#[derive(Serialize, Deserialize)]
pub struct Topology {
    pub name: String,
    pub(crate) devices: BTreeMap<DeviceId, Device>,
    pub(crate) links: BTreeMap<LinkId, Link>,
    next_device_id: DeviceId,
    next_link_id: LinkId,
    next_mac: u64,
    #[serde(skip)]
    rt: Runtime,
}

impl Topology {
    pub fn new(name: impl Into<String>) -> Self {
        Topology {
            name: name.into(),
            devices: BTreeMap::new(),
            links: BTreeMap::new(),
            next_device_id: 1,
            next_link_id: 1,
            next_mac: 0,
            rt: Runtime::default(),
        }
    }

    /// Call after deserializing: derives link states without console noise.
    pub fn after_load(&mut self) {
        self.update_link_states(false);
        for id in self.devices.keys().copied().collect::<Vec<_>>() {
            self.console_write(id, boot_banner());
        }
        self.rt.dirty = false;
    }

    pub fn now_ms(&self) -> u64 {
        self.rt.now_ms
    }

    // ----- editing -------------------------------------------------------

    pub fn add_router(&mut self, x: f64, y: f64) -> DeviceId {
        let id = self.next_device_id;
        self.next_device_id += 1;

        let mut counter = self.next_mac;
        let router = Router::new(|| {
            counter += 1;
            MacAddr::from_counter(counter)
        });
        self.next_mac = counter;

        let name = self.free_name("Router");
        self.devices.insert(
            id,
            Device { id, kind: DeviceKind::Router, model: ROUTER_MODEL.into(), name, x, y, router },
        );
        self.console_write(id, boot_banner());
        self.rt.dirty = true;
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
        let attached: Vec<LinkId> = self.links.values().filter(|l| l.touches(id)).map(|l| l.id).collect();
        for link in attached {
            self.delete_link(link);
        }
        if self.devices.remove(&id).is_some() {
            self.rt.dirty = true;
        }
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
        let Some(link) = self.links.remove(&id) else { return };
        for end in [link.a, link.b] {
            if let Some(ifc) = self.iface_mut(end) {
                ifc.link = None;
            }
        }
        self.rt.dirty = true;
        self.update_link_states(true);
    }

    /// Devices of the same class (router↔router) need a crossover cable,
    /// different classes (router↔switch) a straight-through one.
    fn correct_cable(&self, a: DeviceId, b: DeviceId) -> CableType {
        let kind = |id| self.devices.get(&id).map(|d| d.kind);
        if kind(a) == kind(b) {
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
        let outcome = self.devices.get_mut(&device)?.router.console_input(line, now);
        self.apply(device, outcome.actions);
        self.emit_console_state(device);
        outcome.refill
    }

    pub fn console_complete(&self, device: DeviceId, line: &str) -> Option<String> {
        self.devices.get(&device)?.router.console_complete(line)
    }

    /// Everything a console window needs when it opens.
    pub fn console_snapshot(&self, device: DeviceId) -> Option<ConsoleSnapshot> {
        let r = &self.devices.get(&device)?.router;
        Some(ConsoleSnapshot {
            text: r.rt.cli.log.clone(),
            prompt: r.prompt(),
            busy: r.is_busy(),
            history: r.history.iter().cloned().collect(),
        })
    }

    fn console_write(&mut self, device: DeviceId, text: String) {
        let Some(dev) = self.devices.get_mut(&device) else { return };
        let log = &mut dev.router.rt.cli.log;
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

    fn emit_console_state(&mut self, device: DeviceId) {
        let Some(dev) = self.devices.get(&device) else { return };
        let (prompt, busy) = (dev.router.prompt(), dev.router.is_busy());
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
                let actions = dev.router.receive(to.iface, frame, now);
                self.apply(to.device, actions);
            }
            Task::Timer { device, timer } => {
                let Some(dev) = self.devices.get_mut(&device) else { return };
                let actions = dev.router.on_timer(timer, now);
                self.apply(device, actions);
            }
        }
    }

    fn apply(&mut self, device: DeviceId, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Send { iface, frame } => self.transmit(Endpoint { device, iface }, frame),
                Action::Console(text) => self.console_write(device, text),
                Action::Schedule { delay_ms, timer } => self.schedule(delay_ms, Task::Timer { device, timer }),
                Action::ConfigChanged => {
                    self.rt.dirty = true;
                    self.update_link_states(true);
                }
                Action::ConsoleStateChanged => self.emit_console_state(device),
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

    pub(crate) fn iface(&self, end: Endpoint) -> Option<&crate::router::Interface> {
        self.devices.get(&end.device)?.router.interfaces.get(end.iface)
    }

    fn iface_mut(&mut self, end: Endpoint) -> Option<&mut crate::router::Interface> {
        self.devices.get_mut(&end.device)?.router.interfaces.get_mut(end.iface)
    }

    /// Re-derives which ports are up and, when `announce` is set, prints
    /// `%LINK` / `%LINEPROTO` messages on consoles whose ports changed.
    fn update_link_states(&mut self, announce: bool) {
        let mut wanted = Vec::new();
        for dev in self.devices.values() {
            for (i, ifc) in dev.router.interfaces.iter().enumerate() {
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
            let ifc = &mut dev.router.interfaces[end.iface];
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
                if announce {
                    messages.push((end.device, link_change_message(&ifc.name, ifc.reported, report)));
                }
                ifc.reported = report;
            }
            if !up {
                dev.router.forget_arp_on(end.iface);
            }
        }
        for (device, text) in messages {
            self.console_write(device, text);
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

fn boot_banner() -> String {
    format!(
        "NetSim {ROUTER_MODEL} router (simulated)\n\
         IOS-style command line, phase 1: interfaces, static routes, ARP, ICMP\n\n\
         3 Gigabit Ethernet interfaces\n\n\n\
         Press RETURN to get started!\n\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let r1 = t.add_router(0.0, 0.0);
        let r2 = t.add_router(100.0, 0.0);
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
        run_for(&mut t, 12_000);
        assert!(log(&t, r1).contains("Success rate is 0 percent (0/5)"));
    }

    #[test]
    fn static_route_through_middle_router() {
        let mut t = Topology::new("test");
        let (a, b, c) = (t.add_router(0.0, 0.0), t.add_router(1.0, 0.0), t.add_router(2.0, 0.0));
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
        let r = t.add_router(0.0, 0.0);
        type_lines(&mut t, r, &["enable", "show ipx route", "conf t", "hostname R1", "int g0/0", "ip address 10.0.0.1 255.0.255.0"]);
        let out = log(&t, r);
        assert!(out.contains("% Invalid input detected at '^' marker."));
        assert!(out.contains("Bad mask 0xFF00FF00 for address 10.0.0.1"));
        assert_eq!(t.console_snapshot(r).unwrap().prompt, "R1(config-if)#");
    }

    #[test]
    fn history_is_saved_and_capped() {
        let mut t = Topology::new("test");
        let r = t.add_router(0.0, 0.0);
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
        assert_eq!(history.len(), crate::router::HISTORY_LIMIT);
        assert_eq!(history.last().map(String::as_str), Some("hostname R149"));
    }
}
