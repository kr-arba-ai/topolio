//! Router data model and packet processing (ARP, IPv4 forwarding, ICMP, ping).
//!
//! A router never touches the topology directly. Every method returns a list
//! of [`Action`]s ("send this frame out of port 1", "print this text",
//! "wake me up in 2 s") and the topology carries them out. That keeps the
//! device logic testable on its own and makes adding new device types easy.

use crate::addr::{self, MacAddr};
use crate::cli::CliState;
use crate::packet::*;
use crate::LinkId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

pub const ROUTER_MODEL: &str = "NR-1000";
pub const ROUTER_PORT_COUNT: usize = 3;
pub const PING_COUNT: u16 = 5;
pub const PING_TIMEOUT_MS: u64 = 2000;
pub const DEFAULT_HOSTNAME: &str = "Router";
/// Commands remembered per device (saved with the topology).
pub const HISTORY_LIMIT: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceAddr {
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
}

impl IfaceAddr {
    pub fn prefix_len(&self) -> u8 {
        addr::mask_to_prefix(self.mask).unwrap_or(0)
    }

    pub fn network(&self) -> Ipv4Addr {
        addr::network(self.ip, self.mask)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        addr::network(ip, self.mask) == self.network()
    }
}

/// The last link state announced on the console, so state changes print
/// `%LINK-5-CHANGED` messages exactly once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LinkReport {
    #[default]
    AdminDown,
    Down,
    Up,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub mac: MacAddr,
    pub addr: Option<IfaceAddr>,
    /// `no shutdown` sets this. Router ports start shut down, as on real gear.
    pub admin_up: bool,
    pub description: Option<String>,
    pub link: Option<LinkId>,
    /// Physically up: cable present, right cable type, both ends enabled.
    /// Derived by the topology, never saved.
    #[serde(skip)]
    pub oper_up: bool,
    #[serde(skip)]
    pub reported: LinkReport,
}

impl Interface {
    fn new(name: String, mac: MacAddr) -> Self {
        Interface {
            name,
            mac,
            addr: None,
            admin_up: false,
            description: None,
            link: None,
            oper_up: false,
            reported: LinkReport::AdminDown,
        }
    }

    /// `GigabitEthernet0/1` -> `Gig0/1`, used for cable labels.
    pub fn short_name(&self) -> String {
        self.name.replace("GigabitEthernet", "Gig")
    }
}

/// Splits `GigabitEthernet0/1` into (`GigabitEthernet`, `0/1`).
pub fn split_iface_name(name: &str) -> (&str, &str) {
    let at = name.find(|c: char| c.is_ascii_digit()).unwrap_or(name.len());
    name.split_at(at)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTarget {
    NextHop(Ipv4Addr),
    Interface(usize),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticRoute {
    pub network: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub target: RouteTarget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteSource {
    Connected,
    Local,
    Static,
}

impl RouteSource {
    /// Higher wins when two routes have the same prefix length
    /// (stands in for administrative distance).
    fn preference(self) -> u8 {
        match self {
            RouteSource::Local => 3,
            RouteSource::Connected => 2,
            RouteSource::Static => 1,
        }
    }
}

/// An entry of the routing table as `show ip route` prints it.
#[derive(Clone, Debug)]
pub struct Route {
    pub source: RouteSource,
    pub network: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub iface: Option<usize>,
    pub next_hop: Option<Ipv4Addr>,
}

#[derive(Clone, Debug)]
pub struct ArpEntry {
    pub mac: MacAddr,
    pub iface: usize,
    pub learned_at_ms: u64,
}

/// What a router asks the topology to do.
#[derive(Debug)]
pub enum Action {
    Send { iface: usize, frame: Frame },
    Console(String),
    Schedule { delay_ms: u64, timer: Timer },
    /// Interface/addressing config changed: link states must be re-evaluated.
    ConfigChanged,
    /// Prompt or busy state of the console changed.
    ConsoleStateChanged,
}

#[derive(Clone, Copy, Debug)]
pub enum Timer {
    /// Advance the running ping. `generation` lets stale timeouts be ignored.
    PingStep { generation: u64 },
}

#[derive(Debug)]
pub struct PingJob {
    pub target: Ipv4Addr,
    pub count: u16,
    pub sent: u16,
    pub received: u16,
    pub id: u16,
    /// (sequence number, sent at) of the echo we are waiting for.
    pub awaiting: Option<(u16, u64)>,
    pub rtts: Vec<u64>,
    pub generation: u64,
}

/// State that only exists while the simulation runs and is never saved.
#[derive(Debug, Default)]
pub struct RouterRuntime {
    pub arp: BTreeMap<Ipv4Addr, ArpEntry>,
    pub cli: CliState,
    pub ping: Option<PingJob>,
    pub next_ping_id: u16,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Router {
    pub hostname: String,
    pub interfaces: Vec<Interface>,
    #[serde(default)]
    pub static_routes: Vec<StaticRoute>,
    /// Saved with `write memory` / `copy running-config startup-config`.
    #[serde(default)]
    pub startup_config: Option<String>,
    /// Lines typed at the console, oldest first, at most `HISTORY_LIMIT`.
    #[serde(default)]
    pub history: VecDeque<String>,
    #[serde(skip)]
    pub rt: RouterRuntime,
}

enum SendOutcome {
    Sent,
    ArpPending,
    NoRoute,
}

impl Router {
    pub fn new(mut next_mac: impl FnMut() -> MacAddr) -> Self {
        let interfaces = (0..ROUTER_PORT_COUNT)
            .map(|i| Interface::new(format!("GigabitEthernet0/{i}"), next_mac()))
            .collect();
        Router {
            hostname: DEFAULT_HOSTNAME.to_string(),
            interfaces,
            static_routes: Vec::new(),
            startup_config: None,
            history: VecDeque::new(),
            rt: RouterRuntime::default(),
        }
    }

    /// Accepts any unambiguous abbreviation: `g0/0`, `gig0/0`, `GigabitEthernet0/0`.
    pub fn find_interface(&self, text: &str) -> Option<usize> {
        let (kind, number) = split_iface_name(text);
        if kind.is_empty() || number.is_empty() {
            return None;
        }
        let kind = kind.to_ascii_lowercase();
        self.interfaces.iter().position(|ifc| {
            let (ikind, inum) = split_iface_name(&ifc.name);
            ikind.to_ascii_lowercase().starts_with(&kind) && inum == number
        })
    }

    /// True while a ping is running; the console ignores input meanwhile.
    pub fn is_busy(&self) -> bool {
        self.rt.ping.is_some()
    }

    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.interfaces
            .iter()
            .any(|i| i.oper_up && i.addr.is_some_and(|a| a.ip == ip))
    }

    pub fn forget_arp_on(&mut self, iface: usize) {
        self.rt.arp.retain(|_, e| e.iface != iface);
    }

    // ----- routing -------------------------------------------------------

    pub fn routing_table(&self) -> Vec<Route> {
        let mut routes = Vec::new();
        for (i, ifc) in self.interfaces.iter().enumerate() {
            let (true, Some(a)) = (ifc.oper_up, ifc.addr) else { continue };
            routes.push(Route {
                source: RouteSource::Connected,
                network: a.network(),
                mask: a.mask,
                iface: Some(i),
                next_hop: None,
            });
            if a.prefix_len() < 32 {
                routes.push(Route {
                    source: RouteSource::Local,
                    network: a.ip,
                    mask: addr::prefix_to_mask(32),
                    iface: Some(i),
                    next_hop: None,
                });
            }
        }

        for sr in &self.static_routes {
            // Like IOS, a static route is only installed when it is usable.
            let route = match sr.target {
                RouteTarget::Interface(i) => self.interfaces[i].oper_up.then_some(Route {
                    source: RouteSource::Static,
                    network: sr.network,
                    mask: sr.mask,
                    iface: Some(i),
                    next_hop: None,
                }),
                RouteTarget::NextHop(nh) => self.connected_iface_for(nh).map(|_| Route {
                    source: RouteSource::Static,
                    network: sr.network,
                    mask: sr.mask,
                    iface: None,
                    next_hop: Some(nh),
                }),
            };
            routes.extend(route);
        }
        routes
    }

    fn connected_iface_for(&self, ip: Ipv4Addr) -> Option<usize> {
        self.interfaces
            .iter()
            .position(|i| i.oper_up && i.addr.is_some_and(|a| a.contains(ip)))
    }

    /// Longest-prefix match.
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<Route> {
        self.routing_table()
            .into_iter()
            .filter(|r| addr::network(dst, r.mask) == r.network)
            .max_by_key(|r| (addr::mask_to_prefix(r.mask).unwrap_or(0), r.source.preference()))
    }

    /// Resolves a destination to (outgoing interface, IP to ARP for).
    pub fn resolve_next_hop(&self, dst: Ipv4Addr) -> Option<(usize, Ipv4Addr)> {
        let mut target = dst;
        // Recursive static routes are followed a few levels deep at most.
        for _ in 0..8 {
            let route = self.lookup(target)?;
            match (route.source, route.iface, route.next_hop) {
                (RouteSource::Connected | RouteSource::Local, Some(i), _) => return Some((i, target)),
                (RouteSource::Static, Some(i), None) => return Some((i, target)),
                (RouteSource::Static, _, Some(nh)) => target = nh,
                _ => return None,
            }
        }
        None
    }

    // ----- receiving -----------------------------------------------------

    pub fn receive(&mut self, iface: usize, frame: Frame, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(ifc) = self.interfaces.get(iface) else { return actions };
        if !ifc.oper_up || (frame.dst != ifc.mac && !frame.dst.is_broadcast()) {
            return actions;
        }
        match frame.payload {
            FramePayload::Arp(arp) => self.handle_arp(iface, arp, now, &mut actions),
            FramePayload::Ipv4(pkt) => self.handle_ipv4(pkt, now, &mut actions),
        }
        actions
    }

    fn handle_arp(&mut self, iface: usize, arp: ArpPacket, now: u64, actions: &mut Vec<Action>) {
        let Some(own) = self.interfaces[iface].addr else { return };
        if !own.contains(arp.sender_ip) {
            return;
        }
        let for_us = arp.target_ip == own.ip;
        // RFC 826: refresh an existing entry, or learn when the request is for us.
        if for_us || self.rt.arp.contains_key(&arp.sender_ip) {
            self.rt.arp.insert(
                arp.sender_ip,
                ArpEntry { mac: arp.sender_mac, iface, learned_at_ms: now },
            );
        }
        if for_us && arp.op == ArpOp::Request {
            let mac = self.interfaces[iface].mac;
            actions.push(Action::Send {
                iface,
                frame: Frame {
                    src: mac,
                    dst: arp.sender_mac,
                    payload: FramePayload::Arp(ArpPacket {
                        op: ArpOp::Reply,
                        sender_mac: mac,
                        sender_ip: own.ip,
                        target_mac: arp.sender_mac,
                        target_ip: arp.sender_ip,
                    }),
                },
            });
        }
    }

    fn handle_ipv4(&mut self, pkt: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        if self.owns_ip(pkt.dst) {
            self.deliver_local(pkt, now, actions);
            return;
        }
        // Not for us: forward it.
        if pkt.ttl <= 1 {
            self.send_icmp_error(&pkt, IcmpType::TimeExceeded, actions);
            return;
        }
        let mut forwarded = pkt.clone();
        forwarded.ttl -= 1;
        if let SendOutcome::NoRoute = self.send_ip(forwarded, actions) {
            self.send_icmp_error(&pkt, IcmpType::DestinationUnreachable, actions);
        }
    }

    fn deliver_local(&mut self, pkt: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        match pkt.payload {
            IpPayload::Icmp(msg) => match msg.kind {
                IcmpType::EchoRequest => {
                    let reply = Ipv4Packet {
                        src: pkt.dst,
                        dst: pkt.src,
                        ttl: DEFAULT_TTL,
                        payload: IpPayload::Icmp(IcmpMessage {
                            kind: IcmpType::EchoReply,
                            id: msg.id,
                            seq: msg.seq,
                        }),
                    };
                    self.send_ip(reply, actions);
                }
                IcmpType::EchoReply | IcmpType::DestinationUnreachable | IcmpType::TimeExceeded => {
                    self.ping_response(msg, now, actions)
                }
            },
        }
    }

    fn send_icmp_error(&mut self, original: &Ipv4Packet, kind: IcmpType, actions: &mut Vec<Action>) {
        let echo = match &original.payload {
            IpPayload::Icmp(m) => m,
        };
        // Never answer an ICMP error with another error.
        if echo.kind != IcmpType::EchoRequest {
            return;
        }
        let Some((iface, _)) = self.resolve_next_hop(original.src) else { return };
        let Some(src) = self.interfaces[iface].addr.map(|a| a.ip) else { return };
        let error = Ipv4Packet {
            src,
            dst: original.src,
            ttl: DEFAULT_TTL,
            payload: IpPayload::Icmp(IcmpMessage { kind, id: echo.id, seq: echo.seq }),
        };
        self.send_ip(error, actions);
    }

    /// Routes a packet and hands it to the link layer.
    fn send_ip(&mut self, pkt: Ipv4Packet, actions: &mut Vec<Action>) -> SendOutcome {
        let Some((iface, next_hop)) = self.resolve_next_hop(pkt.dst) else {
            return SendOutcome::NoRoute;
        };
        let ifc = &self.interfaces[iface];
        if let Some(entry) = self.rt.arp.get(&next_hop) {
            actions.push(Action::Send {
                iface,
                frame: Frame { src: ifc.mac, dst: entry.mac, payload: FramePayload::Ipv4(pkt) },
            });
            return SendOutcome::Sent;
        }
        let Some(own) = ifc.addr else { return SendOutcome::NoRoute };
        // Like IOS, the packet that triggers ARP resolution is dropped; that
        // is why the first ping to a new neighbour prints `.!!!!`.
        actions.push(Action::Send {
            iface,
            frame: Frame {
                src: ifc.mac,
                dst: MacAddr::BROADCAST,
                payload: FramePayload::Arp(ArpPacket {
                    op: ArpOp::Request,
                    sender_mac: ifc.mac,
                    sender_ip: own.ip,
                    target_mac: MacAddr::ZERO,
                    target_ip: next_hop,
                }),
            },
        });
        SendOutcome::ArpPending
    }

    // ----- ping ----------------------------------------------------------

    pub fn start_ping(&mut self, target: Ipv4Addr, actions: &mut Vec<Action>) {
        self.rt.next_ping_id = self.rt.next_ping_id.wrapping_add(1);
        actions.push(Action::Console(format!(
            "Type escape sequence to abort.\n\
             Sending {PING_COUNT}, 100-byte ICMP Echos to {target}, timeout is 2 seconds:\n"
        )));
        self.rt.ping = Some(PingJob {
            target,
            count: PING_COUNT,
            sent: 0,
            received: 0,
            id: self.rt.next_ping_id,
            awaiting: None,
            rtts: Vec::new(),
            generation: 0,
        });
        actions.push(Action::ConsoleStateChanged);
        actions.push(Action::Schedule { delay_ms: 0, timer: Timer::PingStep { generation: 0 } });
    }

    pub fn on_timer(&mut self, timer: Timer, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        match timer {
            Timer::PingStep { generation } => self.ping_step(generation, now, &mut actions),
        }
        actions
    }

    /// Runs when the previous echo was answered or timed out: prints `.` for
    /// a timeout, then sends the next echo or prints the summary.
    fn ping_step(&mut self, generation: u64, now: u64, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.ping.as_mut() else { return };
        if job.generation != generation {
            return;
        }
        if job.awaiting.take().is_some() {
            actions.push(Action::Console(".".into()));
        }
        if job.sent >= job.count {
            self.finish_ping(actions);
            return;
        }

        let seq = job.sent;
        job.sent += 1;
        job.generation += 1;
        job.awaiting = Some((seq, now));
        let (target, id, generation) = (job.target, job.id, job.generation);

        if self.owns_ip(target) {
            // Pinging one of our own addresses never touches the wire.
            let reply = IcmpMessage { kind: IcmpType::EchoReply, id, seq };
            self.ping_response(reply, now, actions);
            return;
        }

        let src = self
            .resolve_next_hop(target)
            .and_then(|(i, _)| self.interfaces[i].addr)
            .map(|a| a.ip);
        if let Some(src) = src {
            let echo = Ipv4Packet {
                src,
                dst: target,
                ttl: DEFAULT_TTL,
                payload: IpPayload::Icmp(IcmpMessage { kind: IcmpType::EchoRequest, id, seq }),
            };
            self.send_ip(echo, actions);
        }
        actions.push(Action::Schedule {
            delay_ms: PING_TIMEOUT_MS,
            timer: Timer::PingStep { generation },
        });
    }

    fn ping_response(&mut self, msg: IcmpMessage, now: u64, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.ping.as_mut() else { return };
        let Some((seq, sent_at)) = job.awaiting else { return };
        if msg.id != job.id || msg.seq != seq {
            return;
        }
        let symbol = match msg.kind {
            IcmpType::EchoReply => {
                job.received += 1;
                job.rtts.push(now - sent_at);
                "!"
            }
            IcmpType::DestinationUnreachable => "U",
            IcmpType::TimeExceeded => "&",
            IcmpType::EchoRequest => return,
        };
        job.awaiting = None;
        job.generation += 1;
        actions.push(Action::Console(symbol.into()));
        actions.push(Action::Schedule {
            delay_ms: 0,
            timer: Timer::PingStep { generation: job.generation },
        });
    }

    fn finish_ping(&mut self, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.ping.take() else { return };
        let percent = job.received as u32 * 100 / job.count as u32;
        let mut text = format!(
            "\nSuccess rate is {percent} percent ({}/{})",
            job.received, job.count
        );
        if !job.rtts.is_empty() {
            let min = job.rtts.iter().min().copied().unwrap_or(0);
            let max = job.rtts.iter().max().copied().unwrap_or(0);
            let avg = job.rtts.iter().sum::<u64>() / job.rtts.len() as u64;
            text.push_str(&format!(", round-trip min/avg/max = {min}/{avg}/{max} ms"));
        }
        text.push('\n');
        actions.push(Action::Console(text));
        actions.push(Action::ConsoleStateChanged);
    }
}
