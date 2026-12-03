//! Router data model and packet processing (ARP, IPv4 forwarding, ICMP,
//! ping, 802.1Q subinterfaces, DHCP server). Its command line lives in
//! `cli::router`.
//!
//! `interfaces` holds the physical ports first, then subinterfaces
//! (`GigabitEthernet0/0.10`). Routing works on that whole list ("layer 3
//! interfaces"); only physical ports are cabled. [`Router::to_wire`] turns
//! a frame sent on a subinterface into a tagged frame on its parent port.

use crate::acl::AclDir;
use crate::addr::{self, MacAddr};
use crate::cli::IosShell;
use crate::device::{Action, Timer};
use crate::dhcp::DhcpServer;
use crate::ntp::NtpConfig;
use crate::interface::{make_ports, Interface};
use crate::packet::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub const ROUTER_MODEL: &str = "NR-1000";
pub const ROUTER_PORT_COUNT: usize = 3;
pub const PING_COUNT: u16 = 5;
/// How long ping waits for each reply, in simulated milliseconds. IOS
/// prints "timeout is 2 seconds"; the simulation is slowed down so packets
/// can be watched, so the real wait is longer to cover several hops.
pub const PING_TIMEOUT_MS: u64 = 6000;
/// Routing protocols and NAT check their timers this often.
pub const ROUTING_TICK_MS: u64 = 1000;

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
    Rip,
    Ospf,
}

impl RouteSource {
    /// Administrative distance: for the same prefix the lowest wins.
    pub fn distance(self) -> u8 {
        match self {
            RouteSource::Local | RouteSource::Connected => 0,
            RouteSource::Static => 1,
            RouteSource::Ospf => crate::ospf::DISTANCE,
            RouteSource::Rip => crate::rip::DISTANCE,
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
    /// Hop count (RIP) or cost (OSPF); 0 for the others.
    pub metric: u32,
    /// When a dynamic route was learned (for its age in `show ip route`).
    pub since: Option<u64>,
    /// OSPF inter-area route (`O IA`).
    pub inter_area: bool,
}

impl Route {
    fn simple(source: RouteSource, network: Ipv4Addr, mask: Ipv4Addr, iface: Option<usize>, next_hop: Option<Ipv4Addr>) -> Self {
        Route { source, network, mask, iface, next_hop, metric: 0, since: None, inter_area: false }
    }
}

/// `hh:mm:ss`, as IOS prints ages and timers.
pub fn hms(ms: u64) -> String {
    let s = ms / 1000;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

#[derive(Clone, Debug)]
pub struct ArpEntry {
    pub mac: MacAddr,
    pub iface: usize,
    pub learned_at_ms: u64,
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
    pub ping: Option<PingJob>,
    pub next_ping_id: u16,
    /// HSRP state per (interface name, group).
    pub hsrp: BTreeMap<(String, u8), crate::hsrp::HsrpRuntime>,
    /// Software clock and NTP client state (see `ntp.rs`).
    pub clock: crate::ntp::ClockRuntime,
    pub ospf: crate::ospf::OspfRuntime,
    pub rip: crate::rip::RipRuntime,
    pub nat: crate::nat::NatRuntime,
    /// How often each access list line matched (see `acl.rs`).
    pub acl_hits: crate::acl::AclHits,
    /// IKE and IPsec security associations (see `crypto.rs`).
    pub crypto: crate::crypto::CryptoRuntime,
    /// Zone-based firewall sessions (see `firewall.rs`).
    pub firewall: crate::firewall::FirewallRuntime,
    /// Firewall appliance: connection table (see `asa.rs`).
    pub asa: crate::asa::AsaRuntime,
    /// Simulated time of the event being handled (set by the topology
    /// before every call into the router).
    pub now_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Router {
    /// Hostname, saved config and command history.
    #[serde(flatten)]
    pub shell: IosShell,
    pub interfaces: Vec<Interface>,
    #[serde(default)]
    pub static_routes: Vec<StaticRoute>,
    #[serde(default, skip_serializing_if = "DhcpServer::is_empty")]
    pub dhcp: DhcpServer,
    /// `standby ...` groups (see `hsrp.rs`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hsrp: Vec<crate::hsrp::HsrpGroup>,
    /// Forwards packets between interfaces. Always on for a router; a
    /// layer 3 switch needs `ip routing`.
    #[serde(default = "yes")]
    pub ip_routing: bool,
    /// `ntp server ...` and `clock timezone ...`.
    #[serde(default, skip_serializing_if = "NtpConfig::is_default")]
    pub ntp: NtpConfig,
    /// `router ospf` (see `ospf.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<crate::ospf::OspfConfig>,
    /// `ip ospf cost/priority` per interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ospf_ifaces: BTreeMap<String, crate::ospf::OspfIfaceConfig>,
    /// `router rip` (see `rip.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip: Option<crate::rip::RipConfig>,
    /// NAT settings (see `nat.rs`).
    #[serde(default, skip_serializing_if = "crate::nat::NatConfig::is_empty")]
    pub nat: crate::nat::NatConfig,
    /// Standard numbered access lists (`access-list 1 permit ...`).
    /// Saved as a list: numeric map keys don't survive `#[serde(flatten)]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", with = "crate::acl::acl_list")]
    pub acls: BTreeMap<u16, Vec<crate::acl::AclEntry>>,
    /// `ip access-list standard|extended NAME`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_acls: Vec<crate::acl::NamedAcl>,
    /// `ip access-group`: lists bound to interfaces, by interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub acl_bindings: BTreeMap<String, crate::acl::AclBinding>,
    /// IKE policies, keys, transform sets, crypto maps (see `crypto.rs`).
    #[serde(default, skip_serializing_if = "crate::crypto::CryptoConfig::is_empty")]
    pub crypto: crate::crypto::CryptoConfig,
    /// Zones, class maps, policy maps, zone pairs (see `firewall.rs`).
    #[serde(default, skip_serializing_if = "crate::firewall::FirewallConfig::is_empty")]
    pub firewall: crate::firewall::FirewallConfig,
    /// Present on the firewall appliance (see `asa.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asa: Option<Box<crate::asa::AsaConfig>>,
    #[serde(skip)]
    pub rt: RouterRuntime,
}

fn yes() -> bool {
    true
}

#[derive(PartialEq, Eq)]
pub(crate) enum SendOutcome {
    Sent,
    ArpPending,
    NoRoute,
    /// Held back on purpose (IPsec is still negotiating its keys).
    Dropped,
}

impl Router {
    pub fn new(mut next_mac: impl FnMut() -> MacAddr) -> Self {
        Router {
            shell: IosShell::new("Router"),
            interfaces: make_ports("GigabitEthernet0/", 0..ROUTER_PORT_COUNT, false, &mut next_mac),
            static_routes: Vec::new(),
            dhcp: DhcpServer::default(),
            hsrp: Vec::new(),
            ip_routing: true,
            ntp: NtpConfig::default(),
            ospf: None,
            ospf_ifaces: BTreeMap::new(),
            rip: None,
            nat: crate::nat::NatConfig::default(),
            acls: BTreeMap::new(),
            named_acls: Vec::new(),
            acl_bindings: BTreeMap::new(),
            crypto: Default::default(),
            firewall: Default::default(),
            asa: None,
            rt: RouterRuntime::default(),
        }
    }

    /// The routing part of a layer 3 switch: no ports of its own, its
    /// interfaces are the switch's SVIs (`Vlan10`), and it only routes
    /// after `ip routing`.
    pub fn engine() -> Self {
        Router {
            shell: IosShell::new("Switch"),
            interfaces: Vec::new(),
            static_routes: Vec::new(),
            dhcp: DhcpServer::default(),
            hsrp: Vec::new(),
            ip_routing: false,
            ntp: NtpConfig::default(),
            ospf: None,
            ospf_ifaces: BTreeMap::new(),
            rip: None,
            nat: crate::nat::NatConfig::default(),
            acls: BTreeMap::new(),
            named_acls: Vec::new(),
            acl_bindings: BTreeMap::new(),
            crypto: Default::default(),
            firewall: Default::default(),
            asa: None,
            rt: RouterRuntime::default(),
        }
    }

    /// Interfaces or configuration changed: routing protocols react.
    pub fn routing_check(&mut self, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        self.ospf_check(now, &mut actions);
        self.rip_check(now, &mut actions);
        actions
    }

    /// Routes and sends a packet this router originates (NTP requests).
    /// False when it was dropped while ARP resolves the next hop.
    pub(crate) fn send_ip_public(&mut self, pkt: Ipv4Packet, actions: &mut Vec<Action>) -> bool {
        matches!(self.send_ip(pkt, actions), SendOutcome::Sent)
    }

    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.interfaces
            .iter()
            .any(|i| i.oper_up && i.addr.is_some_and(|a| a.ip == ip))
            || self.hsrp_owns(ip)
    }

    /// Forgets ARP entries learned on a port and its subinterfaces.
    pub fn forget_arp_on(&mut self, port: usize) {
        let gone: Vec<usize> = (0..self.interfaces.len())
            .filter(|&i| i == port || self.interfaces[i].parent == Some(port))
            .collect();
        self.rt.arp.retain(|_, e| !gone.contains(&e.iface));
    }

    // ----- subinterfaces -------------------------------------------------

    /// Number of physical ports (they come before subinterfaces and tunnels).
    pub fn physical_count(&self) -> usize {
        self.interfaces.iter().take_while(|i| !i.is_logical()).count()
    }

    /// Finds or creates subinterface `number` of a physical port.
    pub fn subinterface(&mut self, parent: usize, number: u32) -> usize {
        let name = format!("{}.{number}", self.interfaces[parent].name);
        if let Some(i) = self.interfaces.iter().position(|i| i.name == name) {
            return i;
        }
        let before: Vec<String> = self.interfaces.iter().map(|i| i.name.clone()).collect();
        let mut sub = Interface::new(name.clone(), self.interfaces[parent].mac, true);
        sub.parent = Some(parent);
        self.interfaces.push(sub);
        // Keep subinterfaces sorted by name after the physical ports.
        let first_sub = self.physical_count();
        self.interfaces[first_sub..].sort_by_key(crate::tunnel::logical_sort_key);
        self.renumber(&before);
        self.refresh_subinterfaces();
        self.interfaces.iter().position(|i| i.name == name).unwrap_or(first_sub)
    }

    /// `no interface GigabitEthernet0/0.10`.
    pub fn remove_subinterface(&mut self, index: usize) {
        if !self.interfaces.get(index).is_some_and(|i| i.is_subinterface()) {
            return;
        }
        let before: Vec<String> = self.interfaces.iter().map(|i| i.name.clone()).collect();
        let name = self.interfaces.remove(index).name;
        self.forget_iface_settings(&name);
        self.static_routes.retain(|r| r.target != RouteTarget::Interface(index));
        self.renumber(&before);
    }

    /// Drops per-interface settings kept by name (OSPF cost, NAT role).
    pub fn forget_iface_settings(&mut self, name: &str) {
        self.crypto.bindings.remove(name);
        self.firewall.members.remove(name);
        self.ospf_ifaces.remove(name);
        self.nat.inside.retain(|n| n != name);
        self.nat.outside.retain(|n| n != name);
        self.acl_forget_iface(name);
    }

    /// Re-points static routes and ARP entries after interfaces moved.
    pub(crate) fn renumber(&mut self, before: &[String]) {
        let new_index = |old: usize| before.get(old).and_then(|n| self.interfaces.iter().position(|i| &i.name == n));
        let routes: Vec<StaticRoute> = self
            .static_routes
            .iter()
            .filter_map(|r| match r.target {
                RouteTarget::Interface(i) => new_index(i).map(|n| StaticRoute { target: RouteTarget::Interface(n), ..r.clone() }),
                RouteTarget::NextHop(_) => Some(r.clone()),
            })
            .collect();
        self.static_routes = routes;
        self.rt.arp.clear();
    }

    /// Layer 3 switch engine: keeps the interfaces ordered (routed ports
    /// first, then SVIs by VLAN) and re-points routes after one was added
    /// or removed.
    pub fn sort_engine_interfaces(&mut self) {
        let before: Vec<String> = self.interfaces.iter().map(|i| i.name.clone()).collect();
        self.interfaces.sort_by_key(|i| (i.dot1q, i.name.clone()));
        self.renumber(&before);
    }

    /// A subinterface is up when its port is up, it is not shut down and it
    /// has a VLAN (`encapsulation dot1Q`). Called after link changes.
    pub fn refresh_subinterfaces(&mut self) {
        for i in self.physical_count()..self.interfaces.len() {
            if self.interfaces[i].is_tunnel() {
                continue;
            }
            let parent = self.interfaces[i].parent.unwrap_or(0);
            let up = self.interfaces[parent].oper_up && self.interfaces[i].admin_up && self.interfaces[i].dot1q.is_some();
            if !up && self.interfaces[i].oper_up {
                self.rt.arp.retain(|_, e| e.iface != i);
            }
            self.interfaces[i].oper_up = up;
        }
    }

    /// Turns `Send` actions on subinterfaces into tagged frames on their
    /// physical port.
    pub fn to_wire(&self, actions: Vec<Action>) -> Vec<Action> {
        actions
            .into_iter()
            .map(|a| match a {
                Action::Send { iface, mut frame } => match &self.interfaces[iface] {
                    sub @ Interface { parent: Some(port), .. } => {
                        frame.vlan = sub.dot1q;
                        Action::Send { iface: *port, frame }
                    }
                    _ => Action::Send { iface, frame },
                },
                // A drop on a subinterface is shown on the cable of its port.
                Action::Dropped { iface, frame, reason } => {
                    let port = self.interfaces[iface].parent.unwrap_or(iface);
                    Action::Dropped { iface: port, frame, reason }
                }
                other => other,
            })
            .collect()
    }

    // ----- routing -------------------------------------------------------

    pub fn routing_table(&self) -> Vec<Route> {
        let mut routes = Vec::new();
        for (i, ifc) in self.interfaces.iter().enumerate() {
            let (true, Some(a)) = (ifc.oper_up, ifc.addr) else { continue };
            routes.push(Route::simple(RouteSource::Connected, a.network(), a.mask, Some(i), None));
            if a.prefix_len() < 32 {
                routes.push(Route::simple(RouteSource::Local, a.ip, addr::prefix_to_mask(32), Some(i), None));
            }
        }

        for sr in &self.static_routes {
            // Like IOS, a static route is only installed when it is usable.
            let route = match sr.target {
                RouteTarget::Interface(i) => self.interfaces[i]
                    .oper_up
                    .then(|| Route::simple(RouteSource::Static, sr.network, sr.mask, Some(i), None)),
                RouteTarget::NextHop(nh) => self
                    .connected_iface_for(nh)
                    .map(|_| Route::simple(RouteSource::Static, sr.network, sr.mask, None, Some(nh))),
            };
            routes.extend(route);
        }

        let index = |name: &str| self.interfaces.iter().position(|i| i.name == name && i.oper_up);
        for r in &self.rt.ospf.routes {
            let Some(i) = index(&r.iface) else { continue };
            routes.push(Route {
                source: RouteSource::Ospf,
                network: r.network,
                mask: r.mask,
                iface: Some(i),
                next_hop: Some(r.next_hop),
                metric: r.cost,
                since: Some(r.since),
                inter_area: r.inter_area,
            });
        }
        for ((network, mask), r) in &self.rt.rip.routes {
            if r.metric >= crate::rip::INFINITY {
                continue;
            }
            let Some(i) = index(&r.iface) else { continue };
            routes.push(Route {
                source: RouteSource::Rip,
                network: *network,
                mask: *mask,
                iface: Some(i),
                next_hop: Some(r.next_hop),
                metric: r.metric as u32,
                since: Some(r.updated_at),
                inter_area: false,
            });
        }

        // For the same prefix only the lowest administrative distance stays.
        let best: BTreeMap<(Ipv4Addr, Ipv4Addr), u8> = routes.iter().fold(BTreeMap::new(), |mut m, r| {
            let e = m.entry((r.network, r.mask)).or_insert(u8::MAX);
            *e = (*e).min(r.source.distance());
            m
        });
        routes.retain(|r| best.get(&(r.network, r.mask)) == Some(&r.source.distance()));
        routes
    }

    fn connected_iface_for(&self, ip: Ipv4Addr) -> Option<usize> {
        self.interfaces
            .iter()
            .position(|i| i.oper_up && i.addr.is_some_and(|a| a.contains(ip)))
    }

    /// Longest-prefix match.
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<Route> {
        self.lookup_in(dst, false)
    }

    /// Longest-prefix match; `underlay` leaves out routes through tunnels
    /// (used for the outer packets of a tunnel).
    fn lookup_in(&self, dst: Ipv4Addr, underlay: bool) -> Option<Route> {
        self.routing_table()
            .into_iter()
            .filter(|r| addr::network(dst, r.mask) == r.network)
            .filter(|r| !underlay || r.iface.is_none_or(|i| !self.interfaces[i].is_tunnel()))
            .max_by_key(|r| {
                // Local (/32) beats connected; after that lower distance wins.
                let local = r.source == RouteSource::Local;
                (addr::mask_to_prefix(r.mask).unwrap_or(0), local, std::cmp::Reverse(r.source.distance()))
            })
    }

    /// Resolves a destination to (outgoing interface, IP to ARP for).
    pub fn resolve_next_hop(&self, dst: Ipv4Addr) -> Option<(usize, Ipv4Addr)> {
        self.resolve_in(dst, false)
    }

    /// Like [`Router::resolve_next_hop`], but never through a tunnel.
    pub fn resolve_underlay(&self, dst: Ipv4Addr) -> Option<(usize, Ipv4Addr)> {
        self.resolve_in(dst, true)
    }

    fn resolve_in(&self, dst: Ipv4Addr, underlay: bool) -> Option<(usize, Ipv4Addr)> {
        let mut target = dst;
        // Recursive static routes are followed a few levels deep at most.
        for _ in 0..8 {
            let route = self.lookup_in(target, underlay)?;
            match (route.source, route.iface, route.next_hop) {
                (RouteSource::Connected | RouteSource::Local, Some(i), _) => return Some((i, target)),
                (RouteSource::Static, Some(i), None) => return Some((i, target)),
                (RouteSource::Static, _, Some(nh)) => target = nh,
                (RouteSource::Rip | RouteSource::Ospf, Some(i), Some(nh)) => return Some((i, nh)),
                _ => return None,
            }
        }
        None
    }

    // ----- receiving -----------------------------------------------------

    pub fn receive(&mut self, port: usize, frame: Frame, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        // A tagged frame belongs to the subinterface of its VLAN.
        let iface = match frame.vlan {
            None => Some(port),
            Some(vlan) => self.interfaces.iter().position(|i| i.parent == Some(port) && i.dot1q == Some(vlan)),
        };
        let Some(iface) = iface else { return actions };
        let ifc = &self.interfaces[iface];
        // IPv4 multicast (HSRP, OSPF, RIP) is sorted out by address below.
        let multicast = frame.dst.0[..3] == [0x01, 0x00, 0x5e];
        if !ifc.oper_up || (frame.dst != ifc.mac && !frame.dst.is_broadcast() && !multicast && !self.hsrp_accepts(iface, frame.dst)) {
            return actions;
        }
        match frame.payload {
            FramePayload::Arp(arp) => self.handle_arp(iface, arp, now, &mut actions),
            FramePayload::Ipv4(pkt) => self.handle_ipv4(iface, frame.src, pkt, now, &mut actions),
            FramePayload::Bpdu(_) | FramePayload::Lacp(_) => {}
        }
        actions
    }

    fn handle_arp(&mut self, iface: usize, arp: ArpPacket, now: u64, actions: &mut Vec<Action>) {
        let Some(own) = self.interfaces[iface].addr else { return };
        if !own.contains(arp.sender_ip) {
            return;
        }
        // An active HSRP router also answers for the virtual IP, with the virtual MAC.
        let virtual_mac = self.hsrp_arp_mac(iface, arp.target_ip);
        // NAT: the router also owns its global addresses on the outside.
        let for_us = arp.target_ip == own.ip || virtual_mac.is_some() || self.nat_owns_global(iface, arp.target_ip)
            || self.asa_owns_mapped(iface, arp.target_ip);
        // RFC 826: refresh an existing entry, or learn when the request is for us.
        if for_us || self.rt.arp.contains_key(&arp.sender_ip) {
            self.rt.arp.insert(
                arp.sender_ip,
                ArpEntry { mac: arp.sender_mac, iface, learned_at_ms: now },
            );
            if self.asa.is_some() {
                self.asa_arp_resolved(arp.sender_ip, actions);
            }
        }
        if for_us && arp.op == ArpOp::Request {
            let mac = virtual_mac.unwrap_or(self.interfaces[iface].mac);
            actions.push(Action::Send {
                iface,
                frame: Frame::new(
                    mac,
                    arp.sender_mac,
                    FramePayload::Arp(ArpPacket {
                        op: ArpOp::Reply,
                        sender_mac: mac,
                        sender_ip: arp.target_ip,
                        target_mac: arp.sender_mac,
                        target_ip: arp.sender_ip,
                    }),
                ),
            });
        }
    }

    pub(crate) fn handle_ipv4(&mut self, iface: usize, src_mac: MacAddr, mut pkt: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        if pkt.dst.is_multicast() {
            match &pkt.payload {
                IpPayload::Udp(UdpDatagram { dst_port: HSRP_PORT, data: UdpData::Hsrp(msg), .. }) if pkt.dst == ALL_ROUTERS_IP => {
                    self.hsrp_receive(iface, pkt.src, msg, now, actions)
                }
                IpPayload::Ospf(msg) if pkt.dst == ALL_SPF_ROUTERS_IP || pkt.dst == crate::ospf::ALL_DR_ROUTERS_IP => {
                    self.ospf_receive(iface, pkt.src, src_mac, msg, now, actions)
                }
                IpPayload::Udp(UdpDatagram { dst_port: RIP_PORT, data: UdpData::Rip(msg), .. }) if pkt.dst == ALL_RIP_ROUTERS_IP => {
                    self.rip_receive(iface, pkt.src, msg, now, actions)
                }
                _ => {}
            }
            return;
        }
        if self.asa.is_some() {
            return self.asa_handle_ipv4(iface, src_mac, pkt, now, actions);
        }
        if let Some(reason) = self.acl_denies(iface, AclDir::In, &pkt) {
            self.drop_denied(iface, src_mac, &pkt, reason, actions);
            return;
        }
        // NAT: a packet from outside is translated before it is routed.
        if self.nat_is_outside(iface) {
            self.nat_inbound(&mut pkt, now);
        }
        if self.owns_ip(pkt.dst) || pkt.dst == Ipv4Addr::BROADCAST {
            // Zone-based firewall: traffic to the router itself ("self" zone).
            if pkt.dst != Ipv4Addr::BROADCAST {
                if let Err(reason) = self.firewall_check(iface, None, &pkt, now) {
                    self.drop_silently(iface, src_mac, &pkt, reason, actions);
                    return;
                }
            }
            self.deliver_local(iface, src_mac, pkt, now, actions);
            return;
        }
        // Not for us: forward it (a layer 3 switch only with `ip routing`).
        if !self.ip_routing {
            return;
        }
        if pkt.ttl <= 1 {
            self.send_icmp_error(&pkt, IcmpType::TimeExceeded, actions);
            return;
        }
        let mut forwarded = pkt.clone();
        forwarded.ttl -= 1;
        // Zone-based firewall, on the addresses as the inside sees them
        // (outside traffic was translated back by NAT above).
        let out = self.resolve_next_hop(forwarded.dst).map(|(i, _)| i);
        if let Some(out) = out {
            if let Err(reason) = self.firewall_check(iface, Some(out), &pkt, now) {
                self.drop_silently(iface, src_mac, &pkt, reason, actions);
                return;
            }
        }
        // NAT: inside -> outside is translated after routing.
        if self.nat_is_inside(iface) {
            let out = self.resolve_next_hop(forwarded.dst).map(|(i, _)| i);
            if out.is_some_and(|o| self.nat_is_outside(o)) && !self.nat_outbound(&mut forwarded, now) {
                return;
            }
        }
        // Outbound lists see the packet as it leaves (after NAT).
        if let Some((out, _)) = self.resolve_next_hop(forwarded.dst) {
            if let Some(reason) = self.acl_denies(out, AclDir::Out, &forwarded) {
                self.drop_denied(out, src_mac, &pkt, reason, actions);
                return;
            }
        }
        if let SendOutcome::NoRoute = self.send_ip(forwarded, actions) {
            self.send_icmp_error(&pkt, IcmpType::DestinationUnreachable, actions);
        }
    }

    /// An access list denied `pkt`: report the drop and, for a ping, tell
    /// the sender it is unreachable (IOS: administratively prohibited).
    fn drop_denied(&mut self, iface: usize, src_mac: MacAddr, pkt: &Ipv4Packet, reason: String, actions: &mut Vec<Action>) {
        let frame = Frame::new(src_mac, self.interfaces[iface].mac, FramePayload::Ipv4(pkt.clone()));
        actions.push(Action::Dropped { iface, frame, reason });
        self.send_icmp_error(pkt, IcmpType::DestinationUnreachable, actions);
    }

    /// A packet dropped without telling the sender (the firewall does this).
    fn drop_silently(&mut self, iface: usize, src_mac: MacAddr, pkt: &Ipv4Packet, reason: String, actions: &mut Vec<Action>) {
        let frame = Frame::new(src_mac, self.interfaces[iface].mac, FramePayload::Ipv4(pkt.clone()));
        actions.push(Action::Dropped { iface, frame, reason });
    }

    pub(crate) fn deliver_local(&mut self, iface: usize, src_mac: MacAddr, pkt: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        // Telnet, SSH and SNMP are answered by the management plane.
        let mgmt = matches!(
            &pkt.payload,
            IpPayload::Tcp(TcpSegment { dst_port: TELNET_PORT | SSH_PORT, .. }) | IpPayload::Udp(UdpDatagram { dst_port: SNMP_PORT, .. })
        );
        if mgmt {
            actions.push(Action::Mgmt { iface, pkt });
            return;
        }
        match pkt.payload {
            IpPayload::Udp(UdpDatagram { dst_port: RIP_PORT, data: UdpData::Rip(msg), .. }) => {
                self.rip_receive(iface, pkt.src, &msg, now, actions)
            }
            IpPayload::Ospf(msg) => self.ospf_receive(iface, pkt.src, src_mac, &msg, now, actions),
            IpPayload::Udp(UdpDatagram { dst_port: DHCP_SERVER_PORT, data: UdpData::Dhcp(msg), .. }) => {
                self.serve_dhcp(iface, &msg, actions)
            }
            IpPayload::Udp(UdpDatagram { dst_port: NTP_PORT, data: UdpData::Ntp(msg), .. }) => {
                self.ntp_response(pkt.src, &msg, now)
            }
            IpPayload::Udp(UdpDatagram { dst_port: ISAKMP_PORT, data: UdpData::Isakmp(msg), .. }) => {
                self.isakmp_receive(iface, pkt.src, pkt.dst, msg, now, actions)
            }
            IpPayload::Gre(inner) => self.gre_receive(pkt.src, pkt.dst, *inner, now, actions),
            IpPayload::Esp(esp) => self.esp_receive(iface, src_mac, pkt.src, esp, now, actions),
            IpPayload::Udp(_) | IpPayload::Tcp(_) => {}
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
        let IpPayload::Icmp(echo) = &original.payload else { return };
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
    pub(crate) fn send_ip(&mut self, pkt: Ipv4Packet, actions: &mut Vec<Action>) -> SendOutcome {
        let Some((iface, next_hop)) = self.resolve_next_hop(pkt.dst) else {
            return SendOutcome::NoRoute;
        };
        self.send_ip_via(iface, next_hop, pkt, actions)
    }

    /// Sends a routed packet out of `iface` towards `next_hop`: through a
    /// tunnel, through IPsec when a crypto map wants it protected, or
    /// straight onto the wire (resolving the next hop with ARP).
    pub(crate) fn send_ip_via(&mut self, iface: usize, next_hop: Ipv4Addr, pkt: Ipv4Packet, actions: &mut Vec<Action>) -> SendOutcome {
        if self.interfaces[iface].is_tunnel() {
            return self.tunnel_send(iface, pkt, actions);
        }
        let pkt = match self.crypto_outbound(iface, pkt, actions) {
            crate::crypto::Outbound::Clear(pkt) => pkt,
            crate::crypto::Outbound::Protected(esp) => return self.send_ip(esp, actions),
            crate::crypto::Outbound::Held => return SendOutcome::Dropped,
        };
        let ifc = &self.interfaces[iface];
        if let Some(entry) = self.rt.arp.get(&next_hop) {
            actions.push(Action::Send { iface, frame: Frame::new(ifc.mac, entry.mac, FramePayload::Ipv4(pkt)) });
            return SendOutcome::Sent;
        }
        let Some(own) = ifc.addr else { return SendOutcome::NoRoute };
        // Like IOS, the packet that triggers ARP resolution is dropped; that
        // is why the first ping to a new neighbour prints `.!!!!`.
        actions.push(Action::Send {
            iface,
            frame: Frame::new(
                ifc.mac,
                MacAddr::BROADCAST,
                FramePayload::Arp(ArpPacket {
                    op: ArpOp::Request,
                    sender_mac: ifc.mac,
                    sender_ip: own.ip,
                    target_mac: MacAddr::ZERO,
                    target_ip: next_hop,
                }),
            ),
        });
        SendOutcome::ArpPending
    }

    // ----- DHCP server ---------------------------------------------------

    /// Answers a DHCP client on the interface it was heard on. Replies are
    /// broadcast because the client has no address yet.
    fn serve_dhcp(&mut self, iface: usize, msg: &DhcpMessage, actions: &mut Vec<Action>) {
        let Some(own) = self.interfaces[iface].addr else { return };
        let owned: Vec<Ipv4Addr> = self.interfaces.iter().filter_map(|i| i.addr.map(|a| a.ip)).collect();
        let Some(reply) = self.dhcp.answer(msg, own, &|ip| owned.contains(&ip)) else { return };
        let packet = Ipv4Packet {
            src: own.ip,
            dst: Ipv4Addr::BROADCAST,
            ttl: DEFAULT_TTL,
            payload: IpPayload::Udp(UdpDatagram {
                src_port: DHCP_SERVER_PORT,
                dst_port: DHCP_CLIENT_PORT,
                data: UdpData::Dhcp(reply),
            }),
        };
        let mac = self.interfaces[iface].mac;
        actions.push(Action::Send { iface, frame: Frame::new(mac, MacAddr::BROADCAST, FramePayload::Ipv4(packet)) });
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
            Timer::HsrpTick => self.hsrp_tick(now, &mut actions),
            Timer::NtpPoll { generation } => self.ntp_poll(generation, now, &mut actions),
            Timer::RoutingTick => {
                actions.push(Action::Schedule { delay_ms: ROUTING_TICK_MS, timer: Timer::RoutingTick });
                self.ospf_tick(now, &mut actions);
                self.rip_tick(now, &mut actions);
                self.nat_tick(now, &mut actions);
                // A tunnel follows its underlay route (which OSPF may have changed).
                if self.refresh_tunnels(&mut actions) {
                    actions.push(Action::ConfigChanged);
                }
                self.crypto_tick(now, &mut actions);
                self.firewall_tick(now);
                self.asa_tick(now);
            }
            _ => {}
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

    /// Ctrl+C (Ctrl+Shift+6 on real IOS): stop and print the summary.
    pub fn abort_ping(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.rt.ping.is_some() {
            self.finish_ping(&mut actions);
        }
        actions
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

pub fn boot_banner() -> String {
    format!(
        "Topolio {ROUTER_MODEL} router (simulated)\n\
         IOS-style command line: interfaces, static routes, ARP, ICMP\n\n\
         {ROUTER_PORT_COUNT} Gigabit Ethernet interfaces\n\n\n\
         Press RETURN to get started!\n\n"
    )
}
