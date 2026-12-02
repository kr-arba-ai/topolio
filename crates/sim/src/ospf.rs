//! OSPF version 2: link state routing inside one autonomous system, with
//! areas.
//!
//! What the simulation does, step by step, as a real router would:
//!
//! 1. `network ... area N` turns OSPF on for the interfaces it covers.
//!    Every 10 s they send a Hello to 224.0.0.5 listing the neighbors
//!    heard there (a new neighbor is answered at once so labs converge
//!    quickly). Hellos must agree on the area and the subnet mask.
//! 2. A neighbor that lists us is 2-WAY. On a broadcast segment the
//!    routers elect a DR and BDR (priority, then router ID); a router only
//!    becomes adjacent (FULL) with the DR and BDR, others stay 2WAY/DROTHER.
//!    The election here is deterministic (no wait timer, no stickiness),
//!    which keeps labs predictable.
//! 3. Adjacent routers swap Database Descriptions (LSA headers), request
//!    what they miss (LS Request), receive it (LS Update), acknowledge it
//!    (LS Ack) and are FULL.
//! 4. Every router describes itself in a Router LSA per area: one link per
//!    neighbor (point-to-point style, also on LANs, so no Network LSAs are
//!    needed) and one stub link per network. LSAs are flooded within their
//!    area only.
//! 5. SPF (Dijkstra) per area gives intra-area routes (`O`). An area
//!    border router (interfaces in two or more areas) advertises each
//!    area's networks into the other areas as Summary LSAs (type 3); routers
//!    add the cost to the ABR and install them as inter-area routes
//!    (`O IA`). An ABR only uses summaries heard in the backbone (area 0),
//!    so traffic between non-backbone areas crosses area 0.
//!
//! Not modelled: virtual links, stub/NSSA areas, external routes
//! (redistribution), authentication, LSA aging and retransmission lists.

use crate::addr::{self, MacAddr};
use crate::device::Action;
use crate::events::Layer;
use crate::packet::*;
use crate::router::{hms, Router};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt::Write;
use std::net::Ipv4Addr;

pub const HELLO_MS: u64 = 10_000;
pub const DEAD_MS: u64 = 40_000;
pub const DEFAULT_COST: u32 = 1;
pub const DEFAULT_PRIORITY: u8 = 1;
/// Administrative distance of OSPF routes.
pub const DISTANCE: u8 = 110;
/// "Unreachable" metric of a summary LSA; used to withdraw one.
pub const LS_INFINITY: u32 = 0xFF_FFFF;
const FIRST_SEQ: u32 = 0x8000_0001;
/// A stuck database exchange is retried after this long.
const RETRANSMIT_MS: u64 = 5000;
/// "All designated routers": accepted like 224.0.0.5.
pub const ALL_DR_ROUTERS_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);

// ----- configuration -----------------------------------------------------

/// `router ospf <process>` and its sub-commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfConfig {
    pub process: u16,
    #[serde(default)]
    pub router_id: Option<Ipv4Addr>,
    #[serde(default)]
    pub networks: Vec<OspfNetwork>,
    /// `passive-interface`: the network is advertised, no hellos are sent.
    #[serde(default)]
    pub passive: Vec<String>,
}

/// `network <address> <wildcard> area <id>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfNetwork {
    pub network: Ipv4Addr,
    pub wildcard: Ipv4Addr,
    pub area: u32,
}

impl OspfNetwork {
    pub fn covers(&self, ip: Ipv4Addr) -> bool {
        let care = !u32::from(self.wildcard);
        u32::from(ip) & care == u32::from(self.network) & care
    }
}

impl OspfConfig {
    pub fn new(process: u16) -> Self {
        OspfConfig { process, router_id: None, networks: Vec::new(), passive: Vec::new() }
    }

    /// Area of an interface address: the first `network` statement that
    /// covers it (IOS checks them in order too).
    pub fn area_for(&self, ip: Ipv4Addr) -> Option<u32> {
        self.networks.iter().find(|n| n.covers(ip)).map(|n| n.area)
    }
}

/// `ip ospf cost` / `ip ospf priority` of an interface (by name).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OspfIfaceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
}

impl OspfIfaceConfig {
    pub fn is_default(&self) -> bool {
        *self == OspfIfaceConfig::default()
    }
}

// ----- packets -----------------------------------------------------------

#[derive(Clone, Debug)]
pub struct OspfPacket {
    pub router_id: Ipv4Addr,
    pub area: u32,
    pub body: OspfBody,
}

#[derive(Clone, Debug)]
pub enum OspfBody {
    Hello(OspfHello),
    /// Database Description: headers of every LSA the sender has.
    DbDescription(Vec<LsaHeader>),
    LsRequest(Vec<LsaKey>),
    LsUpdate(Vec<Lsa>),
    LsAck(Vec<LsaHeader>),
}

#[derive(Clone, Debug)]
pub struct OspfHello {
    pub mask: Ipv4Addr,
    pub priority: u8,
    /// Interface addresses of the DR and BDR the sender sees (0.0.0.0: none).
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    /// Router IDs heard on this segment.
    pub neighbors: Vec<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LsaType {
    /// Type 1: a router and its links, flooded in its area.
    Router,
    /// Type 3: a network of another area, sent by an area border router.
    Summary,
}

impl LsaType {
    fn number(self) -> u8 {
        match self {
            LsaType::Router => 1,
            LsaType::Summary => 3,
        }
    }
}

/// What identifies an LSA (its newest copy replaces older ones).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LsaKey {
    pub kind: LsaType,
    /// Router LSA: the router ID. Summary LSA: the network.
    pub link_id: Ipv4Addr,
    pub adv_router: Ipv4Addr,
}

#[derive(Clone, Copy, Debug)]
pub struct LsaHeader {
    pub key: LsaKey,
    pub seq: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LsaBody {
    Router { abr: bool, links: Vec<LsaLink> },
    Summary { mask: Ipv4Addr, metric: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LsaLink {
    /// A neighbor router, reached from our address `local_ip`.
    Router { neighbor: Ipv4Addr, local_ip: Ipv4Addr, cost: u32 },
    /// A network the router is on.
    Stub { network: Ipv4Addr, mask: Ipv4Addr, cost: u32 },
}

#[derive(Clone, Debug)]
pub struct Lsa {
    pub key: LsaKey,
    pub seq: u32,
    /// Simulated time it was originated (shown as its age).
    pub originated_at: u64,
    pub body: LsaBody,
}

impl Lsa {
    fn header(&self) -> LsaHeader {
        LsaHeader { key: self.key, seq: self.seq }
    }

    fn withdrawn(&self) -> bool {
        matches!(self.body, LsaBody::Summary { metric, .. } if metric >= LS_INFINITY)
    }

    /// A stand-in for the Fletcher checksum, stable for the same content.
    fn checksum(&self) -> u16 {
        let text = format!("{:?}{}{:?}", self.key, self.seq, self.body);
        text.bytes().fold(0u16, |acc, b| acc.rotate_left(3) ^ b as u16)
    }

    fn describe(&self) -> String {
        match &self.body {
            LsaBody::Router { links, .. } => format!("Router {} seq 0x{:08X} ({} links)", self.key.adv_router, self.seq, links.len()),
            LsaBody::Summary { mask, metric } if *metric >= LS_INFINITY => {
                format!("Summary {}/{} withdrawn by {}", self.key.link_id, addr::mask_to_prefix(*mask).unwrap_or(0), self.key.adv_router)
            }
            LsaBody::Summary { mask, metric } => format!(
                "Summary {}/{} metric {} from {}",
                self.key.link_id,
                addr::mask_to_prefix(*mask).unwrap_or(0),
                metric,
                self.key.adv_router
            ),
        }
    }
}

impl OspfBody {
    fn name(&self) -> &'static str {
        match self {
            OspfBody::Hello(_) => "Hello",
            OspfBody::DbDescription(_) => "DB Description",
            OspfBody::LsRequest(_) => "LS Request",
            OspfBody::LsUpdate(_) => "LS Update",
            OspfBody::LsAck(_) => "LS Acknowledge",
        }
    }

    fn number(&self) -> u8 {
        match self {
            OspfBody::Hello(_) => 1,
            OspfBody::DbDescription(_) => 2,
            OspfBody::LsRequest(_) => 3,
            OspfBody::LsUpdate(_) => 4,
            OspfBody::LsAck(_) => 5,
        }
    }
}

impl OspfPacket {
    pub fn summary(&self, src: Ipv4Addr, dst: Ipv4Addr) -> String {
        let what = match &self.body {
            OspfBody::Hello(h) => format!("Hello from {} ({} neighbors seen)", self.router_id, h.neighbors.len()),
            OspfBody::DbDescription(h) => format!("DB Description from {}, {} LSA headers", self.router_id, h.len()),
            OspfBody::LsRequest(k) => format!("LS Request from {}, {} LSAs", self.router_id, k.len()),
            OspfBody::LsUpdate(l) => {
                let first = l.first().map(|l| l.describe()).unwrap_or_default();
                let more = if l.len() > 1 { format!(" +{} more", l.len() - 1) } else { String::new() };
                format!("LS Update: {first}{more}")
            }
            OspfBody::LsAck(h) => format!("LS Ack from {}, {} LSAs", self.router_id, h.len()),
        };
        format!("OSPF area {} {what} ({src} → {dst})", self.area)
    }

    pub fn layers(&self) -> Vec<Layer> {
        let mut layers = vec![Layer::new("OSPF")
            .field("Version", 2)
            .field("Message type", format!("{} ({})", self.body.name(), self.body.number()))
            .field("Router ID", self.router_id)
            .field("Area ID", area_label(self.area))];
        let header = |h: &LsaHeader| {
            format!("type {} {} adv {} seq 0x{:08X}", h.key.kind.number(), h.key.link_id, h.key.adv_router, h.seq)
        };
        match &self.body {
            OspfBody::Hello(h) => {
                let neighbors: Vec<String> = h.neighbors.iter().map(|n| n.to_string()).collect();
                layers.push(
                    Layer::new("OSPF Hello")
                        .field("Network mask", h.mask)
                        .field("Hello interval", format!("{} s", HELLO_MS / 1000))
                        .field("Router dead interval", format!("{} s", DEAD_MS / 1000))
                        .field("Router priority", h.priority)
                        .field("Designated router", h.dr)
                        .field("Backup designated router", h.bdr)
                        .field("Active neighbors", if neighbors.is_empty() { "-".into() } else { neighbors.join(", ") }),
                );
            }
            OspfBody::DbDescription(headers) | OspfBody::LsAck(headers) => {
                let mut l = Layer::new(self.body.name());
                for (i, h) in headers.iter().enumerate() {
                    l = l.field(&format!("LSA {}", i + 1), header(h));
                }
                layers.push(l);
            }
            OspfBody::LsRequest(keys) => {
                let mut l = Layer::new("LS Request");
                for (i, k) in keys.iter().enumerate() {
                    l = l.field(&format!("LSA {}", i + 1), format!("type {} {} adv {}", k.kind.number(), k.link_id, k.adv_router));
                }
                layers.push(l);
            }
            OspfBody::LsUpdate(lsas) => {
                for lsa in lsas {
                    let mut l = Layer::new(match lsa.key.kind {
                        LsaType::Router => "Router LSA (type 1)",
                        LsaType::Summary => "Summary LSA (type 3)",
                    })
                    .field("Link state ID", lsa.key.link_id)
                    .field("Advertising router", lsa.key.adv_router)
                    .field("Sequence", format!("0x{:08X}", lsa.seq));
                    match &lsa.body {
                        LsaBody::Router { abr, links } => {
                            if *abr {
                                l = l.field("Flags", "B (area border router)");
                            }
                            for link in links {
                                let text = match link {
                                    LsaLink::Router { neighbor, local_ip, cost } => {
                                        format!("neighbor {neighbor} via {local_ip}, cost {cost}")
                                    }
                                    LsaLink::Stub { network, mask, cost } => {
                                        format!("stub {network}/{}, cost {cost}", addr::mask_to_prefix(*mask).unwrap_or(0))
                                    }
                                };
                                l = l.field("Link", text);
                            }
                        }
                        LsaBody::Summary { mask, metric } => {
                            l = l.field("Network mask", mask).field(
                                "Metric",
                                if *metric >= LS_INFINITY { "16777215 (unreachable)".to_string() } else { metric.to_string() },
                            );
                        }
                    }
                    layers.push(l);
                }
            }
        }
        layers
    }
}

pub fn area_label(area: u32) -> String {
    area.to_string()
}

// ----- running state -----------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NeighborState {
    Init,
    TwoWay,
    Exchange,
    Loading,
    Full,
}

impl NeighborState {
    pub fn label(self) -> &'static str {
        match self {
            NeighborState::Init => "INIT",
            NeighborState::TwoWay => "2WAY",
            NeighborState::Exchange => "EXCHANGE",
            NeighborState::Loading => "LOADING",
            NeighborState::Full => "FULL",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OspfNeighbor {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub priority: u8,
    pub state: NeighborState,
    pub heard_at: u64,
    /// When `state` last changed (for retrying a stuck exchange).
    pub since: u64,
    pub got_dbd: bool,
    pub requested: BTreeSet<LsaKey>,
}

/// An interface OSPF runs on.
#[derive(Clone, Debug)]
pub struct OspfIface {
    pub area: u32,
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub cost: u32,
    pub last_hello: u64,
    /// Interface addresses of the DR and BDR (0.0.0.0: none).
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
}

/// A route SPF found.
#[derive(Clone, Debug, PartialEq)]
pub struct OspfRoute {
    pub network: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub cost: u32,
    pub inter_area: bool,
    /// Area it was learned in.
    pub area: u32,
    pub iface: String,
    pub next_hop: Ipv4Addr,
    pub since: u64,
}

#[derive(Debug, Default)]
pub struct OspfRuntime {
    pub router_id: Option<Ipv4Addr>,
    pub ifaces: BTreeMap<String, OspfIface>,
    /// By (interface name, neighbor router ID).
    pub neighbors: BTreeMap<(String, Ipv4Addr), OspfNeighbor>,
    /// Link state database: (area, LSA) -> newest copy.
    pub lsdb: BTreeMap<(u32, LsaKey), Lsa>,
    pub routes: Vec<OspfRoute>,
    pub spf_runs: u32,
    /// Own LSAs a neighbor had a newer copy of: re-originate them.
    force: BTreeSet<(u32, LsaKey)>,
}

impl OspfRuntime {
    fn is_empty(&self) -> bool {
        self.router_id.is_none() && self.lsdb.is_empty()
    }

    fn adjacency_required(&self, iface: &str, neighbor_ip: Ipv4Addr) -> bool {
        let Some(oi) = self.ifaces.get(iface) else { return false };
        let key = |ip: Ipv4Addr| ip != Ipv4Addr::UNSPECIFIED && (ip == oi.dr || ip == oi.bdr);
        key(oi.ip) || key(neighbor_ip)
    }

    fn headers(&self, area: u32) -> Vec<LsaHeader> {
        self.lsdb.iter().filter(|((a, _), _)| *a == area).map(|(_, l)| l.header()).collect()
    }
}

impl Router {
    pub fn ospf_iface_cost(&self, name: &str) -> u32 {
        let default = if self.interfaces.iter().any(|i| i.name == name && i.is_tunnel()) {
            crate::tunnel::TUNNEL_OSPF_COST
        } else {
            DEFAULT_COST
        };
        self.ospf_ifaces.get(name).and_then(|c| c.cost).unwrap_or(default)
    }

    fn ospf_priority(&self, name: &str) -> u8 {
        self.ospf_ifaces.get(name).and_then(|c| c.priority).unwrap_or(DEFAULT_PRIORITY)
    }

    fn ospf_passive(&self, name: &str) -> bool {
        self.ospf.as_ref().is_some_and(|c| c.passive.iter().any(|p| p == name))
    }

    fn ospf_log(&self, actions: &mut Vec<Action>, rid: Ipv4Addr, iface: &str, from: &str, to: &str, why: &str) {
        let process = self.ospf.as_ref().map(|c| c.process).unwrap_or(1);
        actions.push(Action::Console(format!(
            "\n%OSPF-5-ADJCHG: Process {process}, Nbr {rid} on {iface} from {from} to {to}, {why}\n"
        )));
    }

    /// Re-reads the configuration and interface states: starts or stops
    /// OSPF on interfaces, then updates neighbors, LSAs and routes.
    /// Called after every configuration or link change and every second.
    pub fn ospf_check(&mut self, now: u64, actions: &mut Vec<Action>) {
        let Some(cfg) = self.ospf.clone() else {
            if !self.rt.ospf.is_empty() {
                self.rt.ospf = OspfRuntime::default();
            }
            return;
        };
        let highest = self.interfaces.iter().filter(|i| i.oper_up).filter_map(|i| i.addr.map(|a| a.ip)).max();
        let Some(rid) = cfg.router_id.or(self.rt.ospf.router_id).or(highest) else { return };
        if self.rt.ospf.router_id != Some(rid) {
            // A new router ID starts the process over.
            self.rt.ospf = OspfRuntime { router_id: Some(rid), ..Default::default() };
        }

        let mut wanted: BTreeMap<String, (u32, Ipv4Addr, Ipv4Addr)> = BTreeMap::new();
        for ifc in self.interfaces.iter().filter(|i| i.oper_up) {
            let Some(a) = ifc.addr else { continue };
            if let Some(area) = cfg.area_for(a.ip) {
                wanted.insert(ifc.name.clone(), (area, a.ip, a.mask));
            }
        }
        let gone: Vec<String> = self
            .rt
            .ospf
            .ifaces
            .iter()
            .filter(|(name, oi)| wanted.get(*name) != Some(&(oi.area, oi.ip, oi.mask)))
            .map(|(name, _)| name.clone())
            .collect();
        for name in gone {
            self.rt.ospf.ifaces.remove(&name);
            self.drop_neighbors(actions, |n, _| *n == name, "Interface down or detached");
        }
        let passive = cfg.passive.clone();
        self.drop_neighbors(actions, |n, _| passive.contains(n), "Interface down or detached");
        for (name, (area, ip, mask)) in wanted {
            let cost = self.ospf_iface_cost(&name);
            if let Some(oi) = self.rt.ospf.ifaces.get_mut(&name) {
                oi.cost = cost;
                continue;
            }
            self.rt.ospf.ifaces.insert(
                name.clone(),
                OspfIface { area, ip, mask, cost, last_hello: now, dr: Ipv4Addr::UNSPECIFIED, bdr: Ipv4Addr::UNSPECIFIED },
            );
            self.ospf_send_hello(&name, actions);
        }
        self.ospf_refresh(now, actions);
    }

    fn drop_neighbors(&mut self, actions: &mut Vec<Action>, which: impl Fn(&String, &OspfNeighbor) -> bool, why: &str) {
        let keys: Vec<(String, Ipv4Addr)> =
            self.rt.ospf.neighbors.iter().filter(|((n, _), nb)| which(n, nb)).map(|(k, _)| k.clone()).collect();
        for key in keys {
            if let Some(nb) = self.rt.ospf.neighbors.remove(&key) {
                if nb.state == NeighborState::Full {
                    self.ospf_log(actions, key.1, &key.0, "FULL", "DOWN", &format!("Neighbor Down: {why}"));
                }
            }
        }
    }

    /// Every second: dead neighbors, hellos, retries.
    pub fn ospf_tick(&mut self, now: u64, actions: &mut Vec<Action>) {
        if self.ospf.is_none() {
            return;
        }
        self.drop_neighbors(actions, |_, nb| now.saturating_sub(nb.heard_at) >= DEAD_MS, "Dead timer expired");
        let due: Vec<String> = self
            .rt
            .ospf
            .ifaces
            .iter()
            .filter(|(_, oi)| now.saturating_sub(oi.last_hello) >= HELLO_MS)
            .map(|(n, _)| n.clone())
            .collect();
        for name in due {
            if let Some(oi) = self.rt.ospf.ifaces.get_mut(&name) {
                oi.last_hello = now;
            }
            self.ospf_send_hello(&name, actions);
        }
        // A database exchange that got no answer is tried again.
        let stuck: Vec<(String, Ipv4Addr)> = self
            .rt
            .ospf
            .neighbors
            .iter()
            .filter(|(_, nb)| {
                matches!(nb.state, NeighborState::Exchange | NeighborState::Loading) && now.saturating_sub(nb.since) >= RETRANSMIT_MS
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in stuck {
            let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) else { continue };
            nb.since = now;
            let state = nb.state;
            let wanted: Vec<LsaKey> = nb.requested.iter().copied().collect();
            if state == NeighborState::Exchange {
                self.ospf_send_dbd(&key, actions);
            } else {
                self.ospf_send_to(&key, OspfBody::LsRequest(wanted), actions);
            }
        }
        self.ospf_check(now, actions);
    }

    // ----- sending -------------------------------------------------------

    fn ospf_packet_action(&self, iface: &str, dst: Ipv4Addr, dst_mac: MacAddr, body: OspfBody) -> Option<Action> {
        let index = self.interfaces.iter().position(|i| i.name == iface)?;
        let oi = self.rt.ospf.ifaces.get(iface)?;
        let pkt = Ipv4Packet {
            src: oi.ip,
            dst,
            ttl: 1,
            payload: IpPayload::Ospf(OspfPacket { router_id: self.rt.ospf.router_id?, area: oi.area, body }),
        };
        let mac = self.interfaces[index].mac;
        Some(Action::Send { iface: index, frame: Frame::new(mac, dst_mac, FramePayload::Ipv4(pkt)) })
    }

    fn ospf_multicast(&self, iface: &str, body: OspfBody, actions: &mut Vec<Action>) {
        let mac = MacAddr::ipv4_multicast(ALL_SPF_ROUTERS_IP);
        actions.extend(self.ospf_packet_action(iface, ALL_SPF_ROUTERS_IP, mac, body));
    }

    fn ospf_send_to(&self, key: &(String, Ipv4Addr), body: OspfBody, actions: &mut Vec<Action>) {
        let Some(nb) = self.rt.ospf.neighbors.get(key) else { return };
        actions.extend(self.ospf_packet_action(&key.0, nb.ip, nb.mac, body));
    }

    fn ospf_send_hello(&self, iface: &str, actions: &mut Vec<Action>) {
        if self.ospf_passive(iface) {
            return;
        }
        let Some(oi) = self.rt.ospf.ifaces.get(iface) else { return };
        let neighbors = self.rt.ospf.neighbors.keys().filter(|(n, _)| n == iface).map(|(_, rid)| *rid).collect();
        let hello = OspfHello { mask: oi.mask, priority: self.ospf_priority(iface), dr: oi.dr, bdr: oi.bdr, neighbors };
        self.ospf_multicast(iface, OspfBody::Hello(hello), actions);
    }

    fn ospf_send_dbd(&self, key: &(String, Ipv4Addr), actions: &mut Vec<Action>) {
        let Some(area) = self.rt.ospf.ifaces.get(&key.0).map(|oi| oi.area) else { return };
        self.ospf_send_to(key, OspfBody::DbDescription(self.rt.ospf.headers(area)), actions);
    }

    /// Sends LSAs to every adjacent neighbor of an area, except the one
    /// they came from: one multicast LS Update per interface.
    fn ospf_flood(&self, area: u32, lsas: &[Lsa], except: Option<&(String, Ipv4Addr)>, actions: &mut Vec<Action>) {
        if lsas.is_empty() {
            return;
        }
        for (name, oi) in &self.rt.ospf.ifaces {
            if oi.area != area {
                continue;
            }
            let listeners = self
                .rt
                .ospf
                .neighbors
                .iter()
                .any(|(k, nb)| &k.0 == name && Some(k) != except && nb.state >= NeighborState::Exchange);
            if listeners {
                self.ospf_multicast(name, OspfBody::LsUpdate(lsas.to_vec()), actions);
            }
        }
    }

    // ----- receiving -----------------------------------------------------

    pub fn ospf_receive(&mut self, iface: usize, src: Ipv4Addr, src_mac: MacAddr, pkt: &OspfPacket, now: u64, actions: &mut Vec<Action>) {
        let name = self.interfaces[iface].name.clone();
        let Some(rid) = self.rt.ospf.router_id else { return };
        let Some(oi) = self.rt.ospf.ifaces.get(&name).cloned() else { return };
        if pkt.area != oi.area || pkt.router_id == rid || self.ospf_passive(&name) {
            return;
        }
        let key = (name.clone(), pkt.router_id);
        match &pkt.body {
            OspfBody::Hello(h) => {
                if h.mask != oi.mask {
                    return;
                }
                let new = !self.rt.ospf.neighbors.contains_key(&key);
                let nb = self.rt.ospf.neighbors.entry(key.clone()).or_insert_with(|| OspfNeighbor {
                    ip: src,
                    mac: src_mac,
                    priority: h.priority,
                    state: NeighborState::Init,
                    heard_at: now,
                    since: now,
                    got_dbd: false,
                    requested: BTreeSet::new(),
                });
                nb.ip = src;
                nb.mac = src_mac;
                nb.priority = h.priority;
                nb.heard_at = now;
                let sees_us = h.neighbors.contains(&rid);
                let was = nb.state;
                if sees_us && nb.state == NeighborState::Init {
                    nb.state = NeighborState::TwoWay;
                    nb.since = now;
                } else if !sees_us && nb.state > NeighborState::Init {
                    nb.state = NeighborState::Init;
                    nb.since = now;
                    nb.got_dbd = false;
                    nb.requested.clear();
                    if was == NeighborState::Full {
                        self.ospf_log(actions, pkt.router_id, &name, "FULL", "INIT", "1-Way");
                    }
                }
                if new {
                    // Answer at once so the neighbor sees us without waiting 10 s.
                    self.ospf_send_hello(&name, actions);
                }
                self.ospf_refresh(now, actions);
            }
            OspfBody::DbDescription(headers) => {
                if let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) {
                    if nb.state == NeighborState::Init {
                        nb.state = NeighborState::TwoWay;
                    }
                }
                self.ospf_refresh(now, actions);
                let Some(nb) = self.rt.ospf.neighbors.get(&key) else { return };
                if nb.state < NeighborState::Exchange {
                    return;
                }
                if nb.state == NeighborState::Full {
                    // The neighbor started over; let it sync again.
                    self.ospf_send_dbd(&key, actions);
                }
                let wanted: BTreeSet<LsaKey> = headers
                    .iter()
                    .filter(|h| self.rt.ospf.lsdb.get(&(oi.area, h.key)).is_none_or(|have| have.seq < h.seq))
                    .map(|h| h.key)
                    .collect();
                let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) else { return };
                nb.got_dbd = true;
                nb.since = now;
                if !wanted.is_empty() {
                    nb.requested = wanted.clone();
                    nb.state = NeighborState::Loading;
                    self.ospf_send_to(&key, OspfBody::LsRequest(wanted.into_iter().collect()), actions);
                } else if nb.state != NeighborState::Full {
                    nb.state = NeighborState::Full;
                    self.ospf_log(actions, pkt.router_id, &name, "LOADING", "FULL", "Loading Done");
                }
                self.ospf_refresh(now, actions);
            }
            OspfBody::LsRequest(keys) => {
                if self.rt.ospf.neighbors.get(&key).is_none_or(|nb| nb.state < NeighborState::Exchange) {
                    return;
                }
                let lsas: Vec<Lsa> = keys.iter().filter_map(|k| self.rt.ospf.lsdb.get(&(oi.area, *k)).cloned()).collect();
                if !lsas.is_empty() {
                    self.ospf_send_to(&key, OspfBody::LsUpdate(lsas), actions);
                }
            }
            OspfBody::LsUpdate(lsas) => {
                if self.rt.ospf.neighbors.get(&key).is_none_or(|nb| nb.state < NeighborState::Exchange) {
                    return;
                }
                let mut installed = Vec::new();
                for lsa in lsas {
                    let k = (oi.area, lsa.key);
                    let newer = self.rt.ospf.lsdb.get(&k).is_none_or(|have| lsa.seq > have.seq);
                    if !newer {
                        continue;
                    }
                    self.rt.ospf.lsdb.insert(k, lsa.clone());
                    if lsa.key.adv_router == rid {
                        // An old copy of one of ours (we restarted): outbid it.
                        self.rt.ospf.force.insert(k);
                    } else {
                        installed.push(lsa.clone());
                    }
                }
                let acks = lsas.iter().map(|l| l.header()).collect();
                self.ospf_send_to(&key, OspfBody::LsAck(acks), actions);
                if let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) {
                    for lsa in lsas {
                        nb.requested.remove(&lsa.key);
                    }
                    if nb.state == NeighborState::Loading && nb.requested.is_empty() {
                        nb.state = NeighborState::Full;
                        nb.since = now;
                        self.ospf_log(actions, pkt.router_id, &name, "LOADING", "FULL", "Loading Done");
                    }
                }
                self.ospf_flood(oi.area, &installed, Some(&key), actions);
                self.ospf_refresh(now, actions);
            }
            OspfBody::LsAck(_) => {}
        }
    }

    // ----- election, LSAs, SPF -------------------------------------------

    /// Elects DRs, starts or ends database exchanges, originates our LSAs
    /// and recomputes routes.
    fn ospf_refresh(&mut self, now: u64, actions: &mut Vec<Action>) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let names: Vec<String> = self.rt.ospf.ifaces.keys().cloned().collect();

        for name in &names {
            let my_priority = self.ospf_priority(name);
            let ospf = &mut self.rt.ospf;
            let Some(oi) = ospf.ifaces.get(name) else { continue };
            let mut candidates: Vec<(u8, Ipv4Addr, Ipv4Addr)> = Vec::new();
            if my_priority > 0 {
                candidates.push((my_priority, rid, oi.ip));
            }
            for ((n, nrid), nb) in &ospf.neighbors {
                if n == name && nb.state >= NeighborState::TwoWay && nb.priority > 0 {
                    candidates.push((nb.priority, *nrid, nb.ip));
                }
            }
            candidates.sort_by(|a, b| b.cmp(a));
            let pick = |i: usize| candidates.get(i).map(|c| c.2).unwrap_or(Ipv4Addr::UNSPECIFIED);
            let (dr, bdr) = (pick(0), pick(1));
            if let Some(oi) = ospf.ifaces.get_mut(name) {
                oi.dr = dr;
                oi.bdr = bdr;
            }
        }

        // Adjacencies follow the election.
        let keys: Vec<(String, Ipv4Addr)> = self.rt.ospf.neighbors.keys().cloned().collect();
        for key in keys {
            let Some(nb) = self.rt.ospf.neighbors.get(&key) else { continue };
            let required = self.rt.ospf.adjacency_required(&key.0, nb.ip);
            let state = nb.state;
            if state == NeighborState::TwoWay && required {
                if let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) {
                    nb.state = NeighborState::Exchange;
                    nb.since = now;
                    nb.got_dbd = false;
                }
                self.ospf_send_dbd(&key, actions);
            } else if state > NeighborState::TwoWay && !required {
                if let Some(nb) = self.rt.ospf.neighbors.get_mut(&key) {
                    if nb.state == NeighborState::Full {
                        self.ospf_log(actions, key.1, &key.0, "FULL", "2WAY", "DR election");
                    }
                    let nb = self.rt.ospf.neighbors.get_mut(&key).expect("present");
                    nb.state = NeighborState::TwoWay;
                    nb.since = now;
                    nb.requested.clear();
                }
            }
        }

        // Our router LSA in each area.
        let areas: BTreeSet<u32> = self.rt.ospf.ifaces.values().map(|oi| oi.area).collect();
        let abr = areas.len() > 1;
        self.rt.ospf.lsdb.retain(|(area, _), _| areas.contains(area));
        let mut to_flood: BTreeMap<u32, Vec<Lsa>> = BTreeMap::new();
        for &area in &areas {
            let mut links = Vec::new();
            for (name, oi) in self.rt.ospf.ifaces.iter().filter(|(_, oi)| oi.area == area) {
                links.push(LsaLink::Stub { network: addr::network(oi.ip, oi.mask), mask: oi.mask, cost: oi.cost });
                for ((n, nrid), nb) in &self.rt.ospf.neighbors {
                    let linked = nb.state == NeighborState::Full
                        || (nb.state == NeighborState::TwoWay && !self.rt.ospf.adjacency_required(n, nb.ip));
                    if n == name && linked {
                        links.push(LsaLink::Router { neighbor: *nrid, local_ip: oi.ip, cost: oi.cost });
                    }
                }
            }
            links.sort();
            let key = LsaKey { kind: LsaType::Router, link_id: rid, adv_router: rid };
            if let Some(lsa) = self.ospf_originate(area, key, LsaBody::Router { abr, links }, now) {
                to_flood.entry(area).or_default().push(lsa);
            }
        }

        self.ospf_spf(now);

        // An area border router tells each area about the others.
        for &area in &areas {
            let mut wanted: BTreeMap<(Ipv4Addr, Ipv4Addr), u32> = BTreeMap::new();
            if abr {
                let local: BTreeSet<(Ipv4Addr, Ipv4Addr)> = self
                    .rt
                    .ospf
                    .ifaces
                    .values()
                    .filter(|oi| oi.area == area)
                    .map(|oi| (addr::network(oi.ip, oi.mask), oi.mask))
                    .chain(self.rt.ospf.routes.iter().filter(|r| r.area == area && !r.inter_area).map(|r| (r.network, r.mask)))
                    .collect();
                let mut offer = |net: Ipv4Addr, mask: Ipv4Addr, cost: u32| {
                    if local.contains(&(net, mask)) {
                        return;
                    }
                    let e = wanted.entry((net, mask)).or_insert(cost);
                    *e = (*e).min(cost);
                };
                for oi in self.rt.ospf.ifaces.values().filter(|oi| oi.area != area) {
                    offer(addr::network(oi.ip, oi.mask), oi.mask, oi.cost);
                }
                for r in &self.rt.ospf.routes {
                    // Intra-area routes of other areas, and inter-area routes
                    // from the backbone into the other areas.
                    let from_elsewhere = if r.inter_area { r.area == 0 && area != 0 } else { r.area != area };
                    if from_elsewhere {
                        offer(r.network, r.mask, r.cost);
                    }
                }
            }
            for ((net, mask), metric) in &wanted {
                let key = LsaKey { kind: LsaType::Summary, link_id: *net, adv_router: rid };
                if let Some(lsa) = self.ospf_originate(area, key, LsaBody::Summary { mask: *mask, metric: *metric }, now) {
                    to_flood.entry(area).or_default().push(lsa);
                }
            }
            let stale: Vec<(LsaKey, Ipv4Addr)> = self
                .rt
                .ospf
                .lsdb
                .iter()
                .filter(|((a, k), l)| {
                    *a == area
                        && k.kind == LsaType::Summary
                        && k.adv_router == rid
                        && !l.withdrawn()
                        && !wanted.keys().any(|(net, _)| *net == k.link_id)
                })
                .filter_map(|((_, k), l)| match l.body {
                    LsaBody::Summary { mask, .. } => Some((*k, mask)),
                    _ => None,
                })
                .collect();
            for (key, mask) in stale {
                if let Some(lsa) = self.ospf_originate(area, key, LsaBody::Summary { mask, metric: LS_INFINITY }, now) {
                    to_flood.entry(area).or_default().push(lsa);
                }
            }
        }
        for (area, lsas) in to_flood {
            self.ospf_flood(area, &lsas, None, actions);
        }
    }

    /// Stores a new version of one of our LSAs if its content changed.
    fn ospf_originate(&mut self, area: u32, key: LsaKey, body: LsaBody, now: u64) -> Option<Lsa> {
        let k = (area, key);
        let forced = self.rt.ospf.force.remove(&k);
        let old = self.rt.ospf.lsdb.get(&k);
        if !forced && old.is_some_and(|o| o.body == body) {
            return None;
        }
        let seq = old.map(|o| o.seq + 1).unwrap_or(FIRST_SEQ);
        let lsa = Lsa { key, seq, originated_at: now, body };
        self.rt.ospf.lsdb.insert(k, lsa.clone());
        Some(lsa)
    }

    /// Dijkstra per area, then intra-area routes before inter-area ones.
    fn ospf_spf(&mut self, now: u64) {
        let Some(rid) = self.rt.ospf.router_id else { return };
        let ospf = &self.rt.ospf;
        let areas: BTreeSet<u32> = ospf.ifaces.values().map(|oi| oi.area).collect();
        let abr = areas.len() > 1;
        let connected: BTreeSet<(Ipv4Addr, Ipv4Addr)> =
            ospf.ifaces.values().map(|oi| (addr::network(oi.ip, oi.mask), oi.mask)).collect();
        // (network, mask) -> best (inter_area, cost, area, iface, next hop)
        let mut best: BTreeMap<(Ipv4Addr, Ipv4Addr), (bool, u32, u32, String, Ipv4Addr)> = BTreeMap::new();
        let mut consider = |net: Ipv4Addr, mask: Ipv4Addr, cand: (bool, u32, u32, String, Ipv4Addr)| {
            if connected.contains(&(net, mask)) {
                return;
            }
            match best.get(&(net, mask)) {
                Some(have) if (have.0, have.1) <= (cand.0, cand.1) => {}
                _ => {
                    best.insert((net, mask), cand);
                }
            }
        };

        for &area in &areas {
            let router_lsa = |r: Ipv4Addr| match ospf.lsdb.get(&(area, LsaKey { kind: LsaType::Router, link_id: r, adv_router: r })) {
                Some(Lsa { body: LsaBody::Router { links, .. }, .. }) => Some(links),
                _ => None,
            };
            let lists = |from: Ipv4Addr, to: Ipv4Addr| {
                router_lsa(from).is_some_and(|links| links.iter().any(|l| matches!(l, LsaLink::Router { neighbor, .. } if *neighbor == to)))
            };
            let mut dist: BTreeMap<Ipv4Addr, (u32, Option<(String, Ipv4Addr)>)> = BTreeMap::new();
            dist.insert(rid, (0, None));
            let mut heap = BinaryHeap::new();
            heap.push(Reverse((0u32, rid)));
            while let Some(Reverse((d, v))) = heap.pop() {
                if dist.get(&v).is_some_and(|(have, _)| d > *have) {
                    continue;
                }
                let Some(links) = router_lsa(v) else { continue };
                for link in links {
                    let LsaLink::Router { neighbor: w, local_ip, cost } = link else { continue };
                    if !lists(*w, v) {
                        continue;
                    }
                    let hop = if v == rid {
                        let iface = ospf.ifaces.iter().find(|(_, oi)| oi.ip == *local_ip).map(|(n, _)| n.clone());
                        iface.and_then(|n| ospf.neighbors.get(&(n.clone(), *w)).map(|nb| (n, nb.ip)))
                    } else {
                        dist.get(&v).and_then(|(_, h)| h.clone())
                    };
                    let Some(hop) = hop else { continue };
                    let nd = d + cost;
                    if dist.get(w).is_none_or(|(have, _)| nd < *have) {
                        dist.insert(*w, (nd, Some(hop)));
                        heap.push(Reverse((nd, *w)));
                    }
                }
            }
            for (r, (d, hop)) in &dist {
                let Some((iface, nh)) = hop else { continue };
                for link in router_lsa(*r).into_iter().flatten() {
                    if let LsaLink::Stub { network, mask, cost } = link {
                        consider(*network, *mask, (false, d + cost, area, iface.clone(), *nh));
                    }
                }
            }
            // Summaries: an ABR only trusts those heard in the backbone.
            if abr && area != 0 {
                continue;
            }
            for ((a, key), lsa) in &ospf.lsdb {
                if *a != area || key.kind != LsaType::Summary || key.adv_router == rid {
                    continue;
                }
                let LsaBody::Summary { mask, metric } = lsa.body else { continue };
                if metric >= LS_INFINITY {
                    continue;
                }
                let Some((d, Some((iface, nh)))) = dist.get(&key.adv_router) else { continue };
                consider(key.link_id, mask, (true, d + metric, area, iface.clone(), *nh));
            }
        }

        let old = std::mem::take(&mut self.rt.ospf.routes);
        let mut routes: Vec<OspfRoute> = best
            .into_iter()
            .map(|((network, mask), (inter_area, cost, area, iface, next_hop))| {
                let since = old
                    .iter()
                    .find(|o| o.network == network && o.mask == mask && o.next_hop == next_hop && o.cost == cost)
                    .map(|o| o.since)
                    .unwrap_or(now);
                OspfRoute { network, mask, cost, inter_area, area, iface, next_hop, since }
            })
            .collect();
        routes.sort_by_key(|r| (u32::from(r.network), u32::from(r.mask)));
        let changed = routes.iter().map(|r| (r.network, r.mask, r.cost, &r.next_hop)).ne(old.iter().map(|r| (r.network, r.mask, r.cost, &r.next_hop)));
        if changed {
            self.rt.ospf.spf_runs += 1;
        }
        self.rt.ospf.routes = routes;
    }

    // ----- show ----------------------------------------------------------

    fn ospf_header(&self) -> String {
        let Some(cfg) = &self.ospf else { return String::new() };
        let rid = self.rt.ospf.router_id.map(|r| r.to_string()).unwrap_or_else(|| "0.0.0.0".into());
        format!("\n            OSPF Router with ID ({rid}) (Process ID {})\n", cfg.process)
    }

    pub fn show_ip_ospf(&self, now: u64) -> String {
        let Some(cfg) = &self.ospf else { return "%OSPF: No router process is configured\n".into() };
        let rid = self.rt.ospf.router_id.map(|r| r.to_string()).unwrap_or_else(|| "0.0.0.0".into());
        let areas: BTreeSet<u32> = self.rt.ospf.ifaces.values().map(|oi| oi.area).collect();
        let mut out = format!(" Routing Process \"ospf {}\" with ID {rid}\n", cfg.process);
        if areas.len() > 1 {
            out.push_str(" It is an area border router\n");
        }
        let _ = writeln!(out, " SPF schedule delay 5 secs, Hold time between two SPFs 10 secs");
        let _ = writeln!(out, " Number of areas in this router is {}. {} normal 0 stub 0 nssa", areas.len(), areas.len());
        for area in areas {
            let label = if area == 0 { "BACKBONE(0)".to_string() } else { area.to_string() };
            let ifaces = self.rt.ospf.ifaces.values().filter(|oi| oi.area == area).count();
            let lsas = self.rt.ospf.lsdb.iter().filter(|((a, _), l)| *a == area && !l.withdrawn()).count();
            let _ = writeln!(out, "    Area {label}");
            let _ = writeln!(out, "        Number of interfaces in this area is {ifaces}");
            let _ = writeln!(out, "        SPF algorithm executed {} times", self.rt.ospf.spf_runs);
            let _ = writeln!(out, "        Number of LSA {lsas}");
        }
        let _ = now;
        out
    }

    pub fn show_ip_ospf_neighbor(&self, now: u64) -> String {
        let mut out = String::from("\nNeighbor ID     Pri   State           Dead Time   Address         Interface\n");
        for ((iface, rid), nb) in &self.rt.ospf.neighbors {
            let Some(oi) = self.rt.ospf.ifaces.get(iface) else { continue };
            let role = if nb.ip == oi.dr {
                "DR"
            } else if nb.ip == oi.bdr {
                "BDR"
            } else {
                "DROTHER"
            };
            let state = format!("{}/{role}", nb.state.label());
            let dead = hms(DEAD_MS.saturating_sub(now.saturating_sub(nb.heard_at)));
            let _ = writeln!(out, "{rid:<16}{:>3}   {state:<16}{dead:<12}{:<16}{iface}", nb.priority, nb.ip);
        }
        out
    }

    pub fn show_ip_ospf_interface_brief(&self) -> String {
        let Some(cfg) = &self.ospf else { return String::new() };
        let mut out = String::from("Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\n");
        for (name, oi) in &self.rt.ospf.ifaces {
            let short = name.replace("GigabitEthernet", "Gi").replace("FastEthernet", "Fa").replace("Vlan", "Vl");
            let state = if oi.ip == oi.dr {
                "DR"
            } else if oi.ip == oi.bdr {
                "BDR"
            } else {
                "DROTH"
            };
            let nbrs: Vec<&OspfNeighbor> = self.rt.ospf.neighbors.iter().filter(|((n, _), _)| n == name).map(|(_, nb)| nb).collect();
            let full = nbrs.iter().filter(|nb| nb.state == NeighborState::Full).count();
            let ipmask = format!("{}/{}", oi.ip, addr::mask_to_prefix(oi.mask).unwrap_or(0));
            let _ = writeln!(
                out,
                "{short:<13}{:<6}{:<16}{ipmask:<19}{:<6}{state:<6}{full}/{}",
                cfg.process,
                area_label(oi.area),
                oi.cost,
                nbrs.len()
            );
        }
        out
    }

    pub fn show_ip_ospf_database(&self, now: u64) -> String {
        if self.ospf.is_none() {
            return String::new();
        }
        let mut out = self.ospf_header();
        let areas: BTreeSet<u32> = self.rt.ospf.lsdb.keys().map(|(a, _)| *a).collect();
        for area in areas {
            for kind in [LsaType::Router, LsaType::Summary] {
                let rows: Vec<&Lsa> = self
                    .rt
                    .ospf
                    .lsdb
                    .iter()
                    .filter(|((a, k), l)| *a == area && k.kind == kind && !l.withdrawn())
                    .map(|(_, l)| l)
                    .collect();
                if rows.is_empty() {
                    continue;
                }
                let title = match kind {
                    LsaType::Router => "Router Link States",
                    LsaType::Summary => "Summary Net Link States",
                };
                let _ = writeln!(out, "\n                {title} (Area {area})\n");
                match kind {
                    LsaType::Router => out.push_str("Link ID         ADV Router      Age         Seq#       Checksum Link count\n"),
                    LsaType::Summary => out.push_str("Link ID         ADV Router      Age         Seq#       Checksum\n"),
                }
                for l in rows {
                    let age = now.saturating_sub(l.originated_at) / 1000;
                    let mut line = format!(
                        "{:<16}{:<16}{age:<12}0x{:08X} 0x{:06x}",
                        l.key.link_id.to_string(),
                        l.key.adv_router.to_string(),
                        l.seq,
                        l.checksum()
                    );
                    if let LsaBody::Router { links, .. } = &l.body {
                        let _ = write!(line, " {}", links.len());
                    }
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }
        out
    }

    /// The OSPF part of `show ip protocols`.
    pub fn show_ospf_protocol(&self, now: u64) -> String {
        let Some(cfg) = &self.ospf else { return String::new() };
        let mut out = format!("\nRouting Protocol is \"ospf {}\"\n", cfg.process);
        out.push_str("  Outgoing update filter list for all interfaces is not set\n");
        out.push_str("  Incoming update filter list for all interfaces is not set\n");
        let rid = self.rt.ospf.router_id.map(|r| r.to_string()).unwrap_or_else(|| "0.0.0.0".into());
        let _ = writeln!(out, "  Router ID {rid}");
        let areas: BTreeSet<u32> = self.rt.ospf.ifaces.values().map(|oi| oi.area).collect();
        let _ = writeln!(out, "  Number of areas in this router is {}. {} normal 0 stub 0 nssa", areas.len(), areas.len());
        out.push_str("  Maximum path: 4\n  Routing for Networks:\n");
        for n in &cfg.networks {
            let _ = writeln!(out, "    {} {} area {}", n.network, n.wildcard, n.area);
        }
        if !cfg.passive.is_empty() {
            out.push_str("  Passive Interface(s):\n");
            for p in &cfg.passive {
                let _ = writeln!(out, "    {p}");
            }
        }
        out.push_str("  Routing Information Sources:\n    Gateway         Distance      Last Update\n");
        let mut sources: BTreeMap<Ipv4Addr, u64> = BTreeMap::new();
        for ((area, key), lsa) in &self.rt.ospf.lsdb {
            let _ = area;
            if Some(key.adv_router) != self.rt.ospf.router_id {
                let e = sources.entry(key.adv_router).or_insert(lsa.originated_at);
                *e = (*e).max(lsa.originated_at);
            }
        }
        for (gw, at) in sources {
            let _ = writeln!(out, "    {:<16}{:>8}      {}", gw.to_string(), DISTANCE, hms(now.saturating_sub(at)));
        }
        let _ = writeln!(out, "  Distance: (default is {DISTANCE})");
        out
    }

    /// `router ospf` block and interface lines of `show running-config`.
    pub(crate) fn ospf_config_lines(&self, out: &mut String) {
        let Some(cfg) = &self.ospf else { return };
        let _ = writeln!(out, "router ospf {}", cfg.process);
        if let Some(rid) = cfg.router_id {
            let _ = writeln!(out, " router-id {rid}");
        }
        out.push_str(" log-adjacency-changes\n");
        for p in &cfg.passive {
            let _ = writeln!(out, " passive-interface {p}");
        }
        for n in &cfg.networks {
            let _ = writeln!(out, " network {} {} area {}", n.network, n.wildcard, n.area);
        }
        out.push_str("!\n");
    }

    pub(crate) fn ospf_iface_config_lines(&self, iface: &str, out: &mut String) {
        let Some(c) = self.ospf_ifaces.get(iface) else { return };
        if let Some(cost) = c.cost {
            let _ = writeln!(out, " ip ospf cost {cost}");
        }
        if let Some(p) = c.priority {
            let _ = writeln!(out, " ip ospf priority {p}");
        }
    }
}
