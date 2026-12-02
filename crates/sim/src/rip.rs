//! RIP (Routing Information Protocol, versions 1 and 2): distance vector
//! routing with hop counts.
//!
//! * `network` statements are classful and enable RIP on the interfaces in
//!   that network. Every 30 s each of them sends the whole table (version
//!   2: to 224.0.0.9 with masks; version 1: broadcast, classful).
//! * Each router adds one hop when it advertises a route (a neighbor's
//!   connected network is 1 hop away); 16 means unreachable.
//!   Split horizon: nothing is advertised back out of the interface it was
//!   learned on.
//! * Changes are sent at once (triggered updates), so labs converge in a
//!   second. A route not refreshed for 180 s becomes unreachable (16) and is
//!   flushed after 240 s; a route through an interface that went down is
//!   poisoned immediately.
//! * `auto-summary` (the default) advertises networks of another major
//!   network as their classful network, as IOS does; `no auto-summary`
//!   (version 2) sends the real subnets.
//!
//! Not modelled: hold-down timers, authentication, `redistribute`.

use crate::addr::{self, MacAddr};
use crate::device::Action;
use crate::events::Layer;
use crate::packet::*;
use crate::router::{hms, Router};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::Ipv4Addr;

pub const UPDATE_MS: u64 = 30_000;
pub const INVALID_MS: u64 = 180_000;
pub const FLUSH_MS: u64 = 240_000;
pub const INFINITY: u8 = 16;
/// Administrative distance of RIP routes.
pub const DISTANCE: u8 = 120;

fn yes() -> bool {
    true
}

/// `router rip` and its sub-commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RipConfig {
    /// `version 1|2`. Without it IOS sends version 1 and accepts both.
    #[serde(default)]
    pub version: Option<u8>,
    /// `network` statements, stored as classful networks.
    #[serde(default)]
    pub networks: Vec<Ipv4Addr>,
    #[serde(default = "yes")]
    pub auto_summary: bool,
    #[serde(default)]
    pub passive: Vec<String>,
}

impl Default for RipConfig {
    fn default() -> Self {
        RipConfig { version: None, networks: Vec::new(), auto_summary: true, passive: Vec::new() }
    }
}

impl RipConfig {
    fn send_version(&self) -> u8 {
        self.version.unwrap_or(1)
    }

    fn accepts(&self, version: u8) -> bool {
        self.version.is_none_or(|v| v == version)
    }

    fn covers(&self, ip: Ipv4Addr) -> bool {
        self.networks.contains(&classful_network(ip))
    }
}

/// The classful network an address belongs to (10.1.2.3 -> 10.0.0.0).
pub fn classful_network(ip: Ipv4Addr) -> Ipv4Addr {
    addr::network(ip, classful_mask(ip))
}

pub fn classful_mask(ip: Ipv4Addr) -> Ipv4Addr {
    addr::prefix_to_mask(addr::classful_prefix(ip))
}

// ----- messages ----------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RipCommand {
    /// "Send me your table" (sent when RIP starts on an interface).
    Request,
    Response,
}

#[derive(Clone, Debug)]
pub struct RipEntry {
    pub network: Ipv4Addr,
    /// Version 1 carries no mask (0.0.0.0 on the wire).
    pub mask: Ipv4Addr,
    pub next_hop: Ipv4Addr,
    pub metric: u8,
}

#[derive(Clone, Debug)]
pub struct RipMessage {
    pub command: RipCommand,
    pub version: u8,
    pub entries: Vec<RipEntry>,
}

impl RipMessage {
    pub fn summary(&self, src: Ipv4Addr, dst: Ipv4Addr) -> String {
        match self.command {
            RipCommand::Request => format!("RIPv{} Request {src} → {dst}", self.version),
            RipCommand::Response => {
                let shown: Vec<String> = self
                    .entries
                    .iter()
                    .take(3)
                    .map(|e| {
                        if self.version == 1 {
                            format!("{} ({})", e.network, e.metric)
                        } else {
                            format!("{}/{} ({})", e.network, addr::mask_to_prefix(e.mask).unwrap_or(0), e.metric)
                        }
                    })
                    .collect();
                let more = if self.entries.len() > 3 { format!(" +{}", self.entries.len() - 3) } else { String::new() };
                format!("RIPv{} Response {src} → {dst}: {}{more}", self.version, shown.join(", "))
            }
        }
    }

    pub fn layer(&self) -> Layer {
        let mut l = Layer::new(format!("RIPv{}", self.version))
            .field(
                "Command",
                match self.command {
                    RipCommand::Request => "Request (1)",
                    RipCommand::Response => "Response (2)",
                },
            )
            .field("Version", self.version);
        for e in &self.entries {
            let text = if self.version == 1 {
                format!("{} metric {}", e.network, e.metric)
            } else {
                format!("{} mask {} next hop {} metric {}", e.network, e.mask, e.next_hop, e.metric)
            };
            l = l.field("Route", text);
        }
        l
    }
}

// ----- running state -----------------------------------------------------

#[derive(Clone, Debug)]
pub struct RipRoute {
    pub metric: u8,
    pub next_hop: Ipv4Addr,
    pub iface: String,
    pub updated_at: u64,
    /// When the route became unreachable; it is flushed later.
    pub garbage_since: Option<u64>,
}

#[derive(Debug, Default)]
pub struct RipRuntime {
    pub routes: BTreeMap<(Ipv4Addr, Ipv4Addr), RipRoute>,
    pub last_update: u64,
    /// Connected networks advertised last time (to poison ones that left).
    pub advertised: BTreeSet<(Ipv4Addr, Ipv4Addr)>,
    /// Interfaces RIP ran on at the last check.
    pub ifaces: BTreeSet<String>,
    pub started: bool,
}

impl RipRuntime {
    fn is_empty(&self) -> bool {
        !self.started && self.routes.is_empty()
    }
}

impl Router {
    /// Interfaces RIP runs on: up, addressed and covered by a `network`.
    fn rip_ifaces(&self) -> Vec<usize> {
        let Some(cfg) = &self.rip else { return Vec::new() };
        (0..self.interfaces.len())
            .filter(|&i| self.interfaces[i].oper_up && self.interfaces[i].addr.is_some_and(|a| cfg.covers(a.ip)))
            .collect()
    }

    fn rip_connected(&self) -> BTreeMap<(Ipv4Addr, Ipv4Addr), String> {
        self.rip_ifaces()
            .into_iter()
            .filter_map(|i| self.interfaces[i].addr.map(|a| ((a.network(), a.mask), self.interfaces[i].name.clone())))
            .collect()
    }

    /// Re-reads configuration and interfaces (after any change).
    pub fn rip_check(&mut self, now: u64, actions: &mut Vec<Action>) {
        if self.rip.is_none() {
            if !self.rt.rip.is_empty() {
                self.rt.rip = RipRuntime::default();
            }
            return;
        }
        let ifaces: BTreeSet<String> = self.rip_ifaces().into_iter().map(|i| self.interfaces[i].name.clone()).collect();
        let mut changed = false;
        // Routes through an interface RIP no longer uses are unreachable now.
        for route in self.rt.rip.routes.values_mut() {
            if route.garbage_since.is_none() && !ifaces.contains(&route.iface) {
                route.metric = INFINITY;
                route.garbage_since = Some(now);
                changed = true;
            }
        }
        let connected: BTreeSet<(Ipv4Addr, Ipv4Addr)> = self.rip_connected().into_keys().collect();
        for gone in self.rt.rip.advertised.difference(&connected).copied().collect::<Vec<_>>() {
            // Tell the neighbors the network left: keep it as unreachable
            // until it is flushed.
            self.rt.rip.routes.insert(
                gone,
                RipRoute { metric: INFINITY, next_hop: Ipv4Addr::UNSPECIFIED, iface: String::new(), updated_at: now, garbage_since: Some(now) },
            );
            changed = true;
        }
        if connected != self.rt.rip.advertised {
            changed = true;
        }
        let new: Vec<String> = ifaces.difference(&self.rt.rip.ifaces).cloned().collect();
        self.rt.rip.ifaces = ifaces;
        if !self.rt.rip.started {
            self.rt.rip.started = true;
            changed = true;
        }
        for name in &new {
            self.rip_request(name, actions);
        }
        if changed || !new.is_empty() {
            self.rip_send_update(now, actions);
        }
    }

    /// Every second: timers and the periodic update.
    pub fn rip_tick(&mut self, now: u64, actions: &mut Vec<Action>) {
        if self.rip.is_none() {
            return;
        }
        let mut changed = false;
        for route in self.rt.rip.routes.values_mut() {
            if route.garbage_since.is_none() && now.saturating_sub(route.updated_at) >= INVALID_MS {
                route.metric = INFINITY;
                route.garbage_since = Some(now);
                changed = true;
            }
        }
        self.rt.rip.routes.retain(|_, r| r.garbage_since.is_none_or(|g| now.saturating_sub(g) < FLUSH_MS - INVALID_MS));
        if changed || now.saturating_sub(self.rt.rip.last_update) >= UPDATE_MS {
            self.rip_send_update(now, actions);
        }
    }

    fn rip_frame(&self, iface: usize, msg: RipMessage) -> Option<Action> {
        let own = self.interfaces[iface].addr?;
        let (dst, mac) = if msg.version == 2 {
            (ALL_RIP_ROUTERS_IP, MacAddr::ipv4_multicast(ALL_RIP_ROUTERS_IP))
        } else {
            (Ipv4Addr::BROADCAST, MacAddr::BROADCAST)
        };
        let pkt = Ipv4Packet {
            src: own.ip,
            dst,
            ttl: 2,
            payload: IpPayload::Udp(UdpDatagram { src_port: RIP_PORT, dst_port: RIP_PORT, data: UdpData::Rip(msg) }),
        };
        Some(Action::Send { iface, frame: Frame::new(self.interfaces[iface].mac, mac, FramePayload::Ipv4(pkt)) })
    }

    fn rip_passive(&self, name: &str) -> bool {
        self.rip.as_ref().is_some_and(|c| c.passive.iter().any(|p| p == name))
    }

    fn rip_request(&self, name: &str, actions: &mut Vec<Action>) {
        let Some(cfg) = &self.rip else { return };
        let Some(i) = self.interfaces.iter().position(|i| i.name == name) else { return };
        if self.rip_passive(name) {
            return;
        }
        let msg = RipMessage { command: RipCommand::Request, version: cfg.send_version(), entries: Vec::new() };
        actions.extend(self.rip_frame(i, msg));
    }

    /// What we tell the neighbors on one interface.
    fn rip_entries_for(&self, iface: usize) -> Vec<RipEntry> {
        let Some(cfg) = &self.rip else { return Vec::new() };
        let Some(own) = self.interfaces[iface].addr else { return Vec::new() };
        let name = &self.interfaces[iface].name;
        let version = cfg.send_version();
        let summarize = cfg.auto_summary || version == 1;
        let my_major = classful_network(own.ip);
        let mut out: BTreeMap<(Ipv4Addr, Ipv4Addr), u8> = BTreeMap::new();
        let mut add = |net: Ipv4Addr, mask: Ipv4Addr, metric: u8| {
            let key = if summarize && classful_network(net) != my_major {
                (classful_network(net), classful_mask(net))
            } else {
                (net, mask)
            };
            let e = out.entry(key).or_insert(metric);
            *e = (*e).min(metric);
        };
        let connected = self.rip_connected();
        for ((net, mask), on) in &connected {
            if on != name {
                add(*net, *mask, 1);
            }
        }
        for ((net, mask), r) in &self.rt.rip.routes {
            // Split horizon, and connected networks are sent as such.
            if &r.iface == name || connected.contains_key(&(*net, *mask)) {
                continue;
            }
            add(*net, *mask, (r.metric + 1).min(INFINITY));
        }
        out.into_iter()
            .map(|((network, mask), metric)| RipEntry {
                network,
                mask: if version == 2 { mask } else { Ipv4Addr::UNSPECIFIED },
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric,
            })
            .collect()
    }

    /// Sends the whole table on every RIP interface.
    fn rip_send_update(&mut self, now: u64, actions: &mut Vec<Action>) {
        let Some(cfg) = self.rip.clone() else { return };
        self.rt.rip.last_update = now;
        self.rt.rip.advertised = self.rip_connected().into_keys().collect();
        for i in self.rip_ifaces() {
            if self.rip_passive(&self.interfaces[i].name) {
                continue;
            }
            let entries = self.rip_entries_for(i);
            if entries.is_empty() {
                continue;
            }
            let msg = RipMessage { command: RipCommand::Response, version: cfg.send_version(), entries };
            actions.extend(self.rip_frame(i, msg));
        }
    }

    pub fn rip_receive(&mut self, iface: usize, src: Ipv4Addr, msg: &RipMessage, now: u64, actions: &mut Vec<Action>) {
        let Some(cfg) = self.rip.clone() else { return };
        let ifc = &self.interfaces[iface];
        let Some(own) = ifc.addr else { return };
        let name = ifc.name.clone();
        if !cfg.covers(own.ip) || !own.contains(src) || src == own.ip || !cfg.accepts(msg.version) {
            return;
        }
        if msg.command == RipCommand::Request {
            if !self.rip_passive(&name) {
                let entries = self.rip_entries_for(iface);
                let reply = RipMessage { command: RipCommand::Response, version: cfg.send_version(), entries };
                actions.extend(self.rip_frame(iface, reply));
            }
            return;
        }
        let connected = self.rip_connected();
        let all_connected: BTreeSet<(Ipv4Addr, Ipv4Addr)> =
            self.interfaces.iter().filter(|i| i.oper_up).filter_map(|i| i.addr.map(|a| (a.network(), a.mask))).collect();
        let mut changed = false;
        for e in &msg.entries {
            let mask = if msg.version == 2 && e.mask != Ipv4Addr::UNSPECIFIED {
                e.mask
            } else if classful_network(e.network) == classful_network(own.ip) {
                own.mask
            } else {
                classful_mask(e.network)
            };
            let key = (addr::network(e.network, mask), mask);
            if connected.contains_key(&key) || all_connected.contains(&key) {
                continue;
            }
            // IOS style: the sender already counted its own hop (a neighbor's
            // connected network arrives as 1 and is installed as [120/1]).
            let metric = e.metric.clamp(1, INFINITY);
            let next_hop = if e.next_hop != Ipv4Addr::UNSPECIFIED && own.contains(e.next_hop) { e.next_hop } else { src };
            match self.rt.rip.routes.get_mut(&key) {
                None if metric < INFINITY => {
                    self.rt.rip.routes.insert(key, RipRoute { metric, next_hop, iface: name.clone(), updated_at: now, garbage_since: None });
                    changed = true;
                }
                None => {}
                Some(r) if r.next_hop == next_hop && r.iface == name => {
                    r.updated_at = now;
                    if r.metric != metric {
                        r.metric = metric;
                        r.garbage_since = if metric >= INFINITY { Some(now) } else { None };
                        changed = true;
                    } else if metric < INFINITY {
                        r.garbage_since = None;
                    }
                }
                Some(r) if metric < r.metric => {
                    *r = RipRoute { metric, next_hop, iface: name.clone(), updated_at: now, garbage_since: None };
                    changed = true;
                }
                Some(_) => {}
            }
        }
        if changed {
            self.rip_send_update(now, actions);
        }
    }

    // ----- show ----------------------------------------------------------

    pub fn show_ip_rip_database(&self, now: u64) -> String {
        if self.rip.is_none() {
            return String::new();
        }
        let mut out = String::new();
        let connected = self.rip_connected();
        let mut keys: BTreeSet<(u32, u32)> = connected.keys().map(|(n, m)| (u32::from(*n), u32::from(*m))).collect();
        keys.extend(self.rt.rip.routes.keys().map(|(n, m)| (u32::from(*n), u32::from(*m))));
        for (n, m) in keys {
            let (net, mask) = (Ipv4Addr::from(n), Ipv4Addr::from(m));
            let prefix = addr::mask_to_prefix(mask).unwrap_or(0);
            if let Some(iface) = connected.get(&(net, mask)) {
                let _ = writeln!(out, "{net}/{prefix}    directly connected, {iface}");
            } else if let Some(r) = self.rt.rip.routes.get(&(net, mask)) {
                if r.metric >= INFINITY {
                    let _ = writeln!(out, "{net}/{prefix}    (unreachable, will be flushed)");
                } else {
                    let _ = writeln!(out, "{net}/{prefix}");
                    let _ = writeln!(out, "    [{}] via {}, {}, {}", r.metric, r.next_hop, hms(now.saturating_sub(r.updated_at)), r.iface);
                }
            }
        }
        out
    }

    pub fn show_rip_protocol(&self, now: u64) -> String {
        let Some(cfg) = &self.rip else { return String::new() };
        let mut out = String::from("\nRouting Protocol is \"rip\"\n");
        let next = (UPDATE_MS.saturating_sub(now.saturating_sub(self.rt.rip.last_update))) / 1000;
        let _ = writeln!(out, "  Sending updates every 30 seconds, next due in {next} seconds");
        out.push_str("  Invalid after 180 seconds, hold down 180, flushed after 240\n");
        out.push_str("  Redistributing: rip\n");
        let (send, recv) = match cfg.version {
            None => ("1", "1 2"),
            Some(1) => ("1", "1"),
            Some(_) => ("2", "2"),
        };
        let _ = writeln!(out, "  Default version control: send version {send}, receive version {}", recv);
        out.push_str("    Interface             Send  Recv  Triggered RIP  Key-chain\n");
        for i in self.rip_ifaces() {
            let name = &self.interfaces[i].name;
            if !self.rip_passive(name) {
                let _ = writeln!(out, "    {name:<22}{send:<6}{recv:<6}");
            }
        }
        let _ = writeln!(
            out,
            "  Automatic network summarization is {}in effect",
            if cfg.auto_summary { "" } else { "not " }
        );
        out.push_str("  Maximum path: 4\n  Routing for Networks:\n");
        for n in &cfg.networks {
            let _ = writeln!(out, "    {n}");
        }
        if !cfg.passive.is_empty() {
            out.push_str("  Passive Interface(s):\n");
            for p in &cfg.passive {
                let _ = writeln!(out, "    {p}");
            }
        }
        out.push_str("  Routing Information Sources:\n    Gateway         Distance      Last Update\n");
        let mut sources: BTreeMap<Ipv4Addr, u64> = BTreeMap::new();
        for r in self.rt.rip.routes.values().filter(|r| r.next_hop != Ipv4Addr::UNSPECIFIED) {
            let e = sources.entry(r.next_hop).or_insert(r.updated_at);
            *e = (*e).max(r.updated_at);
        }
        for (gw, at) in sources {
            let _ = writeln!(out, "    {:<16}{:>8}      {}", gw.to_string(), DISTANCE, hms(now.saturating_sub(at)));
        }
        let _ = writeln!(out, "  Distance: (default is {DISTANCE})");
        out
    }

    pub(crate) fn rip_config_lines(&self, out: &mut String) {
        let Some(cfg) = &self.rip else { return };
        out.push_str("router rip\n");
        if let Some(v) = cfg.version {
            let _ = writeln!(out, " version {v}");
        }
        for p in &cfg.passive {
            let _ = writeln!(out, " passive-interface {p}");
        }
        for n in &cfg.networks {
            let _ = writeln!(out, " network {n}");
        }
        if !cfg.auto_summary {
            out.push_str(" no auto-summary\n");
        }
        out.push_str("!\n");
    }
}
