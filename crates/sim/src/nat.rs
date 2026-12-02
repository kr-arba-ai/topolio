//! NAT and PAT (network address translation) on routers, plus the
//! standard numbered access lists NAT uses to pick inside addresses.
//!
//! * `ip nat inside` / `ip nat outside` mark interfaces.
//! * Static NAT: `ip nat inside source static <local> <global>` maps one
//!   inside address to one global address in both directions.
//! * Dynamic NAT: `ip nat pool NAME <start> <end> netmask <mask>` and
//!   `ip nat inside source list <acl> pool NAME` give each inside host
//!   permitted by the access list its own pool address while it is in use.
//! * PAT (overload): `... pool NAME overload` or
//!   `... interface <outside interface> overload` share one global address,
//!   telling flows apart by port (TCP/UDP) or ICMP query id.
//!
//! As on IOS, a packet from inside to outside is routed first and
//! translated when it leaves on an outside interface; a packet from
//! outside is translated first and then routed. The router answers ARP
//! for its global addresses on the outside interface.

use crate::device::Action;
use crate::packet::*;
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::net::Ipv4Addr;

/// Idle time before a translation is removed (IOS defaults).
const ICMP_TIMEOUT_MS: u64 = 60_000;
const UDP_TIMEOUT_MS: u64 = 300_000;
const TCP_TIMEOUT_MS: u64 = 86_400_000;
const SIMPLE_TIMEOUT_MS: u64 = 86_400_000;
/// First port PAT hands out when a host's own port is taken.
const PAT_PORT_BASE: u16 = 1024;

// ----- access lists --------------------------------------------------------

/// One line of a standard access list (`access-list 1 permit 192.168.1.0 0.0.0.255`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    pub permit: bool,
    pub network: Ipv4Addr,
    /// 255.255.255.255 = any, 0.0.0.0 = host.
    pub wildcard: Ipv4Addr,
}

impl AclEntry {
    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        let care = !u32::from(self.wildcard);
        u32::from(ip) & care == u32::from(self.network) & care
    }

    /// `permit 192.168.1.0 0.0.0.255`, `permit any`, `permit host 10.0.0.1`.
    pub fn text(&self) -> String {
        let action = if self.permit { "permit" } else { "deny" };
        match u32::from(self.wildcard) {
            u32::MAX => format!("{action} any"),
            0 => format!("{action} host {}", self.network),
            _ => format!("{action} {} {}", self.network, self.wildcard),
        }
    }
}

/// Saves the access lists as `[{"number": 1, "entries": [...]}]`.
pub mod acl_list {
    use super::AclEntry;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    #[derive(Serialize, Deserialize)]
    struct AccessList {
        number: u16,
        entries: Vec<AclEntry>,
    }

    pub fn serialize<S: Serializer>(acls: &BTreeMap<u16, Vec<AclEntry>>, s: S) -> Result<S::Ok, S::Error> {
        let list: Vec<AccessList> = acls.iter().map(|(n, e)| AccessList { number: *n, entries: e.clone() }).collect();
        list.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<u16, Vec<AclEntry>>, D::Error> {
        let list = Vec::<AccessList>::deserialize(d)?;
        Ok(list.into_iter().map(|a| (a.number, a.entries)).collect())
    }
}

/// First matching line wins; no match is the implicit `deny any`.
pub fn acl_permits(entries: &[AclEntry], ip: Ipv4Addr) -> bool {
    entries.iter().find(|e| e.matches(ip)).is_some_and(|e| e.permit)
}

// ----- configuration -------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatPool {
    pub name: String,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub mask: Ipv4Addr,
}

impl NatPool {
    fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        (u32::from(self.start)..=u32::from(self.end)).map(Ipv4Addr::from)
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(self.start)..=u32::from(self.end)).contains(&u32::from(ip))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatTarget {
    Pool(String),
    /// The address of an (outside) interface, by name.
    Interface(String),
}

/// `ip nat inside source list <acl> pool|interface ... [overload]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatRule {
    pub acl: u16,
    pub target: NatTarget,
    pub overload: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatConfig {
    #[serde(default)]
    pub inside: Vec<String>,
    #[serde(default)]
    pub outside: Vec<String>,
    /// (inside local, inside global)
    #[serde(default)]
    pub statics: Vec<(Ipv4Addr, Ipv4Addr)>,
    #[serde(default)]
    pub pools: Vec<NatPool>,
    #[serde(default)]
    pub rules: Vec<NatRule>,
}

impl NatConfig {
    pub fn is_empty(&self) -> bool {
        *self == NatConfig::default()
    }
}

// ----- translations --------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatProto {
    Icmp,
    Udp,
    Tcp,
}

impl NatProto {
    fn label(self) -> &'static str {
        match self {
            NatProto::Icmp => "icmp",
            NatProto::Udp => "udp",
            NatProto::Tcp => "tcp",
        }
    }

    fn timeout(self) -> u64 {
        match self {
            NatProto::Icmp => ICMP_TIMEOUT_MS,
            NatProto::Udp => UDP_TIMEOUT_MS,
            NatProto::Tcp => TCP_TIMEOUT_MS,
        }
    }
}

/// One row of `show ip nat translations`. `proto: None` is an address-only
/// entry of dynamic NAT (`---` in the table).
#[derive(Clone, Debug)]
pub struct NatEntry {
    pub proto: Option<NatProto>,
    pub local: (Ipv4Addr, u16),
    pub global: (Ipv4Addr, u16),
    pub outside: Option<(Ipv4Addr, u16)>,
    pub last_used: u64,
}

#[derive(Debug, Default)]
pub struct NatRuntime {
    pub entries: Vec<NatEntry>,
    pub hits: u64,
    pub misses: u64,
}

/// (protocol, source port, destination port); ICMP queries use their id.
fn flow(pkt: &Ipv4Packet) -> Option<(NatProto, u16, u16)> {
    match &pkt.payload {
        IpPayload::Icmp(m) => Some((NatProto::Icmp, m.id, m.id)),
        IpPayload::Udp(u) => Some((NatProto::Udp, u.src_port, u.dst_port)),
        IpPayload::Tcp(t) => Some((NatProto::Tcp, t.src_port, t.dst_port)),
        IpPayload::Ospf(_) => None,
    }
}

fn rewrite_src(pkt: &mut Ipv4Packet, ip: Ipv4Addr, port: u16) {
    pkt.src = ip;
    match &mut pkt.payload {
        IpPayload::Icmp(m) => m.id = port,
        IpPayload::Udp(u) => u.src_port = port,
        IpPayload::Tcp(t) => t.src_port = port,
        IpPayload::Ospf(_) => {}
    }
}

fn rewrite_dst(pkt: &mut Ipv4Packet, ip: Ipv4Addr, port: u16) {
    pkt.dst = ip;
    match &mut pkt.payload {
        IpPayload::Icmp(m) => m.id = port,
        IpPayload::Udp(u) => u.dst_port = port,
        IpPayload::Tcp(t) => t.dst_port = port,
        IpPayload::Ospf(_) => {}
    }
}

impl Router {
    pub fn nat_is_inside(&self, iface: usize) -> bool {
        self.nat.inside.contains(&self.interfaces[iface].name)
    }

    pub fn nat_is_outside(&self, iface: usize) -> bool {
        self.nat.outside.contains(&self.interfaces[iface].name)
    }

    /// True for a global address we must answer ARP for on this interface.
    pub fn nat_owns_global(&self, iface: usize, ip: Ipv4Addr) -> bool {
        if !self.nat_is_outside(iface) || self.interfaces[iface].addr.is_some_and(|a| a.ip == ip) {
            return false;
        }
        self.nat.statics.iter().any(|(_, g)| *g == ip) || self.nat.pools.iter().any(|p| p.contains(ip))
    }

    fn nat_expire(&mut self, now: u64) {
        self.rt.nat.entries.retain(|e| {
            let timeout = e.proto.map(|p| p.timeout()).unwrap_or(SIMPLE_TIMEOUT_MS);
            now.saturating_sub(e.last_used) < timeout
        });
    }

    pub fn nat_tick(&mut self, now: u64, _actions: &mut [Action]) {
        if !self.rt.nat.entries.is_empty() {
            self.nat_expire(now);
        }
    }

    /// Inside -> outside: translates the source. False when the packet
    /// must be dropped (dynamic pool exhausted).
    pub fn nat_outbound(&mut self, pkt: &mut Ipv4Packet, now: u64) -> bool {
        let Some((proto, sport, dport)) = flow(pkt) else { return true };
        let local = (pkt.src, sport);
        let outside = (pkt.dst, dport);
        // An existing flow keeps its mapping.
        if let Some(e) = self.rt.nat.entries.iter_mut().find(|e| e.proto == Some(proto) && e.local == local) {
            e.last_used = now;
            e.outside = Some(outside);
            let (ip, port) = e.global;
            self.rt.nat.hits += 1;
            rewrite_src(pkt, ip, port);
            return true;
        }
        // Static: same port, new address.
        if let Some(&(_, global)) = self.nat.statics.iter().find(|(l, _)| *l == pkt.src) {
            self.add_flow(proto, local, (global, sport), outside, now);
            self.rt.nat.hits += 1;
            rewrite_src(pkt, global, sport);
            return true;
        }
        let rule = self
            .nat
            .rules
            .iter()
            .find(|r| self.acls.get(&r.acl).is_some_and(|acl| acl_permits(acl, pkt.src)))
            .cloned();
        let Some(rule) = rule else {
            // Not for NAT: forwarded unchanged, as IOS does.
            self.rt.nat.misses += 1;
            return true;
        };
        let global = match (&rule.target, rule.overload) {
            (NatTarget::Interface(name), _) => {
                let Some(ip) = self.interfaces.iter().find(|i| &i.name == name).and_then(|i| i.addr).map(|a| a.ip) else {
                    self.rt.nat.misses += 1;
                    return false;
                };
                (ip, self.free_port(proto, ip, sport))
            }
            (NatTarget::Pool(name), true) => {
                let Some(pool) = self.nat.pools.iter().find(|p| &p.name == name) else { return false };
                let ip = pool.start;
                (ip, self.free_port(proto, ip, sport))
            }
            (NatTarget::Pool(name), false) => {
                let Some(pool) = self.nat.pools.iter().find(|p| &p.name == name).cloned() else { return false };
                let existing = self.rt.nat.entries.iter().find(|e| e.proto.is_none() && e.local.0 == pkt.src).map(|e| e.global.0);
                let ip = existing.or_else(|| {
                    pool.addresses().find(|ip| {
                        !self.rt.nat.entries.iter().any(|e| e.proto.is_none() && e.global.0 == *ip)
                            && !self.nat.statics.iter().any(|(_, g)| g == ip)
                    })
                });
                let Some(ip) = ip else {
                    // Pool exhausted: IOS drops the packet.
                    self.rt.nat.misses += 1;
                    return false;
                };
                if existing.is_none() {
                    self.rt.nat.entries.push(NatEntry {
                        proto: None,
                        local: (pkt.src, 0),
                        global: (ip, 0),
                        outside: None,
                        last_used: now,
                    });
                }
                (ip, sport)
            }
        };
        if let Some(e) = self.rt.nat.entries.iter_mut().find(|e| e.proto.is_none() && e.local.0 == pkt.src) {
            e.last_used = now;
        }
        self.add_flow(proto, local, global, outside, now);
        self.rt.nat.hits += 1;
        rewrite_src(pkt, global.0, global.1);
        true
    }

    fn add_flow(&mut self, proto: NatProto, local: (Ipv4Addr, u16), global: (Ipv4Addr, u16), outside: (Ipv4Addr, u16), now: u64) {
        self.rt.nat.entries.push(NatEntry { proto: Some(proto), local, global, outside: Some(outside), last_used: now });
    }

    /// PAT keeps the host's port when it is free on that global address.
    fn free_port(&self, proto: NatProto, ip: Ipv4Addr, wanted: u16) -> u16 {
        let taken = |port: u16| self.rt.nat.entries.iter().any(|e| e.proto == Some(proto) && e.global == (ip, port));
        if !taken(wanted) {
            return wanted;
        }
        (PAT_PORT_BASE..=u16::MAX).find(|p| !taken(*p)).unwrap_or(wanted)
    }

    /// Outside -> inside: translates the destination back.
    pub fn nat_inbound(&mut self, pkt: &mut Ipv4Packet, now: u64) {
        let Some((proto, sport, dport)) = flow(pkt) else { return };
        let global = (pkt.dst, dport);
        if let Some(e) = self.rt.nat.entries.iter_mut().find(|e| e.proto == Some(proto) && e.global == global) {
            e.last_used = now;
            let (ip, port) = e.local;
            self.rt.nat.hits += 1;
            rewrite_dst(pkt, ip, port);
            return;
        }
        // A static mapping also lets outside hosts start conversations.
        if let Some(&(local, _)) = self.nat.statics.iter().find(|(_, g)| *g == pkt.dst) {
            self.add_flow(proto, (local, dport), global, (pkt.src, sport), now);
            self.rt.nat.hits += 1;
            rewrite_dst(pkt, local, dport);
            return;
        }
        let address = self.rt.nat.entries.iter_mut().find(|e| e.proto.is_none() && e.global.0 == pkt.dst);
        if let Some(e) = address {
            e.last_used = now;
            let local = e.local.0;
            self.add_flow(proto, (local, dport), global, (pkt.src, sport), now);
            self.rt.nat.hits += 1;
            rewrite_dst(pkt, local, dport);
        }
    }

    // ----- show ----------------------------------------------------------

    pub fn show_ip_nat_translations(&mut self, now: u64) -> String {
        self.nat_expire(now);
        let mut out = format!("{:<5}{:<22}{:<22}{:<22}{}\n", "Pro", "Inside global", "Inside local", "Outside local", "Outside global");
        let sock = |(ip, port): (Ipv4Addr, u16)| format!("{ip}:{port}");
        for e in &self.rt.nat.entries {
            let Some(p) = e.proto else { continue };
            let outside = e.outside.map(sock).unwrap_or_else(|| "---".into());
            let _ = writeln!(out, "{:<5}{:<22}{:<22}{:<22}{}", p.label(), sock(e.global), sock(e.local), outside, outside);
        }
        for e in self.rt.nat.entries.iter().filter(|e| e.proto.is_none()) {
            let _ = writeln!(out, "{:<5}{:<22}{:<22}{:<22}---", "---", e.global.0.to_string(), e.local.0.to_string(), "---");
        }
        for (local, global) in &self.nat.statics {
            let _ = writeln!(out, "{:<5}{:<22}{:<22}{:<22}---", "---", global.to_string(), local.to_string(), "---");
        }
        out
    }

    pub fn show_ip_nat_statistics(&mut self, now: u64) -> String {
        self.nat_expire(now);
        let dynamic = self.rt.nat.entries.iter().filter(|e| e.proto.is_some()).count();
        let total = self.rt.nat.entries.len() + self.nat.statics.len();
        let mut out = format!(
            "Total active translations: {total} ({} static, {} dynamic; {dynamic} extended)\n",
            self.nat.statics.len(),
            total - self.nat.statics.len()
        );
        let _ = writeln!(out, "Outside interfaces:\n  {}", self.nat.outside.join(", "));
        let _ = writeln!(out, "Inside interfaces:\n  {}", self.nat.inside.join(", "));
        let _ = writeln!(out, "Hits: {}  Misses: {}", self.rt.nat.hits, self.rt.nat.misses);
        out.push_str("Dynamic mappings:\n");
        for r in &self.nat.rules {
            let target = match &r.target {
                NatTarget::Pool(p) => format!("pool {p}"),
                NatTarget::Interface(i) => format!("interface {i}"),
            };
            let _ = writeln!(out, "-- Inside Source\n[Id: 1] access-list {} {target}{}", r.acl, if r.overload { " overload" } else { "" });
            if let NatTarget::Pool(name) = &r.target {
                if let Some(pool) = self.nat.pools.iter().find(|p| &p.name == name) {
                    let size = u32::from(pool.end) - u32::from(pool.start) + 1;
                    let used = self.rt.nat.entries.iter().filter(|e| e.proto.is_none() && pool.contains(e.global.0)).count();
                    let _ = writeln!(
                        out,
                        " pool {name}: netmask {}\n\tstart {} end {}\n\ttype generic, total addresses {size}, allocated {used}",
                        pool.mask, pool.start, pool.end
                    );
                }
            }
        }
        out
    }

    pub fn show_access_lists(&self) -> String {
        let mut out = String::new();
        for (n, entries) in &self.acls {
            let _ = writeln!(out, "Standard IP access list {n}");
            for (i, e) in entries.iter().enumerate() {
                let _ = writeln!(out, "    {} {}", (i + 1) * 10, e.text());
            }
        }
        out
    }

    pub(crate) fn nat_iface_config_lines(&self, iface: &str, out: &mut String) {
        if self.nat.inside.iter().any(|n| n == iface) {
            out.push_str(" ip nat inside\n");
        }
        if self.nat.outside.iter().any(|n| n == iface) {
            out.push_str(" ip nat outside\n");
        }
    }

    pub(crate) fn nat_config_lines(&self, out: &mut String) {
        for p in &self.nat.pools {
            let _ = writeln!(out, "ip nat pool {} {} {} netmask {}", p.name, p.start, p.end, p.mask);
        }
        for r in &self.nat.rules {
            let target = match &r.target {
                NatTarget::Pool(p) => format!("pool {p}"),
                NatTarget::Interface(i) => format!("interface {i}"),
            };
            let _ = writeln!(out, "ip nat inside source list {} {target}{}", r.acl, if r.overload { " overload" } else { "" });
        }
        for (l, g) in &self.nat.statics {
            let _ = writeln!(out, "ip nat inside source static {l} {g}");
        }
    }

    pub(crate) fn acl_config_lines(&self, out: &mut String) {
        if self.acls.is_empty() {
            return;
        }
        out.push_str("!\n");
        for (n, entries) in &self.acls {
            for e in entries {
                let _ = writeln!(out, "access-list {n} {}", e.text());
            }
        }
    }
}
