//! The firewall appliance (an ASA-style security device).
//!
//! It is a [`Router`] with an [`AsaConfig`]: the same ports, ARP, routing
//! table and ping, but packets crossing it follow firewall rules instead
//! of plain routing:
//!
//! * Every interface needs a name (`nameif inside`) and a security level
//!   (`security-level 100`; `inside` gets 100 and other names 0 by default).
//!   An interface without a name passes no traffic at all.
//! * A new connection may go from a higher security level to a lower one.
//!   Lower to higher is denied, equal levels too unless
//!   `same-security-traffic permit inter-interface`.
//! * `access-list NAME extended ...` + `access-group NAME in interface IF`
//!   replaces that rule for traffic entering IF: the list decides, and its
//!   end is an implicit deny.
//! * The firewall is stateful: a permitted TCP or UDP connection is put in
//!   the connection table (`show conn`) and its return traffic passes
//!   whatever the levels and lists say. ICMP is only tracked with
//!   `inspect icmp` in the global policy, as on the real appliance, so a
//!   ping from inside fails until ICMP is inspected or the echo replies
//!   are permitted by an access list.
//! * Object NAT: `object network NAME` + `subnet ...` +
//!   `nat (inside,outside) dynamic interface` (PAT to the outside address)
//!   or `nat (dmz,outside) static 203.0.113.10` (one to one).
//!   Translations show in `show xlate`.
//! * A DHCP server (`dhcpd address`, `dhcpd dns`, `dhcpd enable`).
//! * The appliance answers pings only on the interface they arrive on and
//!   does not decrement the TTL of forwarded packets.
//!
//! Drops are reported with log messages modelled on the appliance's
//! syslog ids (106001, 106023, ...); they show in the packet list as
//! FIREWALL events and go to `logging host` servers.

use crate::addr;
use crate::device::Action;
use crate::firewall::DROP_PREFIX;
use crate::nat::{NatEntry, NatProto};
use crate::packet::*;
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

pub const FIREWALL_MODEL: &str = "NF-5500";
pub const FIREWALL_PORT_COUNT: usize = 8;
pub const DEFAULT_HOSTNAME: &str = "firewall";
/// Idle timeouts of connections (the appliance's defaults are 1 h for
/// TCP, 2 min for UDP and 2 s for ICMP; ICMP is longer here because the
/// simulation slows packets down).
const TCP_IDLE_MS: u64 = 3_600_000;
const UDP_IDLE_MS: u64 = 120_000;
const ICMP_IDLE_MS: u64 = 10_000;
/// PAT translations are removed after 30 s without traffic.
const XLATE_IDLE_MS: u64 = 30_000;

/// Inspections of the default global policy.
pub const DEFAULT_INSPECTIONS: &[&str] =
    &["dns", "ftp", "h323", "rsh", "rtsp", "esmtp", "sqlnet", "skinny", "sunrpc", "xdmcp", "sip", "netbios", "tftp"];
/// What `inspect ?` offers.
pub const INSPECTIONS: &[&str] = &[
    "dns", "esmtp", "ftp", "h323", "http", "icmp", "netbios", "rsh", "rtsp", "sip", "skinny", "sqlnet", "sunrpc", "tftp",
    "xdmcp",
];

// ----- configuration -------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsaIface {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameif: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<u8>,
}

/// An address in an access list line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddrSpec {
    Any,
    Host(Ipv4Addr),
    Net(Ipv4Addr, Ipv4Addr),
    Object(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsaProto {
    Ip,
    Icmp,
    Tcp,
    Udp,
}

impl AsaProto {
    fn keyword(self) -> &'static str {
        match self {
            AsaProto::Ip => "ip",
            AsaProto::Icmp => "icmp",
            AsaProto::Tcp => "tcp",
            AsaProto::Udp => "udp",
        }
    }
}

/// One `access-list NAME extended permit|deny ...` line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsaAce {
    pub permit: bool,
    pub proto: AsaProto,
    pub src: AddrSpec,
    pub dst: AddrSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    /// ICMP type: `echo`, `echo-reply`, `unreachable`, `time-exceeded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp: Option<IcmpType>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsaAcl {
    pub name: String,
    pub lines: Vec<AsaAce>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatKind {
    /// PAT to the address of the mapped interface.
    DynamicInterface,
    /// One to one, to this address.
    Static(Ipv4Addr),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectNat {
    pub real_if: String,
    pub mapped_if: String,
    pub kind: NatKind,
}

/// `object network NAME`: a host or subnet, optionally with NAT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetObject {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<(Ipv4Addr, Ipv4Addr)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<ObjectNat>,
}

impl NetObject {
    fn contains(&self, ip: Ipv4Addr) -> bool {
        self.subnet.is_some_and(|(net, mask)| addr::network(ip, mask) == net)
    }
}

/// `dhcpd address A-B IF` + `dhcpd enable IF`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpdScope {
    pub iface: String,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    #[serde(default)]
    pub enabled: bool,
}

/// `telnet|ssh NETWORK MASK IF`: who may manage the appliance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MgmtHost {
    pub network: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub iface: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsaConfig {
    /// nameif and security level by interface name.
    #[serde(default)]
    pub ifaces: BTreeMap<String, AsaIface>,
    #[serde(default)]
    pub objects: Vec<NetObject>,
    #[serde(default)]
    pub acls: Vec<AsaAcl>,
    /// `access-group ACL in interface IF`: nameif -> list name.
    #[serde(default)]
    pub access_groups: BTreeMap<String, String>,
    #[serde(default)]
    pub same_security: bool,
    /// Inspections in `class inspection_default` of the global policy.
    #[serde(default = "default_inspections")]
    pub inspect: Vec<String>,
    #[serde(default)]
    pub dhcpd_dns: Option<Ipv4Addr>,
    #[serde(default)]
    pub dhcpd: Vec<DhcpdScope>,
    #[serde(default)]
    pub telnet_hosts: Vec<MgmtHost>,
    #[serde(default)]
    pub ssh_hosts: Vec<MgmtHost>,
}

fn default_inspections() -> Vec<String> {
    DEFAULT_INSPECTIONS.iter().map(|s| s.to_string()).collect()
}

impl Default for AsaConfig {
    fn default() -> Self {
        AsaConfig {
            ifaces: BTreeMap::new(),
            objects: Vec::new(),
            acls: Vec::new(),
            access_groups: BTreeMap::new(),
            same_security: false,
            inspect: default_inspections(),
            dhcpd_dns: None,
            dhcpd: Vec::new(),
            telnet_hosts: Vec::new(),
            ssh_hosts: Vec::new(),
        }
    }
}

impl AsaConfig {
    pub fn object(&self, name: &str) -> Option<&NetObject> {
        self.objects.iter().find(|o| o.name == name)
    }

    pub fn object_mut(&mut self, name: &str) -> usize {
        if let Some(i) = self.objects.iter().position(|o| o.name == name) {
            return i;
        }
        self.objects.push(NetObject { name: name.to_string(), subnet: None, nat: None });
        self.objects.len() - 1
    }

    pub fn acl(&self, name: &str) -> Option<&AsaAcl> {
        self.acls.iter().find(|a| a.name == name)
    }

    pub fn inspects(&self, what: &str) -> bool {
        self.inspect.iter().any(|i| i == what)
    }

    fn addr_matches(&self, spec: &AddrSpec, ip: Ipv4Addr) -> bool {
        match spec {
            AddrSpec::Any => true,
            AddrSpec::Host(h) => *h == ip,
            AddrSpec::Net(net, mask) => addr::network(ip, *mask) == *net,
            AddrSpec::Object(name) => self.object(name).is_some_and(|o| o.contains(ip)),
        }
    }

    /// Index of the first line of `acl` matching `pkt`.
    fn acl_match(&self, acl: &AsaAcl, pkt: &Ipv4Packet) -> Option<usize> {
        acl.lines.iter().position(|ace| {
            let proto_ok = match (ace.proto, &pkt.payload) {
                (AsaProto::Ip, _) => true,
                (AsaProto::Icmp, IpPayload::Icmp(m)) => ace.icmp.is_none_or(|t| t == m.kind),
                (AsaProto::Tcp, IpPayload::Tcp(t)) => ace.dst_port.is_none_or(|p| p == t.dst_port),
                (AsaProto::Udp, IpPayload::Udp(u)) => ace.dst_port.is_none_or(|p| p == u.dst_port),
                _ => false,
            };
            proto_ok && self.addr_matches(&ace.src, pkt.src) && self.addr_matches(&ace.dst, pkt.dst)
        })
    }
}

// ----- access list text ------------------------------------------------------

const PORTS: &[(&str, u16)] = &[
    ("ftp", 21),
    ("ssh", 22),
    ("telnet", 23),
    ("smtp", 25),
    ("domain", 53),
    ("bootps", 67),
    ("bootpc", 68),
    ("tftp", 69),
    ("www", 80),
    ("pop3", 110),
    ("ntp", 123),
    ("snmp", 161),
    ("https", 443),
    ("isakmp", 500),
    ("syslog", 514),
];

fn port_name(port: u16) -> String {
    PORTS.iter().find(|(_, p)| *p == port).map(|(n, _)| n.to_string()).unwrap_or_else(|| port.to_string())
}

fn parse_port(word: &str) -> Option<u16> {
    let w = word.to_ascii_lowercase();
    let w = if w == "http" { "www".to_string() } else { w };
    PORTS.iter().find(|(n, _)| *n == w).map(|(_, p)| *p).or_else(|| w.parse().ok())
}

fn icmp_keyword(t: IcmpType) -> &'static str {
    match t {
        IcmpType::EchoRequest => "echo",
        IcmpType::EchoReply => "echo-reply",
        IcmpType::DestinationUnreachable => "unreachable",
        IcmpType::TimeExceeded => "time-exceeded",
    }
}

fn addr_text(spec: &AddrSpec) -> String {
    match spec {
        AddrSpec::Any => "any".into(),
        AddrSpec::Host(h) => format!("host {h}"),
        AddrSpec::Net(n, m) => format!("{n} {m}"),
        AddrSpec::Object(o) => format!("object {o}"),
    }
}

impl AsaAce {
    pub fn text(&self) -> String {
        let mut out = format!(
            "{} {} {} {}",
            if self.permit { "permit" } else { "deny" },
            self.proto.keyword(),
            addr_text(&self.src),
            addr_text(&self.dst)
        );
        if let Some(p) = self.dst_port {
            let _ = write!(out, " eq {}", port_name(p));
        }
        if let Some(t) = self.icmp {
            let _ = write!(out, " {}", icmp_keyword(t));
        }
        out
    }
}

/// Parses `permit tcp any host 10.0.0.5 eq www` (what follows `extended`).
pub fn parse_ace(text: &str, config: &AsaConfig) -> Result<AsaAce, String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let bad = |w: &str| format!("ERROR: % Invalid input detected at '{w}'");
    let mut at = 0;
    let next = |at: &mut usize| -> Option<&str> {
        let w = words.get(*at).copied();
        *at += 1;
        w
    };
    let permit = match next(&mut at).map(|w| w.to_ascii_lowercase()) {
        Some(w) if w == "permit" => true,
        Some(w) if w == "deny" => false,
        Some(w) => return Err(bad(&w)),
        None => return Err("ERROR: % Incomplete command".into()),
    };
    let proto = match next(&mut at).map(|w| w.to_ascii_lowercase()).as_deref() {
        Some("ip") => AsaProto::Ip,
        Some("icmp") => AsaProto::Icmp,
        Some("tcp") => AsaProto::Tcp,
        Some("udp") => AsaProto::Udp,
        Some(w) => return Err(bad(w)),
        None => return Err("ERROR: % Incomplete command".into()),
    };
    let address = |at: &mut usize| -> Result<AddrSpec, String> {
        let w = words.get(*at).ok_or("ERROR: % Incomplete command")?.to_ascii_lowercase();
        *at += 1;
        match w.as_str() {
            "any" | "any4" => Ok(AddrSpec::Any),
            "host" => {
                let ip = words.get(*at).and_then(|w| w.parse().ok()).ok_or_else(|| bad("host"))?;
                *at += 1;
                Ok(AddrSpec::Host(ip))
            }
            "object" => {
                let name = words.get(*at).ok_or("ERROR: % Incomplete command")?.to_string();
                *at += 1;
                if config.object(&name).is_none() {
                    return Err(format!("ERROR: specified object ({name}) does not exist"));
                }
                Ok(AddrSpec::Object(name))
            }
            _ => {
                let ip: Ipv4Addr = w.parse().map_err(|_| bad(&w))?;
                let mask: Ipv4Addr = words.get(*at).and_then(|w| w.parse().ok()).ok_or_else(|| bad(&w))?;
                *at += 1;
                if addr::mask_to_prefix(mask).is_none() {
                    return Err(format!("ERROR: {mask} is not a valid netmask"));
                }
                if addr::network(ip, mask) != ip {
                    return Err("ERROR: IP address,mask doesn't pair".into());
                }
                Ok(AddrSpec::Net(ip, mask))
            }
        }
    };
    let src = address(&mut at)?;
    let dst = address(&mut at)?;
    let mut ace = AsaAce { permit, proto, src, dst, dst_port: None, icmp: None };
    while let Some(w) = next(&mut at) {
        match (proto, w.to_ascii_lowercase().as_str()) {
            (AsaProto::Tcp | AsaProto::Udp, "eq") => {
                let p = next(&mut at).ok_or("ERROR: % Incomplete command")?;
                ace.dst_port = Some(parse_port(p).ok_or_else(|| bad(p))?);
            }
            (AsaProto::Icmp, "echo") => ace.icmp = Some(IcmpType::EchoRequest),
            (AsaProto::Icmp, "echo-reply") => ace.icmp = Some(IcmpType::EchoReply),
            (AsaProto::Icmp, "unreachable") => ace.icmp = Some(IcmpType::DestinationUnreachable),
            (AsaProto::Icmp, "time-exceeded") => ace.icmp = Some(IcmpType::TimeExceeded),
            _ => return Err(bad(w)),
        }
    }
    Ok(ace)
}

// ----- runtime ---------------------------------------------------------------

/// One entry of the connection table.
#[derive(Clone, Debug)]
pub struct Conn {
    pub proto: NatProto,
    /// Interface (nameif) and real address of the side that opened it.
    pub init_if: String,
    pub init: (Ipv4Addr, u16),
    /// Interface and address of the other side.
    pub resp_if: String,
    pub resp: (Ipv4Addr, u16),
    pub bytes: u64,
    pub last_used: u64,
    /// The other side answered (TCP: SYN-ACK seen).
    pub answered: bool,
}

#[derive(Debug, Default)]
pub struct AsaRuntime {
    pub conns: Vec<Conn>,
    pub most_conns: usize,
    pub most_xlates: usize,
    /// Matches per (access list, line index).
    pub hits: BTreeMap<(String, usize), u64>,
    /// Packets waiting for ARP (the appliance queues them instead of
    /// dropping the first one like a router): (interface, next hop, packet).
    pub arp_hold: Vec<(usize, Ipv4Addr, Ipv4Packet)>,
}

/// Packets the firewall holds while ARP resolves.
const ARP_HOLD_LIMIT: usize = 32;

fn flow(pkt: &Ipv4Packet) -> Option<(NatProto, u16, u16)> {
    match &pkt.payload {
        IpPayload::Icmp(m) => Some((NatProto::Icmp, m.id, m.id)),
        IpPayload::Udp(u) => Some((NatProto::Udp, u.src_port, u.dst_port)),
        IpPayload::Tcp(t) => Some((NatProto::Tcp, t.src_port, t.dst_port)),
        _ => None,
    }
}

fn payload_len(pkt: &Ipv4Packet) -> u64 {
    match &pkt.payload {
        IpPayload::Tcp(t) => t.http.as_ref().map(|h| h.len() as u64).unwrap_or(0) + t.app.as_ref().map(|a| a.len()).unwrap_or(0),
        IpPayload::Icmp(_) => 32,
        IpPayload::Udp(_) => 64,
        _ => 0,
    }
}

fn proto_label(proto: NatProto) -> &'static str {
    match proto {
        NatProto::Icmp => "icmp",
        NatProto::Udp => "udp",
        NatProto::Tcp => "tcp",
    }
}

fn idle_limit(proto: NatProto) -> u64 {
    match proto {
        NatProto::Icmp => ICMP_IDLE_MS,
        NatProto::Udp => UDP_IDLE_MS,
        NatProto::Tcp => TCP_IDLE_MS,
    }
}

/// `0:00:03` as the appliance prints idle times.
fn idle_text(ms: u64) -> String {
    let s = ms / 1000;
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// Why a packet was not allowed through.
struct Denied {
    /// Shown in the packet list.
    reason: String,
    /// Log message (`%FW-4-106023: ...`).
    log: String,
}

impl Router {
    pub fn is_firewall(&self) -> bool {
        self.asa.is_some()
    }

    /// The firewall appliance: eight ports, all shut down and unnamed.
    pub fn new_firewall(mut next_mac: impl FnMut() -> crate::addr::MacAddr) -> Self {
        let mut fw = Router::new(&mut next_mac);
        fw.interfaces = crate::interface::make_ports("GigabitEthernet1/", 1..=FIREWALL_PORT_COUNT, false, &mut next_mac);
        fw.shell.hostname = DEFAULT_HOSTNAME.into();
        fw.asa = Some(Box::default());
        fw
    }

    /// `nameif` of an interface.
    pub fn nameif(&self, iface: usize) -> Option<&str> {
        let asa = self.asa.as_ref()?;
        asa.ifaces.get(&self.interfaces.get(iface)?.name)?.nameif.as_deref()
    }

    pub fn security_level(&self, iface: usize) -> u8 {
        let Some(asa) = self.asa.as_ref() else { return 0 };
        asa.ifaces.get(&self.interfaces[iface].name).and_then(|i| i.security).unwrap_or(0)
    }

    /// Interface index of a nameif.
    pub fn iface_by_nameif(&self, nameif: &str) -> Option<usize> {
        (0..self.interfaces.len()).find(|&i| self.nameif(i) == Some(nameif))
    }

    /// May `src` open a Telnet (port 23) or SSH (22) session to the
    /// appliance through interface `iface`? Routers always say yes (their
    /// lines decide).
    pub fn mgmt_host_allowed(&self, iface: usize, port: u16, src: Ipv4Addr) -> bool {
        let Some(asa) = self.asa.as_ref() else { return true };
        let Some(name) = self.nameif(iface) else { return false };
        let hosts = if port == 22 { &asa.ssh_hosts } else { &asa.telnet_hosts };
        hosts.iter().any(|h| h.iface == name && addr::network(src, h.mask) == addr::network(h.network, h.mask))
    }

    /// Rebuilds the DHCP server pools from the `dhcpd` settings.
    pub fn asa_sync_dhcp(&mut self) {
        let Some(asa) = self.asa.as_ref() else { return };
        let mut server = crate::dhcp::DhcpServer { bindings: std::mem::take(&mut self.dhcp.bindings), ..Default::default() };
        for scope in asa.dhcpd.iter().filter(|s| s.enabled) {
            let Some(i) = self.iface_by_nameif(&scope.iface) else { continue };
            let Some(a) = self.interfaces[i].addr else { continue };
            let p = server.pool_index(&format!("dhcpd-{}", scope.iface));
            server.pools[p].network = Some((a.network(), a.mask));
            server.pools[p].default_router = Some(a.ip);
            server.pools[p].dns_server = asa.dhcpd_dns;
            // Everything outside the range is excluded.
            let first = u32::from(a.network()) + 1;
            let last = u32::from(addr::broadcast(a.ip, a.mask)).saturating_sub(1);
            let (start, end) = (u32::from(scope.start), u32::from(scope.end));
            if start > first {
                server.excluded.push((Ipv4Addr::from(first), Ipv4Addr::from(start - 1)));
            }
            if end < last {
                server.excluded.push((Ipv4Addr::from(end + 1), Ipv4Addr::from(last)));
            }
        }
        self.dhcp = server;
    }

    fn asa_expire(&mut self, now: u64) {
        self.rt.asa.conns.retain(|c| now.saturating_sub(c.last_used) < idle_limit(c.proto));
        self.rt.nat.entries.retain(|e| {
            let limit = if e.proto.is_some() { XLATE_IDLE_MS } else { u64::MAX };
            now.saturating_sub(e.last_used) < limit
        });
    }

    pub fn asa_tick(&mut self, now: u64) {
        if self.asa.is_some() {
            self.asa_expire(now);
        }
    }

    /// Object NAT rule for a packet from `in_if` to `out_if` with real
    /// source `src`.
    fn object_nat_for(&self, in_if: &str, out_if: &str, src: Ipv4Addr) -> Option<NatKind> {
        let asa = self.asa.as_ref()?;
        // As on the appliance: static rules before dynamic ones, then the
        // most specific object.
        asa.objects
            .iter()
            .filter_map(|o| {
                let nat = o.nat.as_ref()?;
                let (_, mask) = o.subnet?;
                (nat.real_if == in_if && nat.mapped_if == out_if && o.contains(src)).then_some((nat, u32::from(mask)))
            })
            .max_by_key(|(nat, mask)| (matches!(nat.kind, NatKind::Static(_)), *mask))
            .map(|(nat, _)| nat.kind.clone())
    }

    /// Proxy ARP: the firewall answers for static NAT addresses mapped to
    /// `iface` (`nat (dmz,outside) static 203.0.113.10`).
    pub fn asa_owns_mapped(&self, iface: usize, ip: Ipv4Addr) -> bool {
        let (Some(asa), Some(name)) = (self.asa.as_ref(), self.nameif(iface)) else { return false };
        asa.objects.iter().any(|o| {
            matches!(&o.nat, Some(ObjectNat { mapped_if, kind: NatKind::Static(mapped), .. }) if mapped_if == name && *mapped == ip)
        })
    }

    /// A packet arriving on `iface` whose destination is a mapped address:
    /// translate it back to the real one.
    fn asa_untranslate(&mut self, iface: usize, pkt: &mut Ipv4Packet, now: u64) {
        let Some((proto, _, dport)) = flow(pkt) else { return };
        let global = (pkt.dst, dport);
        if let Some(e) = self.rt.nat.entries.iter_mut().find(|e| e.proto == Some(proto) && e.global == global) {
            e.last_used = now;
            let (ip, port) = e.local;
            crate::nat::rewrite_dst(pkt, ip, port);
            return;
        }
        // Static object NAT works in both directions.
        let Some(name) = self.nameif(iface).map(str::to_string) else { return };
        let Some(asa) = self.asa.as_ref() else { return };
        let real = asa.objects.iter().find_map(|o| match (&o.nat, o.subnet) {
            (Some(ObjectNat { mapped_if, kind: NatKind::Static(mapped), .. }), Some((host, _))) if *mapped_if == name && *mapped == pkt.dst => {
                Some(host)
            }
            _ => None,
        });
        if let Some(real) = real {
            pkt.dst = real;
        }
    }

    /// Translates the source of a packet leaving `out_if` (dynamic PAT or
    /// static object NAT).
    fn asa_translate(&mut self, in_if: &str, out: usize, pkt: &mut Ipv4Packet, now: u64) {
        let Some(out_if) = self.nameif(out).map(str::to_string) else { return };
        let Some(kind) = self.object_nat_for(in_if, &out_if, pkt.src) else { return };
        let Some((proto, sport, dport)) = flow(pkt) else { return };
        let local = (pkt.src, sport);
        let global = match kind {
            NatKind::Static(mapped) => (mapped, sport),
            NatKind::DynamicInterface => {
                if let Some(e) = self.rt.nat.entries.iter_mut().find(|e| e.proto == Some(proto) && e.local == local) {
                    e.last_used = now;
                    let g = e.global;
                    crate::nat::rewrite_src(pkt, g.0, g.1);
                    return;
                }
                let Some(ip) = self.interfaces[out].addr.map(|a| a.ip) else { return };
                let taken = |p: u16, r: &Router| r.rt.nat.entries.iter().any(|e| e.proto == Some(proto) && e.global == (ip, p));
                let port = if taken(sport, self) { (1024..=u16::MAX).find(|p| !taken(*p, self)).unwrap_or(sport) } else { sport };
                (ip, port)
            }
        };
        if !self.rt.nat.entries.iter().any(|e| e.proto == Some(proto) && e.local == local) {
            self.rt.nat.entries.push(NatEntry { proto: Some(proto), local, global, outside: Some((pkt.dst, dport)), last_used: now });
            self.rt.asa.most_xlates = self.rt.asa.most_xlates.max(self.rt.nat.entries.len());
        }
        crate::nat::rewrite_src(pkt, global.0, global.1);
    }

    /// Index of the connection a packet belongs to (either direction).
    fn conn_of(&self, pkt: &Ipv4Packet) -> Option<usize> {
        let (proto, sport, dport) = flow(pkt)?;
        let (src, dst) = ((pkt.src, sport), (pkt.dst, dport));
        self.rt.asa.conns.iter().position(|c| {
            c.proto == proto && ((c.init == src && c.resp == dst) || (c.init == dst && c.resp == src))
        })
    }

    /// Security policy for a new connection from `in_if` to `out_if`.
    fn asa_policy(&mut self, in_if: usize, out_if: usize, pkt: &Ipv4Packet) -> Result<(), Denied> {
        let (Some(in_name), Some(out_name)) = (self.nameif(in_if), self.nameif(out_if)) else {
            return Err(Denied { reason: format!("{DROP_PREFIX}: interface has no nameif"), log: String::new() });
        };
        let (in_name, out_name) = (in_name.to_string(), out_name.to_string());
        let asa = self.asa.as_ref().expect("firewall");
        let (proto, sport, dport) = flow(pkt).unwrap_or((NatProto::Tcp, 0, 0));
        let describe = |what: &str| {
            format!(
                "Deny {what} src {in_name}:{}/{sport} dst {out_name}:{}/{dport}",
                pkt.src, pkt.dst
            )
        };
        if let Some(acl_name) = asa.access_groups.get(&in_name).cloned() {
            if let Some(acl) = asa.acl(&acl_name) {
                let hit = asa.acl_match(acl, pkt);
                if let Some(line) = hit {
                    *self.rt.asa.hits.entry((acl_name.clone(), line)).or_default() += 1;
                }
                let asa = self.asa.as_ref().expect("firewall");
                let permit = hit.is_some_and(|l| asa.acl(&acl_name).is_some_and(|a| a.lines[l].permit));
                if permit {
                    return Ok(());
                }
                let text = describe(proto_label(proto));
                return Err(Denied {
                    reason: format!("{DROP_PREFIX}: {text} by access-group \"{acl_name}\""),
                    log: format!("%FW-4-106023: {text} by access-group \"{acl_name}\" [0x0, 0x0]"),
                });
            }
        }
        let (lin, lout) = (self.security_level(in_if), self.security_level(out_if));
        let asa = self.asa.as_ref().expect("firewall");
        if lin > lout || (lin == lout && asa.same_security) {
            return Ok(());
        }
        let text = if lin == lout {
            format!("{} (same security level {lin}, no same-security-traffic)", describe(proto_label(proto)))
        } else {
            format!("{} (security level {lin} → {lout}, no access-group)", describe(proto_label(proto)))
        };
        let log = match proto {
            NatProto::Tcp => format!("%FW-2-106001: Inbound TCP connection denied from {}/{sport} to {}/{dport} flags SYN on interface {in_name}", pkt.src, pkt.dst),
            NatProto::Udp => format!("%FW-2-106006: Deny inbound UDP from {}/{sport} to {}/{dport} on interface {in_name}", pkt.src, pkt.dst),
            NatProto::Icmp => format!("%FW-3-106014: Deny inbound icmp src {in_name}:{} dst {out_name}:{} (type {}, code 0)", pkt.src, pkt.dst, icmp_type(pkt)),
        };
        Err(Denied { reason: format!("{DROP_PREFIX}: {text}"), log })
    }

    /// Handles a unicast IPv4 packet on the firewall (see the module docs).
    pub(crate) fn asa_handle_ipv4(&mut self, iface: usize, src_mac: crate::addr::MacAddr, pkt: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        if self.nameif(iface).is_none() {
            return;
        }
        if pkt.dst == Ipv4Addr::BROADCAST {
            self.deliver_to_box(iface, src_mac, pkt, now, actions);
            return;
        }
        let mut real = pkt.clone();
        self.asa_untranslate(iface, &mut real, now);
        if self.owns_ip(real.dst) {
            // To the box: only on the interface the packet came in on.
            if self.interfaces[iface].addr.is_some_and(|a| a.ip == real.dst) {
                self.deliver_to_box(iface, src_mac, real, now, actions);
            }
            return;
        }
        let Some((out, next_hop)) = self.resolve_next_hop(real.dst) else {
            actions.push(Action::Log(format!("%FW-6-110003: Routing failed to locate next hop for {} from {}:{} to {}", proto_of(&real), self.nameif(iface).unwrap_or(""), real.src, real.dst)));
            return;
        };
        if out == iface {
            return;
        }
        let in_name = self.nameif(iface).unwrap_or_default().to_string();
        match self.conn_of(&real) {
            Some(c) => {
                let conn = &mut self.rt.asa.conns[c];
                conn.last_used = now;
                conn.bytes += payload_len(&real);
                if real.src == conn.resp.0 {
                    conn.answered = true;
                }
            }
            None => {
                if let Err(denied) = self.asa_policy(iface, out, &real) {
                    let frame = Frame::new(src_mac, self.interfaces[iface].mac, FramePayload::Ipv4(pkt));
                    actions.push(Action::Dropped { iface, frame, reason: denied.reason });
                    if !denied.log.is_empty() {
                        actions.push(Action::Log(denied.log));
                    }
                    return;
                }
                self.asa_open_conn(&in_name, out, &real, now, actions);
            }
        }
        let mut forwarded = real;
        self.asa_translate(&in_name, out, &mut forwarded, now);
        if self.send_ip_via(out, next_hop, forwarded.clone(), actions) == crate::router::SendOutcome::ArpPending
            && self.rt.asa.arp_hold.len() < ARP_HOLD_LIMIT
        {
            self.rt.asa.arp_hold.push((out, next_hop, forwarded));
        }
    }

    /// ARP resolved `ip`: send what was waiting for it.
    pub(crate) fn asa_arp_resolved(&mut self, ip: Ipv4Addr, actions: &mut Vec<Action>) {
        if self.rt.asa.arp_hold.is_empty() {
            return;
        }
        let (ready, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.rt.asa.arp_hold).into_iter().partition(|(_, hop, _)| *hop == ip);
        self.rt.asa.arp_hold = rest;
        for (iface, hop, pkt) in ready {
            self.send_ip_via(iface, hop, pkt, actions);
        }
    }

    /// Adds a permitted packet's connection to the table (ICMP only with
    /// `inspect icmp`, and only for echo requests).
    fn asa_open_conn(&mut self, in_name: &str, out: usize, pkt: &Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        let Some((proto, sport, dport)) = flow(pkt) else { return };
        let tracked = match &pkt.payload {
            IpPayload::Icmp(m) => m.kind == IcmpType::EchoRequest && self.asa.as_ref().is_some_and(|a| a.inspects("icmp")),
            IpPayload::Tcp(t) => t.flags.syn && !t.flags.ack,
            _ => true,
        };
        if !tracked {
            return;
        }
        let out_name = self.nameif(out).unwrap_or_default().to_string();
        let inbound = self.iface_by_nameif(in_name).is_some_and(|i| self.security_level(i) < self.security_level(out));
        let id = self.rt.asa.conns.len() + 1;
        let label = match proto {
            NatProto::Tcp => "TCP",
            NatProto::Udp => "UDP",
            NatProto::Icmp => "ICMP",
        };
        let text = if inbound {
            format!("%FW-6-302013: Built inbound {label} connection {id} for {in_name}:{}/{sport} to {out_name}:{}/{dport}", pkt.src, pkt.dst)
        } else {
            format!("%FW-6-302013: Built outbound {label} connection {id} for {out_name}:{}/{dport} to {in_name}:{}/{sport}", pkt.dst, pkt.src)
        };
        actions.push(Action::Log(text));
        self.rt.asa.conns.push(Conn {
            proto,
            init_if: in_name.to_string(),
            init: (pkt.src, sport),
            resp_if: out_name,
            resp: (pkt.dst, dport),
            bytes: payload_len(pkt),
            last_used: now,
            answered: false,
        });
        self.rt.asa.most_conns = self.rt.asa.most_conns.max(self.rt.asa.conns.len());
    }

    /// Traffic for the appliance itself: pings, DHCP, management.
    fn deliver_to_box(&mut self, iface: usize, src_mac: crate::addr::MacAddr, pkt: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        self.deliver_local(iface, src_mac, pkt, now, actions);
    }

    // ----- show ----------------------------------------------------------

    pub fn show_conn(&mut self, now: u64) -> String {
        self.asa_expire(now);
        let conns = &self.rt.asa.conns;
        let mut out = format!("{} in use, {} most used\n", conns.len(), self.rt.asa.most_conns);
        for c in conns {
            let idle = idle_text(now.saturating_sub(c.last_used));
            match c.proto {
                NatProto::Tcp => {
                    let flags = if c.answered { "UIO" } else { "saA" };
                    let _ = writeln!(
                        out,
                        "TCP {} {}:{} {} {}:{}, idle {idle}, bytes {}, flags {flags}",
                        c.resp_if, c.resp.0, c.resp.1, c.init_if, c.init.0, c.init.1, c.bytes
                    );
                }
                NatProto::Udp => {
                    let _ = writeln!(
                        out,
                        "UDP {} {}:{} {} {}:{}, idle {idle}, bytes {}, flags -",
                        c.resp_if, c.resp.0, c.resp.1, c.init_if, c.init.0, c.init.1, c.bytes
                    );
                }
                NatProto::Icmp => {
                    let _ = writeln!(
                        out,
                        "ICMP {} {}:0 {} {}:{}, idle {idle}, bytes {}",
                        c.resp_if, c.resp.0, c.init_if, c.init.0, c.init.1, c.bytes
                    );
                }
            }
        }
        out
    }

    pub fn clear_conn(&mut self) {
        self.rt.asa.conns.clear();
    }

    pub fn show_xlate(&mut self, now: u64) -> String {
        self.asa_expire(now);
        let entries = &self.rt.nat.entries;
        let mut out = format!(
            "{} in use, {} most used\nFlags: D - DNS, e - extended, I - identity, i - dynamic, r - portmap,\n       s - static, T - twice, N - net-to-net\n",
            entries.len(),
            self.rt.asa.most_xlates
        );
        let real_if = |ip: Ipv4Addr| {
            (0..self.interfaces.len())
                .find(|&i| self.interfaces[i].addr.is_some_and(|a| a.contains(ip)))
                .and_then(|i| self.nameif(i))
                .unwrap_or("?")
                .to_string()
        };
        let mapped_if = |ip: Ipv4Addr| {
            (0..self.interfaces.len())
                .find(|&i| self.interfaces[i].addr.is_some_and(|a| a.contains(ip)))
                .and_then(|i| self.nameif(i))
                .unwrap_or("outside")
                .to_string()
        };
        for e in entries {
            let Some(proto) = e.proto else { continue };
            let label = match proto {
                NatProto::Tcp => "TCP",
                NatProto::Udp => "UDP",
                NatProto::Icmp => "ICMP",
            };
            let idle = idle_text(now.saturating_sub(e.last_used));
            let _ = writeln!(
                out,
                "{label} PAT from {}:{}/{} to {}:{}/{} flags ri idle {idle} timeout 0:00:30",
                real_if(e.local.0),
                e.local.0,
                e.local.1,
                mapped_if(e.global.0),
                e.global.0,
                e.global.1
            );
        }
        out
    }

    pub fn clear_xlate(&mut self) {
        self.rt.nat.entries.clear();
    }

    pub fn show_nameif(&self) -> String {
        let mut out = String::from("Interface                Name                     Security\n");
        for (i, ifc) in self.interfaces.iter().enumerate() {
            if let Some(name) = self.nameif(i) {
                let _ = writeln!(out, "{:<25}{:<25}{:>3}", ifc.name, name, self.security_level(i));
            }
        }
        out
    }

    pub fn show_interface_ip_brief(&self) -> String {
        let mut out = String::from("Interface                  IP-Address      OK? Method Status                Protocol\n");
        for ifc in &self.interfaces {
            let ip = ifc.addr.map(|a| a.ip.to_string()).unwrap_or_else(|| "unassigned".into());
            let (status, proto) = if !ifc.admin_up {
                ("administratively down", "down")
            } else if ifc.oper_up {
                ("up", "up")
            } else {
                ("down", "down")
            };
            let _ = writeln!(out, "{:<27}{:<16}YES {:<7}{:<22}{proto}", ifc.name, ip, if ifc.addr.is_some() { "manual" } else { "unset" }, status);
        }
        out
    }

    /// `show route`: like `show ip route` with nameifs.
    pub fn show_route(&self) -> String {
        let mut out = String::from(
            "\nCodes: L - local, C - connected, S - static, R - RIP, O - OSPF\n       * - candidate default\n\n",
        );
        let routes = self.routing_table();
        let gateway = routes
            .iter()
            .find(|r| r.network == Ipv4Addr::UNSPECIFIED && r.mask == Ipv4Addr::UNSPECIFIED)
            .and_then(|r| r.next_hop)
            .map(|nh| format!("Gateway of last resort is {nh} to network 0.0.0.0\n\n"))
            .unwrap_or_else(|| "Gateway of last resort is not set\n\n".into());
        out.push_str(&gateway);
        for r in routes {
            let name = |i: usize| self.nameif(i).unwrap_or("").to_string();
            let line = match r.source {
                crate::router::RouteSource::Connected => {
                    format!("C        {} {} is directly connected, {}", r.network, r.mask, name(r.iface.unwrap_or(0)))
                }
                crate::router::RouteSource::Local => {
                    format!("L        {} {} is directly connected, {}", r.network, r.mask, name(r.iface.unwrap_or(0)))
                }
                _ => {
                    let nh = r.next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let via = self.resolve_next_hop(nh).map(|(i, _)| name(i)).unwrap_or_default();
                    let star = if r.mask == Ipv4Addr::UNSPECIFIED { "*" } else { " " };
                    format!("S{star}       {} {} [1/0] via {nh}, {via}", r.network, r.mask)
                }
            };
            let _ = writeln!(out, "{line}");
        }
        out.push('\n');
        out
    }

    pub fn show_asa_access_list(&self) -> String {
        let Some(asa) = self.asa.as_ref() else { return String::new() };
        let mut out = String::from("access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)\n            alert-interval 300\n");
        for acl in &asa.acls {
            let _ = writeln!(out, "access-list {}; {} elements; name hash: 0x{:08x}", acl.name, acl.lines.len(), hash(&acl.name));
            for (i, line) in acl.lines.iter().enumerate() {
                let hits = self.rt.asa.hits.get(&(acl.name.clone(), i)).copied().unwrap_or(0);
                let _ = writeln!(out, "access-list {} line {} extended {} (hitcnt={hits})", acl.name, i + 1, line.text());
            }
        }
        out
    }

    pub fn show_nat(&self) -> String {
        let Some(asa) = self.asa.as_ref() else { return String::new() };
        let mut out = String::new();
        let mut n = 0;
        for o in &asa.objects {
            let Some(nat) = &o.nat else { continue };
            n += 1;
            let kind = match &nat.kind {
                NatKind::DynamicInterface => "dynamic interface".to_string(),
                NatKind::Static(ip) => format!("static {ip}"),
            };
            if n == 1 {
                out.push_str("\nAuto NAT Policies (Section 2)\n");
            }
            let _ = writeln!(out, "{n} ({},{}) source {kind}  translate_hits = 0, untranslate_hits = 0", nat.real_if, nat.mapped_if);
            let _ = writeln!(out, "    object network {}", o.name);
        }
        if n == 0 {
            out.push_str("No NAT policies configured.\n");
        }
        out
    }

    pub fn show_dhcpd_binding(&self) -> String {
        let mut out = String::from("\nIP address       Client Identifier        Lease expiration        Type\n\n");
        for b in &self.dhcp.bindings {
            let _ = writeln!(out, "{:<17}{:<25}{:<24}Automatic", b.ip.to_string(), format!("01{}", b.mac.to_string().replace([':', '.'], "")), "86400 seconds");
        }
        out
    }
}

fn hash(s: &str) -> u32 {
    s.bytes().fold(0x811c9dc5u32, |h, b| (h ^ b as u32).wrapping_mul(0x01000193))
}

fn icmp_type(pkt: &Ipv4Packet) -> u8 {
    match &pkt.payload {
        IpPayload::Icmp(m) => m.kind.number(),
        _ => 0,
    }
}

fn proto_of(pkt: &Ipv4Packet) -> &'static str {
    match &pkt.payload {
        IpPayload::Icmp(_) => "icmp",
        IpPayload::Tcp(_) => "tcp",
        IpPayload::Udp(_) => "udp",
        _ => "ip",
    }
}

pub fn boot_banner() -> String {
    format!(
        "Topolio {FIREWALL_MODEL} firewall appliance (simulated)\n\
         Security levels, stateful inspection, access lists, object NAT, DHCP server\n\n\
         {FIREWALL_PORT_COUNT} Gigabit Ethernet interfaces (GigabitEthernet1/1-1/{FIREWALL_PORT_COUNT}), all shut down\n\n\
         Type help or '?' for a list of available commands.\n\n"
    )
}
