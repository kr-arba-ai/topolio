//! IP access lists on routers and layer 3 switches.
//!
//! * Numbered lists: `access-list 1-99` (standard, source address only)
//!   and `access-list 100-199` (extended: protocol, source, destination,
//!   TCP/UDP ports, ICMP echo, `established`).
//! * Named lists: `ip access-list standard|extended NAME`, whose lines can
//!   be inserted by sequence number (`15 deny ...`) and removed (`no 15`).
//! * `ip access-group <name|number> in|out` binds a list to an interface.
//!   Lines are checked top to bottom; the first match decides, and a list
//!   with no match ends in the implicit `deny any`. A list that does not
//!   exist permits everything, as on IOS.
//! * Inbound lists run before routing (and before NAT of outside traffic),
//!   outbound lists after routing and NAT, and only for packets the router
//!   forwards, never for packets it originates. Multicast routing protocol
//!   traffic (OSPF, RIP, HSRP hellos) is not filtered.
//! * A denied packet is dropped, shows up as a `DROP` event in the packet
//!   list, and the sender of an ICMP echo gets "destination unreachable"
//!   (IOS sends administratively-prohibited).
//!
//! Every line counts its matches (`show access-lists`,
//! `clear access-list counters`).

use crate::packet::*;
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

// ----- one line of a list --------------------------------------------------

/// Protocol of an extended line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclProto {
    Ip,
    Icmp,
    Tcp,
    Udp,
    /// GRE tunnel packets (protocol 47), used to pick GRE for IPsec.
    Gre,
    /// IPsec ESP (protocol 50).
    Esp,
}

impl AclProto {
    fn keyword(self) -> &'static str {
        match self {
            AclProto::Ip => "ip",
            AclProto::Icmp => "icmp",
            AclProto::Tcp => "tcp",
            AclProto::Udp => "udp",
            AclProto::Gre => "gre",
            AclProto::Esp => "esp",
        }
    }

    /// IP protocol number (0 stands for "any IP").
    pub fn number(self) -> u8 {
        match self {
            AclProto::Ip => 0,
            AclProto::Icmp => 1,
            AclProto::Tcp => 6,
            AclProto::Udp => 17,
            AclProto::Gre => 47,
            AclProto::Esp => 50,
        }
    }
}

/// `eq 80`, `gt 1023`, `range 20 21`, ...
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortOp {
    Eq(u16),
    Neq(u16),
    Gt(u16),
    Lt(u16),
    Range(u16, u16),
}

impl PortOp {
    fn matches(self, port: u16) -> bool {
        match self {
            PortOp::Eq(p) => port == p,
            PortOp::Neq(p) => port != p,
            PortOp::Gt(p) => port > p,
            PortOp::Lt(p) => port < p,
            PortOp::Range(a, b) => (a..=b).contains(&port),
        }
    }

    fn text(self) -> String {
        match self {
            PortOp::Eq(p) => format!("eq {}", port_name(p)),
            PortOp::Neq(p) => format!("neq {}", port_name(p)),
            PortOp::Gt(p) => format!("gt {}", port_name(p)),
            PortOp::Lt(p) => format!("lt {}", port_name(p)),
            PortOp::Range(a, b) => format!("range {} {}", port_name(a), port_name(b)),
        }
    }
}

/// Port names IOS accepts and prints.
const PORT_NAMES: &[(&str, u16)] = &[
    ("ftp", 21),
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
    ("isakmp", 500),
    ("rip", 520),
];

fn port_name(port: u16) -> String {
    PORT_NAMES.iter().find(|(_, p)| *p == port).map(|(n, _)| n.to_string()).unwrap_or_else(|| port.to_string())
}

fn parse_port(word: &str) -> Option<u16> {
    let word = word.to_ascii_lowercase();
    let alias = match word.as_str() {
        "http" => "www",
        "dns" => "domain",
        other => other,
    };
    PORT_NAMES.iter().find(|(n, _)| *n == alias).map(|(_, p)| *p).or_else(|| word.parse().ok())
}

/// ICMP message types an extended line can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IcmpMatch {
    Echo,
    EchoReply,
    Unreachable,
    TimeExceeded,
}

impl IcmpMatch {
    fn keyword(self) -> &'static str {
        match self {
            IcmpMatch::Echo => "echo",
            IcmpMatch::EchoReply => "echo-reply",
            IcmpMatch::Unreachable => "unreachable",
            IcmpMatch::TimeExceeded => "time-exceeded",
        }
    }

    fn matches(self, kind: IcmpType) -> bool {
        matches!(
            (self, kind),
            (IcmpMatch::Echo, IcmpType::EchoRequest)
                | (IcmpMatch::EchoReply, IcmpType::EchoReply)
                | (IcmpMatch::Unreachable, IcmpType::DestinationUnreachable)
                | (IcmpMatch::TimeExceeded, IcmpType::TimeExceeded)
        )
    }
}

/// The parts only an extended line has. The source address of the line is
/// kept in [`AclEntry::network`] and [`AclEntry::wildcard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtMatch {
    pub proto: AclProto,
    pub dst: Ipv4Addr,
    pub dst_wildcard: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<PortOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<PortOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp: Option<IcmpMatch>,
    /// TCP `established`: the ACK or RST flag is set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub established: bool,
}

/// One line of an access list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    pub permit: bool,
    /// Source address (the only address of a standard line).
    pub network: Ipv4Addr,
    /// 255.255.255.255 = any, 0.0.0.0 = host.
    pub wildcard: Ipv4Addr,
    /// Extended lines only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<ExtMatch>,
    /// Sequence number (10, 20, ...); 0 in lists saved before they existed.
    #[serde(default)]
    pub seq: u32,
}

pub(crate) fn wildcard_matches(network: Ipv4Addr, wildcard: Ipv4Addr, ip: Ipv4Addr) -> bool {
    let care = !u32::from(wildcard);
    u32::from(ip) & care == u32::from(network) & care
}

fn address_text(network: Ipv4Addr, wildcard: Ipv4Addr) -> String {
    match u32::from(wildcard) {
        u32::MAX => "any".to_string(),
        0 => format!("host {network}"),
        _ => format!("{network} {wildcard}"),
    }
}

impl AclEntry {
    /// Standard match: the source address only (NAT uses this too).
    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        wildcard_matches(self.network, self.wildcard, ip)
    }

    /// Does the whole packet match this line?
    pub fn matches_packet(&self, pkt: &Ipv4Packet) -> bool {
        if !self.matches(pkt.src) {
            return false;
        }
        let Some(ext) = &self.ext else { return true };
        if !wildcard_matches(ext.dst, ext.dst_wildcard, pkt.dst) {
            return false;
        }
        match (&pkt.payload, ext.proto) {
            (_, AclProto::Ip) => true,
            (IpPayload::Icmp(msg), AclProto::Icmp) => ext.icmp.is_none_or(|m| m.matches(msg.kind)),
            (IpPayload::Tcp(t), AclProto::Tcp) => {
                ext.src_port.is_none_or(|op| op.matches(t.src_port))
                    && ext.dst_port.is_none_or(|op| op.matches(t.dst_port))
                    && (!ext.established || t.flags.ack || t.flags.rst)
            }
            (IpPayload::Udp(u), AclProto::Udp) => {
                ext.src_port.is_none_or(|op| op.matches(u.src_port)) && ext.dst_port.is_none_or(|op| op.matches(u.dst_port))
            }
            (IpPayload::Gre(_), AclProto::Gre) | (IpPayload::Esp(_), AclProto::Esp) => true,
            _ => false,
        }
    }

    /// `permit 192.168.1.0 0.0.0.255`, `deny tcp any host 10.0.0.1 eq www`.
    pub fn text(&self) -> String {
        let action = if self.permit { "permit" } else { "deny" };
        let Some(ext) = &self.ext else {
            return format!("{action} {}", address_text(self.network, self.wildcard));
        };
        let mut out = format!("{action} {} {}", ext.proto.keyword(), address_text(self.network, self.wildcard));
        if let Some(op) = ext.src_port {
            let _ = write!(out, " {}", op.text());
        }
        let _ = write!(out, " {}", address_text(ext.dst, ext.dst_wildcard));
        if let Some(op) = ext.dst_port {
            let _ = write!(out, " {}", op.text());
        }
        if let Some(m) = ext.icmp {
            let _ = write!(out, " {}", m.keyword());
        }
        if ext.established {
            out.push_str(" established");
        }
        out
    }
}

// ----- reading a line typed at the console ---------------------------------

/// Reads `any`, `host A.B.C.D` or `A.B.C.D [wildcard]` at `words[*at]`.
/// Extended lines need the wildcard; standard ones may leave it out.
fn parse_address(words: &[&str], at: &mut usize, wildcard_required: bool) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let word = *words.get(*at).ok_or("% Incomplete command.")?;
    *at += 1;
    match word.to_ascii_lowercase().as_str() {
        "any" => Ok((Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST)),
        "host" => {
            let ip = words.get(*at).ok_or("% Incomplete command.")?;
            *at += 1;
            let ip: Ipv4Addr = ip.parse().map_err(|_| format!("% Invalid input detected at '{ip}'"))?;
            Ok((ip, Ipv4Addr::UNSPECIFIED))
        }
        _ => {
            let ip: Ipv4Addr = word.parse().map_err(|_| format!("% Invalid input detected at '{word}'"))?;
            match words.get(*at).and_then(|w| w.parse::<Ipv4Addr>().ok()) {
                Some(wildcard) => {
                    *at += 1;
                    Ok((Ipv4Addr::from(u32::from(ip) & !u32::from(wildcard)), wildcard))
                }
                None if wildcard_required => {
                    Err(words.get(*at).map_or("% Incomplete command.".to_string(), |w| format!("% Invalid input detected at '{w}'")))
                }
                None => Ok((ip, Ipv4Addr::UNSPECIFIED)),
            }
        }
    }
}

/// `eq 80`, `range 20 21`, ... if the next word is a port operator.
fn parse_port_op(words: &[&str], at: &mut usize) -> Result<Option<PortOp>, String> {
    let Some(op) = words.get(*at).map(|w| w.to_ascii_lowercase()) else { return Ok(None) };
    if !["eq", "neq", "gt", "lt", "range"].contains(&op.as_str()) {
        return Ok(None);
    }
    *at += 1;
    let port = |at: &mut usize| -> Result<u16, String> {
        let word = words.get(*at).ok_or("% Incomplete command.")?;
        *at += 1;
        parse_port(word).ok_or(format!("% Invalid input detected at '{word}'"))
    };
    Ok(Some(match op.as_str() {
        "eq" => PortOp::Eq(port(at)?),
        "neq" => PortOp::Neq(port(at)?),
        "gt" => PortOp::Gt(port(at)?),
        "lt" => PortOp::Lt(port(at)?),
        _ => {
            let (a, b) = (port(at)?, port(at)?);
            if b < a {
                return Err("% Invalid range: the second port is lower than the first".into());
            }
            PortOp::Range(a, b)
        }
    }))
}

/// Reads the part of a line after `permit` / `deny`.
pub fn parse_entry(extended: bool, permit: bool, text: &str) -> Result<AclEntry, String> {
    let words: Vec<&str> = text.split_whitespace().filter(|w| !w.eq_ignore_ascii_case("log")).collect();
    let mut at = 0;
    if !extended {
        let (network, wildcard) = parse_address(&words, &mut at, false)?;
        if let Some(extra) = words.get(at) {
            return Err(format!("% Invalid input detected at '{extra}'"));
        }
        return Ok(AclEntry { permit, network, wildcard, ext: None, seq: 0 });
    }

    let proto_word = words.first().ok_or("% Incomplete command.")?.to_ascii_lowercase();
    let proto = match proto_word.as_str() {
        "ip" => AclProto::Ip,
        "icmp" => AclProto::Icmp,
        "tcp" => AclProto::Tcp,
        "udp" => AclProto::Udp,
        "gre" => AclProto::Gre,
        "esp" => AclProto::Esp,
        _ => return Err(format!("% Invalid input detected at '{proto_word}' (use ip, icmp, tcp, udp, gre or esp)")),
    };
    at += 1;
    let (network, wildcard) = parse_address(&words, &mut at, true)?;
    let ports_allowed = matches!(proto, AclProto::Tcp | AclProto::Udp);
    let src_port = if ports_allowed { parse_port_op(&words, &mut at)? } else { None };
    let (dst, dst_wildcard) = parse_address(&words, &mut at, true)?;
    let dst_port = if ports_allowed { parse_port_op(&words, &mut at)? } else { None };

    let mut icmp = None;
    let mut established = false;
    if let Some(word) = words.get(at) {
        match (proto, word.to_ascii_lowercase().as_str()) {
            (AclProto::Tcp, "established") => established = true,
            (AclProto::Icmp, "echo") => icmp = Some(IcmpMatch::Echo),
            (AclProto::Icmp, "echo-reply") => icmp = Some(IcmpMatch::EchoReply),
            (AclProto::Icmp, "unreachable") => icmp = Some(IcmpMatch::Unreachable),
            (AclProto::Icmp, "time-exceeded") => icmp = Some(IcmpMatch::TimeExceeded),
            _ => return Err(format!("% Invalid input detected at '{word}'")),
        }
        at += 1;
    }
    if let Some(extra) = words.get(at) {
        return Err(format!("% Invalid input detected at '{extra}'"));
    }
    Ok(AclEntry {
        permit,
        network,
        wildcard,
        ext: Some(ExtMatch { proto, dst, dst_wildcard, src_port, dst_port, icmp, established }),
        seq: 0,
    })
}

// ----- lists and bindings --------------------------------------------------

/// `ip access-list standard|extended NAME`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedAcl {
    pub name: String,
    pub extended: bool,
    pub entries: Vec<AclEntry>,
}

/// Lists bound to an interface (`ip access-group`), by list name or number.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclDir {
    In,
    Out,
}

impl AclDir {
    pub fn keyword(self) -> &'static str {
        match self {
            AclDir::In => "in",
            AclDir::Out => "out",
        }
    }
}

/// Saves the numbered lists as `[{"number": 1, "entries": [...]}]`. (A map
/// with number keys can't be read back through the flattened device format.)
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

/// First matching standard line wins; no match is the implicit `deny any`.
/// (NAT picks inside addresses with this.)
pub fn acl_permits(entries: &[AclEntry], ip: Ipv4Addr) -> bool {
    entries.iter().find(|e| e.matches(ip)).is_some_and(|e| e.permit)
}

/// The sequence number of each line: its own, or the previous one + 10 for
/// lines saved without.
fn sequence_numbers(entries: &[AclEntry]) -> Vec<u32> {
    let mut prev = 0;
    entries
        .iter()
        .map(|e| {
            prev = if e.seq > 0 { e.seq } else { prev + 10 };
            prev
        })
        .collect()
}

/// Gives every line its sequence number (call before changing a list).
fn number_lines(entries: &mut [AclEntry]) {
    let seqs = sequence_numbers(entries);
    for (e, seq) in entries.iter_mut().zip(seqs) {
        e.seq = seq;
    }
}

/// Is `number` a standard (1-99, 1300-1999) or extended (100-199) list?
pub fn number_is_extended(number: u16) -> bool {
    (100..=199).contains(&number)
}

// ----- the router's side ---------------------------------------------------

/// Where a new line goes in a list.
pub enum AclPlace {
    End,
    Seq(u32),
}

impl Router {
    /// The lines of a list by name or number; `None` if there is no such list.
    pub fn acl_lines(&self, id: &str) -> Option<&Vec<AclEntry>> {
        if let Ok(n) = id.parse::<u16>() {
            return self.acls.get(&n);
        }
        self.named_acls.iter().find(|a| a.name == id).map(|a| &a.entries)
    }

    fn acl_lines_mut(&mut self, id: &str) -> Option<&mut Vec<AclEntry>> {
        if let Ok(n) = id.parse::<u16>() {
            return self.acls.get_mut(&n);
        }
        self.named_acls.iter_mut().find(|a| a.name == id).map(|a| &mut a.entries)
    }

    /// Adds a line to a numbered list (created if new) or a named one.
    /// Returns an error text for a duplicate sequence number.
    pub fn acl_add(&mut self, id: &str, mut entry: AclEntry, place: AclPlace) -> Result<(), String> {
        if let Ok(n) = id.parse::<u16>() {
            self.acls.entry(n).or_default();
        }
        let lines = self.acl_lines_mut(id).ok_or("% Access list does not exist")?;
        number_lines(lines);
        match place {
            AclPlace::End => {
                // An identical line is not added twice.
                if lines.iter().any(|e| e.permit == entry.permit && e.network == entry.network && e.wildcard == entry.wildcard && e.ext == entry.ext) {
                    return Ok(());
                }
                entry.seq = lines.last().map_or(10, |e| e.seq + 10);
                lines.push(entry);
            }
            AclPlace::Seq(seq) => {
                if lines.iter().any(|e| e.seq == seq) {
                    return Err("% Duplicate sequence number".into());
                }
                entry.seq = seq;
                let at = lines.iter().position(|e| e.seq > seq).unwrap_or(lines.len());
                lines.insert(at, entry);
            }
        }
        Ok(())
    }

    /// `no <seq>` in a named list. False if there is no such line.
    pub fn acl_remove_seq(&mut self, id: &str, seq: u32) -> bool {
        let Some(lines) = self.acl_lines_mut(id) else { return false };
        number_lines(lines);
        let before = lines.len();
        lines.retain(|e| e.seq != seq);
        let removed = lines.len() != before;
        if removed {
            self.rt.acl_hits.remove(&(id.to_string(), seq));
        }
        removed
    }

    /// `no access-list N` / `no ip access-list ... NAME`.
    pub fn acl_delete(&mut self, id: &str) -> bool {
        let existed = match id.parse::<u16>() {
            Ok(n) => self.acls.remove(&n).is_some(),
            Err(_) => {
                let before = self.named_acls.len();
                self.named_acls.retain(|a| a.name != id);
                before != self.named_acls.len()
            }
        };
        self.rt.acl_hits.retain(|(name, _), _| name != id);
        existed
    }

    /// `clear access-list counters [name|number]`.
    pub fn acl_clear_counters(&mut self, id: Option<&str>) {
        self.rt.acl_hits.retain(|(name, _), _| id.is_some_and(|i| i != name));
    }

    /// The name or number of the list bound to an interface in a direction.
    fn acl_bound(&self, iface: usize, dir: AclDir) -> Option<&String> {
        let binding = self.acl_bindings.get(&self.interfaces.get(iface)?.name)?;
        match dir {
            AclDir::In => binding.inbound.as_ref(),
            AclDir::Out => binding.outbound.as_ref(),
        }
    }

    /// Checks a packet against the list bound to an interface. Returns the
    /// reason text when the packet is denied; counts the matching line.
    pub fn acl_denies(&mut self, iface: usize, dir: AclDir, pkt: &Ipv4Packet) -> Option<String> {
        let id = self.acl_bound(iface, dir)?.clone();
        let lines = self.acl_lines(&id)?;
        let seqs = sequence_numbers(lines);
        let hit = lines.iter().position(|e| e.matches_packet(pkt));
        let name = &self.interfaces[iface].name;
        match hit {
            Some(i) => {
                let (permit, seq) = (lines[i].permit, seqs[i]);
                *self.rt.acl_hits.entry((id.clone(), seq)).or_default() += 1;
                (!permit).then(|| format!("Denied by ACL {id} ({} {name}, line {seq})", dir.keyword()))
            }
            None => Some(format!("Denied by ACL {id} ({} {name}, implicit deny)", dir.keyword())),
        }
    }

    /// `ip access-group <id> in|out`, and `no` of it.
    pub fn acl_bind(&mut self, iface: usize, dir: AclDir, id: Option<String>) {
        let name = self.interfaces[iface].name.clone();
        let binding = self.acl_bindings.entry(name.clone()).or_default();
        match dir {
            AclDir::In => binding.inbound = id,
            AclDir::Out => binding.outbound = id,
        }
        if *binding == AclBinding::default() {
            self.acl_bindings.remove(&name);
        }
    }

    /// `show access-lists [name|number]`.
    pub fn show_access_lists(&self, only: Option<&str>) -> String {
        let mut out = String::new();
        let mut list = |kind: &str, id: &str, entries: &[AclEntry]| {
            if only.is_some_and(|o| o != id) {
                return;
            }
            let _ = writeln!(out, "{kind} IP access list {id}");
            for (e, seq) in entries.iter().zip(sequence_numbers(entries)) {
                let hits = self.rt.acl_hits.get(&(id.to_string(), seq)).copied().unwrap_or(0);
                let matches = match hits {
                    0 => String::new(),
                    1 => " (1 match)".to_string(),
                    n => format!(" ({n} matches)"),
                };
                let _ = writeln!(out, "    {seq} {}{matches}", e.text());
            }
        };
        for (n, entries) in &self.acls {
            list(if number_is_extended(*n) { "Extended" } else { "Standard" }, &n.to_string(), entries);
        }
        for acl in &self.named_acls {
            list(if acl.extended { "Extended" } else { "Standard" }, &acl.name, &acl.entries);
        }
        out
    }

    /// Lines of `show running-config` for the lists.
    pub(crate) fn acl_config_lines(&self, out: &mut String) {
        if self.acls.is_empty() && self.named_acls.is_empty() {
            return;
        }
        out.push_str("!\n");
        for (n, entries) in &self.acls {
            for e in entries {
                let _ = writeln!(out, "access-list {n} {}", e.text());
            }
        }
        for acl in &self.named_acls {
            let _ = writeln!(out, "ip access-list {} {}", if acl.extended { "extended" } else { "standard" }, acl.name);
            for e in &acl.entries {
                let _ = writeln!(out, " {}", e.text());
            }
            out.push_str("!\n");
        }
    }

    /// ` ip access-group NAME in` lines of an interface block.
    pub(crate) fn acl_iface_config_lines(&self, iface: &str, out: &mut String) {
        let Some(binding) = self.acl_bindings.get(iface) else { return };
        if let Some(id) = &binding.inbound {
            let _ = writeln!(out, " ip access-group {id} in");
        }
        if let Some(id) = &binding.outbound {
            let _ = writeln!(out, " ip access-group {id} out");
        }
    }

    /// Removes the bindings of an interface that is going away.
    pub(crate) fn acl_forget_iface(&mut self, iface: &str) {
        self.acl_bindings.remove(iface);
    }
}

/// Runtime hit counters: (list name or number, sequence number) -> matches.
pub type AclHits = BTreeMap<(String, u32), u64>;

#[cfg(test)]
mod tests {
    use super::*;

    fn ping(src: [u8; 4], dst: [u8; 4]) -> Ipv4Packet {
        Ipv4Packet {
            src: Ipv4Addr::from(src),
            dst: Ipv4Addr::from(dst),
            ttl: 64,
            payload: IpPayload::Icmp(IcmpMessage { kind: IcmpType::EchoRequest, id: 1, seq: 0 }),
        }
    }

    fn tcp(src: [u8; 4], dst: [u8; 4], dport: u16, flags: TcpFlags) -> Ipv4Packet {
        Ipv4Packet {
            src: Ipv4Addr::from(src),
            dst: Ipv4Addr::from(dst),
            ttl: 64,
            payload: IpPayload::Tcp(TcpSegment { src_port: 40000, dst_port: dport, seq: 0, ack: 0, flags, http: None, app: None }),
        }
    }

    #[test]
    fn standard_lines() {
        let e = parse_entry(false, true, "192.168.1.0 0.0.0.255").unwrap();
        assert_eq!(e.text(), "permit 192.168.1.0 0.0.0.255");
        assert!(e.matches_packet(&ping([192, 168, 1, 7], [8, 8, 8, 8])));
        assert!(!e.matches_packet(&ping([192, 168, 2, 7], [8, 8, 8, 8])));
        assert_eq!(parse_entry(false, false, "host 10.0.0.1").unwrap().text(), "deny host 10.0.0.1");
        assert_eq!(parse_entry(false, true, "any").unwrap().text(), "permit any");
        // A single address without wildcard is a host.
        assert_eq!(parse_entry(false, true, "10.0.0.1").unwrap().text(), "permit host 10.0.0.1");
        assert!(parse_entry(false, true, "any extra").is_err());
    }

    #[test]
    fn extended_lines() {
        let e = parse_entry(true, false, "tcp 10.0.1.0 0.0.0.255 host 10.0.2.10 eq 80").unwrap();
        assert_eq!(e.text(), "deny tcp 10.0.1.0 0.0.0.255 host 10.0.2.10 eq www");
        assert!(e.matches_packet(&tcp([10, 0, 1, 5], [10, 0, 2, 10], 80, TcpFlags::SYN)));
        assert!(!e.matches_packet(&tcp([10, 0, 1, 5], [10, 0, 2, 10], 443, TcpFlags::SYN)));
        assert!(!e.matches_packet(&tcp([10, 0, 3, 5], [10, 0, 2, 10], 80, TcpFlags::SYN)));
        assert!(!e.matches_packet(&ping([10, 0, 1, 5], [10, 0, 2, 10])), "tcp line ignores icmp");

        let any_ip = parse_entry(true, true, "ip any any").unwrap();
        assert!(any_ip.matches_packet(&ping([1, 1, 1, 1], [2, 2, 2, 2])));
        assert!(any_ip.matches_packet(&tcp([1, 1, 1, 1], [2, 2, 2, 2], 22, TcpFlags::SYN)));

        let echo = parse_entry(true, true, "icmp any any echo-reply").unwrap();
        assert!(!echo.matches_packet(&ping([1, 1, 1, 1], [2, 2, 2, 2])));

        let est = parse_entry(true, true, "tcp any any established").unwrap();
        assert!(!est.matches_packet(&tcp([1, 1, 1, 1], [2, 2, 2, 2], 80, TcpFlags::SYN)));
        assert!(est.matches_packet(&tcp([1, 1, 1, 1], [2, 2, 2, 2], 80, TcpFlags::SYN_ACK)));

        let range = parse_entry(true, true, "tcp any any range 20 21").unwrap();
        assert_eq!(range.text(), "permit tcp any any range 20 ftp");
        assert!(range.matches_packet(&tcp([1, 1, 1, 1], [2, 2, 2, 2], 21, TcpFlags::SYN)));
        assert!(!range.matches_packet(&tcp([1, 1, 1, 1], [2, 2, 2, 2], 22, TcpFlags::SYN)));
    }

    #[test]
    fn bad_lines() {
        assert!(parse_entry(true, true, "").is_err());
        assert!(parse_entry(true, true, "igmp any any").is_err());
        assert!(parse_entry(true, true, "ip 10.0.0.0 any").is_err(), "wildcard is required");
        assert!(parse_entry(true, true, "icmp any any eq 80").is_err(), "no ports on icmp");
        assert!(parse_entry(true, true, "tcp any any eq nonsense").is_err());
        assert!(parse_entry(true, true, "tcp any any range 80 20").is_err());
    }

    #[test]
    fn gre_and_esp_lines() {
        let gre = parse_entry(true, true, "gre host 1.1.1.1 host 2.2.2.2").unwrap();
        assert_eq!(gre.text(), "permit gre host 1.1.1.1 host 2.2.2.2");
        let inner = ping([10, 0, 0, 1], [10, 0, 0, 2]);
        let mut outer = ping([1, 1, 1, 1], [2, 2, 2, 2]);
        outer.payload = IpPayload::Gre(Box::new(inner.clone()));
        assert!(gre.matches_packet(&outer));
        assert!(!gre.matches_packet(&inner), "only GRE packets");
        let isakmp = parse_entry(true, true, "udp any any eq 500").unwrap();
        assert_eq!(isakmp.text(), "permit udp any any eq isakmp");
    }

    #[test]
    fn saved_lists_round_trip() {
        // Lists saved before extended lines existed still load.
        let old = r#"{"permit":true,"network":"10.0.0.0","wildcard":"0.0.0.255"}"#;
        let e: AclEntry = serde_json::from_str(old).unwrap();
        assert_eq!((e.ext, e.seq), (None, 0));

        let ext = parse_entry(true, false, "tcp any host 1.2.3.4 gt 1023").unwrap();
        let back: AclEntry = serde_json::from_str(&serde_json::to_string(&ext).unwrap()).unwrap();
        assert_eq!(back, ext);
    }
}
