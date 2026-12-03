//! SNMP (Simple Network Management Protocol, version 2c) over UDP 161.
//!
//! * Agent: routers, switches with a management address and the firewall
//!   answer `Get`, `GetNext`, `GetBulk` and `Set` requests once a
//!   community is configured (`snmp-server community NAME RO|RW [ACL]`).
//!   A request with an unknown community is dropped silently, as on real
//!   gear (only a counter goes up). `RO` communities may not `Set`.
//! * MIB: a small part of MIB-II: the `system` group (sysDescr, sysUpTime,
//!   sysName, ...), `ifNumber`, the `ifTable` columns and `ipAddrTable`.
//!   Writable: sysName (the hostname), sysContact, sysLocation and
//!   ifAdminStatus (shutdown / no shutdown).
//! * Manager: the MIB browser of PCs and servers (`pc/snmp.rs`) sends
//!   requests and walks subtrees with repeated `GetNext`.
//!
//! The community string travels in clear text, which the packet details
//! show (that is why SNMPv3 exists).

use crate::device::{Action, Node};
use crate::events::Layer;
use crate::interface::Interface;
use crate::packet::*;
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::net::Ipv4Addr;

pub type Oid = Vec<u32>;

/// 1.3.6.1.2.1 (mib-2).
const MIB2: [u32; 6] = [1, 3, 6, 1, 2, 1];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PduType {
    Get,
    GetNext,
    GetBulk,
    Set,
    Response,
}

impl PduType {
    pub fn label(self) -> &'static str {
        match self {
            PduType::Get => "get-request",
            PduType::GetNext => "get-next-request",
            PduType::GetBulk => "getBulkRequest",
            PduType::Set => "set-request",
            PduType::Response => "get-response",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum SnmpValue {
    Null,
    Integer(i64),
    OctetString(String),
    ObjectId(String),
    IpAddress(Ipv4Addr),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl SnmpValue {
    /// `STRING: "R1"`, `INTEGER: up(1)`, `Timeticks: (12345) 0:02:03.45`.
    pub fn display(&self) -> String {
        match self {
            SnmpValue::Null => "NULL".into(),
            SnmpValue::Integer(n) => format!("INTEGER: {n}"),
            SnmpValue::OctetString(s) => format!("STRING: \"{s}\""),
            SnmpValue::ObjectId(o) => format!("OID: {o}"),
            SnmpValue::IpAddress(ip) => format!("IpAddress: {ip}"),
            SnmpValue::Counter32(n) => format!("Counter32: {n}"),
            SnmpValue::Gauge32(n) => format!("Gauge32: {n}"),
            SnmpValue::TimeTicks(t) => {
                let s = t / 100;
                format!("Timeticks: ({t}) {}:{:02}:{:02}.{:02}", s / 3600, s / 60 % 60, s % 60, t % 100)
            }
            SnmpValue::NoSuchObject => "No Such Object available on this agent at this OID".into(),
            SnmpValue::NoSuchInstance => "No Such Instance currently exists at this OID".into(),
            SnmpValue::EndOfMibView => "No more variables left in this MIB View (It is past the end of the MIB tree)".into(),
        }
    }

    fn len(&self) -> u64 {
        match self {
            SnmpValue::OctetString(s) | SnmpValue::ObjectId(s) => s.len() as u64 + 2,
            SnmpValue::Integer(_) | SnmpValue::Counter32(_) | SnmpValue::Gauge32(_) | SnmpValue::TimeTicks(_) => 6,
            SnmpValue::IpAddress(_) => 6,
            _ => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnmpError {
    NoError,
    TooBig,
    BadValue,
    ReadOnly,
    GenErr,
    NoAccess,
    WrongType,
    WrongValue,
    NotWritable,
    AuthorizationError,
}

impl SnmpError {
    pub fn label(self) -> &'static str {
        match self {
            SnmpError::NoError => "noError(0)",
            SnmpError::TooBig => "tooBig(1)",
            SnmpError::BadValue => "badValue(3)",
            SnmpError::ReadOnly => "readOnly(4)",
            SnmpError::GenErr => "genErr(5)",
            SnmpError::NoAccess => "noAccess(6)",
            SnmpError::WrongType => "wrongType(7)",
            SnmpError::WrongValue => "wrongValue(10)",
            SnmpError::NotWritable => "notWritable(17)",
            SnmpError::AuthorizationError => "authorizationError(16)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarBind {
    pub oid: String,
    pub value: SnmpValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnmpMessage {
    pub community: String,
    pub pdu: PduType,
    pub request_id: u32,
    pub error: SnmpError,
    pub error_index: u32,
    /// GetBulk: how many successors per variable.
    pub max_repetitions: u32,
    pub varbinds: Vec<VarBind>,
}

impl SnmpMessage {
    pub fn len(&self) -> u64 {
        30 + self.community.len() as u64 + self.varbinds.iter().map(|v| v.oid.len() as u64 + v.value.len() + 4).sum::<u64>()
    }

    pub fn summary(&self) -> String {
        let oids: Vec<String> = self.varbinds.iter().take(3).map(|v| oid_name(&parse_oid(&v.oid).unwrap_or_default())).collect();
        let more = if self.varbinds.len() > 3 { " ..." } else { "" };
        let err = if self.error == SnmpError::NoError { String::new() } else { format!(" {}", self.error.label()) };
        format!("{} {}{}{err}", self.pdu.label(), oids.join(" "), more)
    }

    pub fn layer(&self) -> Layer {
        let mut layer = Layer::new("Simple Network Management Protocol")
            .field("version", "v2c (1)")
            .field("community", format!("{} (평문: 누구나 볼 수 있습니다)", self.community))
            .field("PDU", self.pdu.label())
            .field("request-id", self.request_id)
            .field("error-status", self.error.label())
            .field("error-index", self.error_index);
        if self.pdu == PduType::GetBulk {
            layer = layer.field("max-repetitions", self.max_repetitions);
        }
        for v in &self.varbinds {
            let name = oid_name(&parse_oid(&v.oid).unwrap_or_default());
            layer = layer.field(&format!("{} ({name})", v.oid), v.value.display());
        }
        layer
    }
}

// ----- OIDs ------------------------------------------------------------------

pub fn parse_oid(text: &str) -> Option<Oid> {
    let text = text.trim().trim_start_matches('.');
    if text.is_empty() {
        return None;
    }
    text.split('.').map(|p| p.parse().ok()).collect()
}

pub fn oid_string(oid: &[u32]) -> String {
    oid.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

/// Names of the objects the agent knows, for the MIB browser and the
/// packet details.
pub const NAMES: &[(&str, &str)] = &[
    ("1.3.6.1.2.1", "mib-2"),
    ("1.3.6.1.2.1.1", "system"),
    ("1.3.6.1.2.1.1.1", "sysDescr"),
    ("1.3.6.1.2.1.1.2", "sysObjectID"),
    ("1.3.6.1.2.1.1.3", "sysUpTime"),
    ("1.3.6.1.2.1.1.4", "sysContact"),
    ("1.3.6.1.2.1.1.5", "sysName"),
    ("1.3.6.1.2.1.1.6", "sysLocation"),
    ("1.3.6.1.2.1.1.7", "sysServices"),
    ("1.3.6.1.2.1.2", "interfaces"),
    ("1.3.6.1.2.1.2.1", "ifNumber"),
    ("1.3.6.1.2.1.2.2", "ifTable"),
    ("1.3.6.1.2.1.2.2.1", "ifEntry"),
    ("1.3.6.1.2.1.2.2.1.1", "ifIndex"),
    ("1.3.6.1.2.1.2.2.1.2", "ifDescr"),
    ("1.3.6.1.2.1.2.2.1.3", "ifType"),
    ("1.3.6.1.2.1.2.2.1.4", "ifMtu"),
    ("1.3.6.1.2.1.2.2.1.5", "ifSpeed"),
    ("1.3.6.1.2.1.2.2.1.6", "ifPhysAddress"),
    ("1.3.6.1.2.1.2.2.1.7", "ifAdminStatus"),
    ("1.3.6.1.2.1.2.2.1.8", "ifOperStatus"),
    ("1.3.6.1.2.1.4", "ip"),
    ("1.3.6.1.2.1.4.1", "ipForwarding"),
    ("1.3.6.1.2.1.4.20", "ipAddrTable"),
    ("1.3.6.1.2.1.4.20.1", "ipAddrEntry"),
    ("1.3.6.1.2.1.4.20.1.1", "ipAdEntAddr"),
    ("1.3.6.1.2.1.4.20.1.2", "ipAdEntIfIndex"),
    ("1.3.6.1.2.1.4.20.1.3", "ipAdEntNetMask"),
];

/// `1.3.6.1.2.1.1.5.0` → `sysName.0`; unknown OIDs stay numeric.
pub fn oid_name(oid: &[u32]) -> String {
    for take in (1..=oid.len()).rev() {
        let prefix = oid_string(&oid[..take]);
        if let Some((_, name)) = NAMES.iter().find(|(o, _)| *o == prefix) {
            let rest = &oid[take..];
            return if rest.is_empty() { name.to_string() } else { format!("{name}.{}", oid_string(rest)) };
        }
    }
    oid_string(oid)
}

/// `sysName.0`, `ifDescr`, `1.3.6.1.2.1.1.5.0` or `.1.3.6...` → numbers.
pub fn resolve_name(text: &str) -> Option<Oid> {
    let text = text.trim();
    if text.starts_with(|c: char| c.is_ascii_digit() || c == '.') {
        return parse_oid(text);
    }
    let (name, rest) = text.split_once('.').unwrap_or((text, ""));
    let (oid, _) = NAMES.iter().find(|(_, n)| n.eq_ignore_ascii_case(name))?;
    let mut out = parse_oid(oid)?;
    if !rest.is_empty() {
        out.extend(parse_oid(rest)?);
    }
    Some(out)
}

fn mib(suffix: &[u32]) -> Oid {
    MIB2.iter().chain(suffix).copied().collect()
}

// ----- the agent -------------------------------------------------------------

/// The MIB view of a device: every object with its value, sorted by OID.
fn mib_view(node: &Node, now: u64) -> Vec<(Oid, SnmpValue)> {
    let Some(shell) = node.ios_shell() else { return Vec::new() };
    let (descr, object_id, forwarding) = match node.kind() {
        crate::DeviceKind::Firewall => ("Topolio Firewall NF-5500, Software Version 1.0", "1.3.6.1.4.1.65500.1.3", 1),
        crate::DeviceKind::Router => ("Topolio IOS Software, NR-2900 Router, Version 1.0", "1.3.6.1.4.1.65500.1.1", 1),
        crate::DeviceKind::L3Switch => ("Topolio IOS Software, NS-3600 Multilayer Switch, Version 1.0", "1.3.6.1.4.1.65500.1.4", 1),
        _ => ("Topolio IOS Software, NS-2900 Switch, Version 1.0", "1.3.6.1.4.1.65500.1.2", 2),
    };
    let snmp = &shell.mgmt.snmp;
    let mut view: Vec<(Oid, SnmpValue)> = vec![
        (mib(&[1, 1, 0]), SnmpValue::OctetString(descr.into())),
        (mib(&[1, 2, 0]), SnmpValue::ObjectId(object_id.into())),
        (mib(&[1, 3, 0]), SnmpValue::TimeTicks((now / 10).min(u32::MAX as u64) as u32)),
        (mib(&[1, 4, 0]), SnmpValue::OctetString(snmp.contact.clone().unwrap_or_default())),
        (mib(&[1, 5, 0]), SnmpValue::OctetString(shell.hostname.clone())),
        (mib(&[1, 6, 0]), SnmpValue::OctetString(snmp.location.clone().unwrap_or_default())),
        (mib(&[1, 7, 0]), SnmpValue::Integer(if forwarding == 1 { 6 } else { 2 })),
    ];
    let ifaces = snmp_interfaces(node);
    view.push((mib(&[2, 1, 0]), SnmpValue::Integer(ifaces.len() as i64)));
    for (index, ifc) in &ifaces {
        let i = *index;
        let (if_type, speed) = if ifc.tunnel.is_some() {
            (131, 100_000)
        } else if ifc.name.starts_with("Vlan") {
            (53, 1_000_000_000)
        } else if ifc.is_gigabit() {
            (6, 1_000_000_000)
        } else {
            (6, 100_000_000)
        };
        let up = |b: bool| SnmpValue::Integer(if b { 1 } else { 2 });
        view.push((mib(&[2, 2, 1, 1, i]), SnmpValue::Integer(i as i64)));
        view.push((mib(&[2, 2, 1, 2, i]), SnmpValue::OctetString(ifc.name.clone())));
        view.push((mib(&[2, 2, 1, 3, i]), SnmpValue::Integer(if_type)));
        view.push((mib(&[2, 2, 1, 4, i]), SnmpValue::Integer(if ifc.tunnel.is_some() { 1476 } else { 1500 })));
        view.push((mib(&[2, 2, 1, 5, i]), SnmpValue::Gauge32(speed)));
        view.push((mib(&[2, 2, 1, 6, i]), SnmpValue::OctetString(ifc.mac.to_string())));
        view.push((mib(&[2, 2, 1, 7, i]), up(ifc.admin_up)));
        view.push((mib(&[2, 2, 1, 8, i]), up(ifc.oper_up && ifc.admin_up)));
    }
    view.push((mib(&[4, 1, 0]), SnmpValue::Integer(forwarding)));
    for (index, ifc) in &ifaces {
        let Some(a) = ifc.addr else { continue };
        let ip = a.ip.octets().map(u32::from);
        let row = |col: u32| mib(&[4, 20, 1, col]).into_iter().chain(ip).collect::<Oid>();
        view.push((row(1), SnmpValue::IpAddress(a.ip)));
        view.push((row(2), SnmpValue::Integer(*index as i64)));
        view.push((row(3), SnmpValue::IpAddress(a.mask)));
    }
    view.sort_by(|a, b| a.0.cmp(&b.0));
    view
}

/// Interfaces in the ifTable with their ifIndex (1-based): physical ports,
/// then subinterfaces, tunnels and SVIs.
fn snmp_interfaces(node: &Node) -> Vec<(u32, Interface)> {
    let mut list: Vec<Interface> = node.all_interfaces().to_vec();
    if let Node::Switch(s) = node {
        if let Some(engine) = &s.l3 {
            list.extend(engine.interfaces.iter().filter(|i| i.name.starts_with("Vlan")).cloned());
        }
    }
    list.into_iter().enumerate().map(|(i, ifc)| (i as u32 + 1, ifc)).collect()
}

impl Node {
    /// A UDP datagram for port 161 reached the device.
    pub fn snmp_request(&mut self, _iface: usize, pkt: Ipv4Packet, now: u64) -> Vec<Action> {
        let IpPayload::Udp(UdpDatagram { src_port, data: UdpData::Snmp(req), .. }) = &pkt.payload else { return Vec::new() };
        let (src_port, req) = (*src_port, req.clone());
        if req.pdu == PduType::Response {
            return Vec::new();
        }
        let Some(shell) = self.ios_shell_mut() else { return Vec::new() };
        shell.mgmt_rt.snmp_in += 1;
        let Some(community) = shell.mgmt.snmp.communities.iter().find(|c| c.name == req.community).cloned() else {
            // Unknown community: no answer at all, as on real devices.
            shell.mgmt_rt.snmp_bad_community += 1;
            return Vec::new();
        };
        if let Some(acl) = &community.acl {
            let allowed = self.engine().and_then(|e| e.acl_lines(acl)).is_none_or(|lines| crate::acl::acl_permits(lines, pkt.src));
            if !allowed {
                if let Some(shell) = self.ios_shell_mut() {
                    shell.mgmt_rt.snmp_bad_community += 1;
                }
                return Vec::new();
            }
        }
        let mut actions = Vec::new();
        let mut reply = SnmpMessage { pdu: PduType::Response, error: SnmpError::NoError, error_index: 0, varbinds: Vec::new(), ..req.clone() };
        match req.pdu {
            PduType::Set if !community.rw => {
                reply.error = SnmpError::NoAccess;
                reply.error_index = 1;
                reply.varbinds = req.varbinds.clone();
            }
            PduType::Set => {
                for (i, vb) in req.varbinds.iter().enumerate() {
                    if let Err(e) = self.snmp_set(vb, &mut actions) {
                        reply.error = e;
                        reply.error_index = i as u32 + 1;
                        break;
                    }
                }
                reply.varbinds = req.varbinds.clone();
            }
            _ => {
                let view = mib_view(self, now);
                for vb in &req.varbinds {
                    let Some(oid) = parse_oid(&vb.oid) else {
                        reply.varbinds.push(VarBind { oid: vb.oid.clone(), value: SnmpValue::NoSuchObject });
                        continue;
                    };
                    match req.pdu {
                        PduType::Get => {
                            let value = match view.iter().find(|(o, _)| *o == oid) {
                                Some((_, v)) => v.clone(),
                                None if view.iter().any(|(o, _)| o.starts_with(&oid[..oid.len().saturating_sub(1)])) => {
                                    SnmpValue::NoSuchInstance
                                }
                                None => SnmpValue::NoSuchObject,
                            };
                            reply.varbinds.push(VarBind { oid: vb.oid.clone(), value });
                        }
                        _ => {
                            let count = if req.pdu == PduType::GetBulk { req.max_repetitions.clamp(1, 50) } else { 1 };
                            let mut at = oid;
                            for _ in 0..count {
                                match view.iter().find(|(o, _)| *o > at) {
                                    Some((o, v)) => {
                                        reply.varbinds.push(VarBind { oid: oid_string(o), value: v.clone() });
                                        at = o.clone();
                                    }
                                    None => {
                                        reply.varbinds.push(VarBind { oid: oid_string(&at), value: SnmpValue::EndOfMibView });
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(shell) = self.ios_shell_mut() {
            shell.mgmt_rt.snmp_out += 1;
        }
        let answer = Ipv4Packet {
            src: pkt.dst,
            dst: pkt.src,
            ttl: DEFAULT_TTL,
            payload: IpPayload::Udp(UdpDatagram { src_port: SNMP_PORT, dst_port: src_port, data: UdpData::Snmp(reply) }),
        };
        actions.extend(self.engine_send(answer, now));
        actions
    }

    fn snmp_set(&mut self, vb: &VarBind, actions: &mut Vec<Action>) -> Result<(), SnmpError> {
        let oid = parse_oid(&vb.oid).ok_or(SnmpError::NoAccess)?;
        let text = |v: &SnmpValue| match v {
            SnmpValue::OctetString(s) => Ok(s.clone()),
            _ => Err(SnmpError::WrongType),
        };
        let shell = self.ios_shell_mut().ok_or(SnmpError::GenErr)?;
        if oid == mib(&[1, 5, 0]) {
            let name = text(&vb.value)?;
            if name.is_empty() || name.len() > 63 || name.contains(char::is_whitespace) {
                return Err(SnmpError::WrongValue);
            }
            shell.hostname = name;
        } else if oid == mib(&[1, 4, 0]) {
            shell.mgmt.snmp.contact = Some(text(&vb.value)?).filter(|s| !s.is_empty());
        } else if oid == mib(&[1, 6, 0]) {
            shell.mgmt.snmp.location = Some(text(&vb.value)?).filter(|s| !s.is_empty());
        } else if oid.len() == 11 && oid[..10] == mib(&[2, 2, 1, 7]) {
            let up = match vb.value {
                SnmpValue::Integer(1) => true,
                SnmpValue::Integer(2) => false,
                SnmpValue::Integer(_) => return Err(SnmpError::WrongValue),
                _ => return Err(SnmpError::WrongType),
            };
            let index = oid[10] as usize;
            let ports = self.all_interfaces().len();
            let ifc = if index >= 1 && index <= ports {
                Some(&mut self.all_interfaces_mut()[index - 1])
            } else if let Node::Switch(s) = self {
                s.l3.as_mut().and_then(|e| e.interfaces.iter_mut().filter(|i| i.name.starts_with("Vlan")).nth(index - ports - 1))
            } else {
                None
            };
            let ifc = ifc.ok_or(SnmpError::NoAccess)?;
            ifc.admin_up = up;
            if !up {
                ifc.err_disabled = false;
            }
        } else if mib_view(self, 0).iter().any(|(o, _)| *o == oid) {
            return Err(SnmpError::NotWritable);
        } else {
            return Err(SnmpError::NoAccess);
        }
        actions.push(Action::Log("%SYS-5-CONFIG_I: Configured from SNMP".into()));
        actions.push(Action::ConfigChanged);
        Ok(())
    }

    pub fn all_interfaces_mut(&mut self) -> &mut [Interface] {
        match self {
            Node::Router(r) => &mut r.interfaces,
            _ => self.ports_mut(),
        }
    }
}

/// `show snmp`.
pub fn show_snmp(shell: &crate::cli::IosShell) -> String {
    let rt = &shell.mgmt_rt;
    let snmp = &shell.mgmt.snmp;
    let mut out = String::new();
    if let Some(c) = &snmp.contact {
        let _ = writeln!(out, "Chassis: TOPOLIO0001\nContact: {c}");
    } else {
        out.push_str("Chassis: TOPOLIO0001\n");
    }
    if let Some(l) = &snmp.location {
        let _ = writeln!(out, "Location: {l}");
    }
    let _ = writeln!(out, "{} SNMP packets input", rt.snmp_in);
    let _ = writeln!(out, "    {} Bad SNMP version errors", 0);
    let _ = writeln!(out, "    {} Unknown community name", rt.snmp_bad_community);
    let _ = writeln!(out, "{} SNMP packets output", rt.snmp_out);
    if snmp.communities.is_empty() {
        out.push_str("%SNMP agent not enabled\n");
    } else {
        out.push_str("SNMP logging: disabled\n");
    }
    out
}
