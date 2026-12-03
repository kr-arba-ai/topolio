//! Read-only snapshot of a topology sent to clients.
//!
//! Clients only ever see these view types, never the engine's internals.

use crate::device::{DeviceKind, Node};
use crate::switch::{PortMode, SwitchPort};
use crate::topology::{CableType, Topology};
use crate::{DeviceId, LinkId};
use serde::Serialize;

#[derive(Serialize)]
pub struct TopologyView {
    pub name: String,
    pub devices: Vec<DeviceView>,
    pub links: Vec<LinkView>,
    pub notes: Vec<crate::note::Note>,
}

#[derive(Serialize)]
pub struct DeviceView {
    pub id: DeviceId,
    pub kind: DeviceKind,
    pub model: String,
    pub name: String,
    pub hostname: String,
    pub x: f64,
    pub y: f64,
    /// Tile size in px.
    pub size: f64,
    pub interfaces: Vec<InterfaceView>,
    /// PCs only: the default gateway.
    pub gateway: Option<String>,
    /// PCs only: address comes from DHCP.
    pub dhcp: bool,
    /// PCs using DHCP: "requesting", "bound", "failed" or "released".
    pub dhcp_status: Option<String>,
    /// Layer 3 switches: SVIs (`interface vlan N`).
    pub svis: Vec<SviView>,
    /// PCs and servers: DNS server for names.
    pub dns_server: Option<String>,
    /// Servers: the Services tab (DNS, DHCP, HTTP, AAA).
    pub services: Option<crate::services::Services>,
    /// Console port (`Console` / `RS 232`) for the console cable.
    pub console_port: Option<ConsolePortView>,
    /// PCs: the device their console cable leads to (Terminal app).
    pub terminal_target: Option<DeviceId>,
}

#[derive(Serialize)]
pub struct ConsolePortView {
    /// Endpoint index to connect a cable to ([`crate::topology::CONSOLE_PORT`]).
    pub index: usize,
    pub name: String,
    pub link: Option<LinkId>,
}

#[derive(Serialize)]
pub struct SviView {
    pub name: String,
    pub vlan: u16,
    pub ip: Option<String>,
    pub prefix: Option<u8>,
    pub admin_up: bool,
    pub oper_up: bool,
    /// HSRP groups, e.g. "그룹 10 Active · 가상 IP 192.168.10.1".
    pub hsrp: Vec<String>,
}

#[derive(Serialize)]
pub struct InterfaceView {
    pub index: usize,
    pub name: String,
    pub short_name: String,
    pub mac: String,
    pub ip: Option<String>,
    pub mask: Option<String>,
    pub prefix: Option<u8>,
    pub description: Option<String>,
    pub admin_up: bool,
    pub oper_up: bool,
    /// Blocked by spanning tree (switch ports).
    pub blocking: bool,
    pub link: Option<LinkId>,
    /// Router subinterfaces: index of the physical port.
    pub parent: Option<usize>,
    /// Router subinterfaces: VLAN of `encapsulation dot1Q`.
    pub vlan: Option<u16>,
    /// Router tunnel interfaces: "GRE 203.0.113.1 → 198.51.100.1".
    pub tunnel: Option<String>,
    /// Switch ports: "access 10" or "trunk".
    pub switchport: Option<String>,
    /// Port security shut the port down (err-disabled).
    pub err_disabled: bool,
    /// Switch ports with port security: "3개 중 1개 학습 · violation shutdown".
    pub port_security: Option<String>,
}

#[derive(Serialize)]
pub struct LinkView {
    pub id: LinkId,
    pub cable: CableType,
    pub up: bool,
    pub a: LinkEndView,
    pub b: LinkEndView,
}

#[derive(Serialize)]
pub struct LinkEndView {
    pub device: DeviceId,
    pub iface: usize,
    pub name: String,
    pub short_name: String,
    pub up: bool,
    /// Blocked by spanning tree: drawn amber, like Packet Tracer.
    pub blocking: bool,
    /// Shut down by port security: drawn red.
    pub err_disabled: bool,
}

impl Topology {
    pub fn view(&self) -> TopologyView {
        let devices = self
            .devices
            .values()
            .map(|d| DeviceView {
                id: d.id,
                kind: d.kind(),
                model: d.model.clone(),
                name: d.name.clone(),
                hostname: d.node.hostname().unwrap_or(&d.name).to_string(),
                x: d.x,
                size: d.size,
                y: d.y,
                gateway: match &d.node {
                    Node::Pc(pc) => pc.gateway.map(|g| g.to_string()),
                    _ => None,
                },
                dhcp: matches!(&d.node, Node::Pc(pc) if pc.dhcp),
                dns_server: match &d.node {
                    Node::Pc(pc) => pc.dns_server.map(|g| g.to_string()),
                    _ => None,
                },
                services: match &d.node {
                    Node::Pc(pc) => pc.services.as_deref().cloned(),
                    _ => None,
                },
                svis: match &d.node {
                    Node::Switch(s) => s.l3.as_ref().map(|e| svi_views(e)).unwrap_or_default(),
                    _ => Vec::new(),
                },
                console_port: d.console.as_ref().map(|c| ConsolePortView {
                    index: crate::topology::CONSOLE_PORT,
                    name: c.name.clone(),
                    link: c.link,
                }),
                terminal_target: match &d.node {
                    Node::Pc(_) => self.terminal_target(d.id),
                    _ => None,
                },
                dhcp_status: match &d.node {
                    Node::Pc(pc) if pc.dhcp => pc.dhcp_status().map(str::to_string),
                    _ => None,
                },
                interfaces: d
                    .node
                    .all_interfaces()
                    .iter()
                    .enumerate()
                    .map(|(index, i)| InterfaceView {
                        index,
                        name: i.name.clone(),
                        short_name: i.short_name(),
                        mac: i.mac.to_string(),
                        ip: i.addr.map(|a| a.ip.to_string()),
                        mask: i.addr.map(|a| a.mask.to_string()),
                        prefix: i.addr.map(|a| a.prefix_len()),
                        description: i.description.clone(),
                        admin_up: i.admin_up,
                        oper_up: i.oper_up,
                        blocking: i.blocking,
                        link: i.link,
                        parent: i.parent,
                        vlan: i.dot1q,
                        tunnel: i.tunnel.as_ref().map(|t| {
                            let src = t.source_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "?".into());
                            let dst = t.destination.map(|ip| ip.to_string()).unwrap_or_else(|| "?".into());
                            let ipsec = if t.protection.is_some() { " + IPsec" } else { "" };
                            format!("GRE {src} → {dst}{ipsec}")
                        }),
                        switchport: match &d.node {
                            Node::Switch(s) => Some(switchport_label(&s.switchports[index])),
                            _ => None,
                        },
                        err_disabled: i.err_disabled,
                        port_security: match &d.node {
                            Node::Switch(s) if s.switchports[index].security.enabled => Some(format!(
                                "포트 보안 · MAC {}/{} · violation {}",
                                s.secure_addresses(index).len(),
                                s.switchports[index].security.maximum,
                                s.switchports[index].security.violation.keyword()
                            )),
                            _ => None,
                        },
                    })
                    .collect(),
            })
            .collect();

        let links = self
            .links
            .values()
            .map(|l| {
                let end = |e| {
                    let ifc = self.iface(e);
                    LinkEndView {
                        device: e.device,
                        iface: e.iface,
                        name: ifc.map(|i| i.name.clone()).unwrap_or_default(),
                        short_name: ifc.map(|i| i.short_name()).unwrap_or_default(),
                        up: ifc.is_some_and(|i| i.oper_up),
                        blocking: ifc.is_some_and(|i| i.blocking),
                        err_disabled: ifc.is_some_and(|i| i.err_disabled),
                    }
                };
                let (a, b) = (end(l.a), end(l.b));
                // A console cable is always "up": it carries no frames.
                let up = l.cable == CableType::Console || (a.up && b.up);
                LinkView { id: l.id, cable: l.cable, up, a, b }
            })
            .collect();

        TopologyView { name: self.name.clone(), devices, links, notes: self.notes().cloned().collect() }
    }
}

fn svi_views(engine: &crate::router::Router) -> Vec<SviView> {
    engine
        .interfaces
        .iter()
        .map(|i| SviView {
            name: i.name.clone(),
            vlan: i.dot1q.unwrap_or(0),
            ip: i.addr.map(|a| a.ip.to_string()),
            prefix: i.addr.map(|a| a.prefix_len()),
            admin_up: i.admin_up,
            oper_up: i.oper_up,
            hsrp: engine
                .hsrp
                .iter()
                .filter(|g| g.iface == i.name)
                .map(|g| {
                    let state = engine.rt.hsrp.get(&(g.iface.clone(), g.group)).map(|r| r.state.label()).unwrap_or("Init");
                    let vip = g.virtual_ip.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
                    format!("그룹 {} {state} · 가상 IP {vip} · 우선순위 {}", g.group, g.priority)
                })
                .collect(),
        })
        .collect()
}

fn switchport_label(sp: &SwitchPort) -> String {
    let mode = match sp.mode {
        PortMode::Access => format!("access {}", sp.access_vlan),
        PortMode::Trunk => "trunk".to_string(),
    };
    match sp.channel {
        Some(c) => format!("{mode} · Po{}", c.group),
        None => mode,
    }
}
