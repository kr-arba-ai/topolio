//! Read-only snapshot of a topology sent to clients.
//!
//! Clients only ever see these view types, never the engine's internals.

use crate::device::{DeviceKind, Node};
use crate::topology::{CableType, Topology};
use crate::{DeviceId, LinkId};
use serde::Serialize;

#[derive(Serialize)]
pub struct TopologyView {
    pub name: String,
    pub devices: Vec<DeviceView>,
    pub links: Vec<LinkView>,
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
    pub interfaces: Vec<InterfaceView>,
    /// PCs only: the default gateway.
    pub gateway: Option<String>,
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
                y: d.y,
                gateway: match &d.node {
                    Node::Pc(pc) => pc.gateway.map(|g| g.to_string()),
                    _ => None,
                },
                interfaces: d
                    .node
                    .ports()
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
                    }
                };
                let (a, b) = (end(l.a), end(l.b));
                LinkView { id: l.id, cable: l.cable, up: a.up && b.up, a, b }
            })
            .collect();

        TopologyView { name: self.name.clone(), devices, links }
    }
}
