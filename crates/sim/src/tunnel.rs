//! GRE tunnels on routers (`interface Tunnel0`).
//!
//! A tunnel is a logical point-to-point interface. It gets an IP address
//! like any other interface, so static routes and OSPF can use it, but
//! nothing is cabled to it. A packet routed out of a tunnel is wrapped in
//! a new IPv4 header (protocol 47, GRE) going from `tunnel source` to
//! `tunnel destination`, and that outer packet is routed normally over the
//! "underlay" (the real network). The far end unwraps it and handles the
//! inner packet as if it had arrived on its own tunnel interface.
//!
//! * The tunnel's line protocol is up when it is not shut down, its source
//!   interface is up with an address, a destination is set and the
//!   destination can be reached without going through a tunnel (IOS
//!   behaves the same way; it avoids "recursive routing").
//! * The outer packet is always routed with tunnels left out of the
//!   routing table, so a tunnel never carries its own packets.
//! * `tunnel protection ipsec profile NAME` encrypts the GRE packets with
//!   IPsec (GRE over IPsec, see `crypto.rs`).
//! * Tunnels live after the physical ports and subinterfaces in
//!   `Router::interfaces`. Layer 3 switches don't have tunnels.

use crate::addr::MacAddr;
use crate::device::Action;
use crate::interface::Interface;
use crate::packet::*;
use crate::router::{Router, SendOutcome};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::net::Ipv4Addr;

/// OSPF cost of a tunnel interface (IOS uses its 100 kbit/s bandwidth).
pub const TUNNEL_OSPF_COST: u32 = 1000;

/// `tunnel source GigabitEthernet0/1` or `tunnel source 203.0.113.1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelSource {
    Interface(String),
    Address(Ipv4Addr),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<TunnelSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<Ipv4Addr>,
    /// `tunnel protection ipsec profile NAME` (GRE over IPsec).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<String>,
    /// The source address in use (derived when interfaces change).
    #[serde(skip)]
    pub source_ip: Option<Ipv4Addr>,
}

impl TunnelConfig {
    /// Lines `show interfaces Tunnel0` adds after the address.
    pub fn show_lines(&self) -> String {
        let mut out = String::new();
        let source = match (&self.source, self.source_ip) {
            (Some(TunnelSource::Interface(name)), Some(ip)) => format!("{ip} ({name})"),
            (Some(TunnelSource::Interface(name)), None) => format!("UNKNOWN ({name})"),
            (Some(TunnelSource::Address(ip)), _) => ip.to_string(),
            (None, _) => "UNKNOWN".into(),
        };
        let destination = self.destination.map(|d| d.to_string()).unwrap_or_else(|| "UNKNOWN".into());
        let _ = writeln!(out, "  Tunnel source {source}, destination {destination}");
        out.push_str("  Tunnel protocol/transport GRE/IP\n");
        out.push_str("  Tunnel TTL 255\n");
        if let Some(profile) = &self.protection {
            let _ = writeln!(out, "  Tunnel protection via IPSec (profile \"{profile}\")");
        }
        out
    }

    /// ` tunnel ...` lines of the interface block in `show running-config`.
    pub fn config_lines(&self, out: &mut String) {
        match &self.source {
            Some(TunnelSource::Interface(name)) => {
                let _ = writeln!(out, " tunnel source {name}");
            }
            Some(TunnelSource::Address(ip)) => {
                let _ = writeln!(out, " tunnel source {ip}");
            }
            None => {}
        }
        if let Some(d) = self.destination {
            let _ = writeln!(out, " tunnel destination {d}");
        }
        if let Some(p) = &self.protection {
            let _ = writeln!(out, " tunnel protection ipsec profile {p}");
        }
    }
}

/// Sorts physical ports, then subinterfaces by name and number, then
/// tunnels by number (`Tunnel2` before `Tunnel10`).
pub fn logical_sort_key(ifc: &Interface) -> (bool, String, u32) {
    if ifc.is_tunnel() {
        let number = ifc.name.trim_start_matches("Tunnel").parse().unwrap_or(0);
        return (true, String::new(), number);
    }
    let (base, number) = ifc.name.rsplit_once('.').unwrap_or((&ifc.name, "0"));
    (false, base.to_string(), number.parse().unwrap_or(0))
}

impl Router {
    pub fn is_tunnel(&self, iface: usize) -> bool {
        self.interfaces.get(iface).is_some_and(|i| i.is_tunnel())
    }

    /// Finds or creates `interface Tunnel<number>`.
    pub fn tunnel_interface(&mut self, number: u32) -> usize {
        let name = format!("Tunnel{number}");
        if let Some(i) = self.interfaces.iter().position(|i| i.name == name) {
            return i;
        }
        let before: Vec<String> = self.interfaces.iter().map(|i| i.name.clone()).collect();
        // Tunnels are enabled when created, as on IOS.
        let mut ifc = Interface::new(name.clone(), MacAddr::ZERO, true);
        ifc.tunnel = Some(TunnelConfig::default());
        self.interfaces.push(ifc);
        let first = self.physical_count();
        self.interfaces[first..].sort_by_key(logical_sort_key);
        self.renumber(&before);
        self.interfaces.iter().position(|i| i.name == name).unwrap_or(first)
    }

    /// `no interface Tunnel0`.
    pub fn remove_tunnel(&mut self, index: usize) {
        if !self.is_tunnel(index) {
            return;
        }
        let before: Vec<String> = self.interfaces.iter().map(|i| i.name.clone()).collect();
        let name = self.interfaces.remove(index).name;
        self.forget_iface_settings(&name);
        self.static_routes.retain(|r| r.target != crate::router::RouteTarget::Interface(index));
        self.renumber(&before);
    }

    pub fn tunnel_config_mut(&mut self, iface: usize) -> Option<&mut TunnelConfig> {
        self.interfaces.get_mut(iface)?.tunnel.as_mut()
    }

    /// The address the tunnel's packets leave from: the source interface's
    /// address, or the configured address if an up interface has it.
    fn tunnel_source_ip(&self, cfg: &TunnelConfig) -> Option<Ipv4Addr> {
        match cfg.source.as_ref()? {
            TunnelSource::Interface(name) => {
                let ifc = self.interfaces.iter().find(|i| &i.name == name)?;
                ifc.oper_up.then_some(())?;
                ifc.addr.map(|a| a.ip)
            }
            TunnelSource::Address(ip) => self
                .interfaces
                .iter()
                .any(|i| !i.is_tunnel() && i.oper_up && i.addr.is_some_and(|a| a.ip == *ip))
                .then_some(*ip),
        }
    }

    /// Works out which tunnels are up. Prints `%LINEPROTO-5-UPDOWN` for
    /// every change; returns true if anything changed.
    pub fn refresh_tunnels(&mut self, actions: &mut Vec<Action>) -> bool {
        let mut changed = false;
        for t in 0..self.interfaces.len() {
            let Some(cfg) = self.interfaces[t].tunnel.clone() else { continue };
            let source_ip = self.tunnel_source_ip(&cfg);
            let up = self.interfaces[t].admin_up
                && source_ip.is_some()
                && cfg.destination.is_some_and(|d| Some(d) != source_ip && self.resolve_underlay(d).is_some());
            let ifc = &mut self.interfaces[t];
            if let Some(c) = ifc.tunnel.as_mut() {
                c.source_ip = source_ip;
            }
            if ifc.oper_up != up {
                ifc.oper_up = up;
                changed = true;
                actions.push(Action::Console(format!(
                    "\n%LINEPROTO-5-UPDOWN: Line protocol on Interface {}, changed state to {}\n",
                    ifc.name,
                    if up { "up" } else { "down" }
                )));
            }
        }
        changed
    }

    /// The physical interface the tunnel's outer packets leave from.
    pub fn tunnel_underlay_iface(&self, t: usize) -> Option<usize> {
        let dst = self.interfaces.get(t)?.tunnel.as_ref()?.destination?;
        self.resolve_underlay(dst).map(|(i, _)| i)
    }

    /// Wraps `inner` in GRE and routes the outer packet over the underlay.
    pub(crate) fn tunnel_send(&mut self, t: usize, inner: Ipv4Packet, actions: &mut Vec<Action>) -> SendOutcome {
        let ifc = &self.interfaces[t];
        let Some(cfg) = ifc.tunnel.as_ref() else { return SendOutcome::NoRoute };
        let (true, Some(src), Some(dst)) = (ifc.oper_up, cfg.source_ip, cfg.destination) else {
            return SendOutcome::NoRoute;
        };
        let outer = Ipv4Packet { src, dst, ttl: DEFAULT_TTL, payload: IpPayload::Gre(Box::new(inner)) };
        let Some((out, next_hop)) = self.resolve_underlay(dst) else { return SendOutcome::NoRoute };
        self.send_ip_via(out, next_hop, outer, actions)
    }

    /// A GRE packet addressed to this router: unwrap it and handle the
    /// inner packet as if it arrived on the matching tunnel interface.
    pub(crate) fn gre_receive(&mut self, outer_src: Ipv4Addr, outer_dst: Ipv4Addr, inner: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        let tunnel = self.interfaces.iter().position(|i| {
            i.oper_up
                && i.tunnel
                    .as_ref()
                    .is_some_and(|c| c.source_ip == Some(outer_dst) && c.destination == Some(outer_src))
        });
        // No tunnel for it: IOS answers with "protocol unreachable"; dropped here.
        let Some(t) = tunnel else { return };
        self.handle_ipv4(t, MacAddr::ZERO, inner, now, actions);
    }

    /// Last step before actions leave the router: frames "sent" on a tunnel
    /// interface (routing protocol hellos, forwarded packets) are wrapped in
    /// GRE, drops on a tunnel are shown on its underlay port, and frames on
    /// subinterfaces get their VLAN tag (see [`Router::to_wire`]).
    pub fn finish_actions(&mut self, actions: Vec<Action>) -> Vec<Action> {
        let mut out = Vec::new();
        for action in actions {
            match action {
                Action::Send { iface, frame } if self.is_tunnel(iface) => {
                    if let FramePayload::Ipv4(pkt) = frame.payload {
                        self.tunnel_send(iface, pkt, &mut out);
                    }
                }
                Action::Dropped { iface, frame, reason } if self.is_tunnel(iface) => {
                    if let Some(port) = self.tunnel_underlay_iface(iface) {
                        out.push(Action::Dropped { iface: port, frame, reason });
                    }
                }
                other => out.push(other),
            }
        }
        self.to_wire(out)
    }
}
