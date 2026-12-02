//! DHCP server of a router (`ip dhcp pool`, `ip dhcp excluded-address`).
//!
//! The router serves every subnet it has an interface in, including VLAN
//! subinterfaces, so PCs in several VLANs can get addresses from one
//! router-on-a-stick. There is no relay (`ip helper-address`) yet.

use crate::addr::{self, MacAddr};
use crate::interface::IfaceAddr;
use crate::packet::{DhcpMessage, DhcpOp};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DhcpPool {
    pub name: String,
    /// `network 192.168.10.0 255.255.255.0`
    pub network: Option<(Ipv4Addr, Ipv4Addr)>,
    pub default_router: Option<Ipv4Addr>,
    pub dns_server: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DhcpBinding {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DhcpServer {
    pub pools: Vec<DhcpPool>,
    /// Ranges (first, last) never handed out.
    pub excluded: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// Leases never expire in the simulation.
    pub bindings: Vec<DhcpBinding>,
}

impl DhcpServer {
    pub fn is_empty(&self) -> bool {
        self.pools.is_empty() && self.excluded.is_empty()
    }

    /// Finds or creates a pool by name; returns its index.
    pub fn pool_index(&mut self, name: &str) -> usize {
        if let Some(i) = self.pools.iter().position(|p| p.name == name) {
            return i;
        }
        self.pools.push(DhcpPool { name: name.to_string(), ..DhcpPool::default() });
        self.pools.len() - 1
    }

    pub fn remove_pool(&mut self, name: &str) -> bool {
        let before = self.pools.len();
        self.pools.retain(|p| p.name != name);
        before != self.pools.len()
    }

    fn pool_for(&self, iface: IfaceAddr) -> Option<&DhcpPool> {
        self.pools.iter().find(|p| {
            p.network
                .is_some_and(|(net, mask)| mask == iface.mask && addr::network(iface.ip, mask) == net)
        })
    }

    fn is_excluded(&self, ip: Ipv4Addr) -> bool {
        let n = u32::from(ip);
        self.excluded.iter().any(|(a, b)| (u32::from(*a)..=u32::from(*b)).contains(&n))
    }

    /// The address this client has or would get in the interface's subnet.
    fn address_for(&self, mac: MacAddr, iface: IfaceAddr, router_owns: &dyn Fn(Ipv4Addr) -> bool) -> Option<Ipv4Addr> {
        if let Some(b) = self.bindings.iter().find(|b| b.mac == mac && iface.contains(b.ip)) {
            return Some(b.ip);
        }
        let network = u32::from(iface.network());
        let broadcast = u32::from(addr::broadcast(iface.ip, iface.mask));
        ((network + 1)..broadcast).map(Ipv4Addr::from).find(|&ip| {
            !self.is_excluded(ip) && !router_owns(ip) && !self.bindings.iter().any(|b| b.ip == ip)
        })
    }

    /// Answers a client message received on an interface with address
    /// `iface`. `None` means stay silent (no pool, or another server's offer).
    pub fn answer(
        &mut self,
        msg: &DhcpMessage,
        iface: IfaceAddr,
        router_owns: &dyn Fn(Ipv4Addr) -> bool,
    ) -> Option<DhcpMessage> {
        let pool = self.pool_for(iface)?.clone();
        let reply = |op, your_ip| DhcpMessage {
            op,
            xid: msg.xid,
            client_mac: msg.client_mac,
            your_ip,
            server: Some(iface.ip),
            requested: None,
            mask: Some(iface.mask),
            router: pool.default_router,
            dns: pool.dns_server,
        };
        match msg.op {
            DhcpOp::Discover => {
                let ip = self.address_for(msg.client_mac, iface, router_owns)?;
                Some(reply(DhcpOp::Offer, ip))
            }
            DhcpOp::Request => {
                if msg.server.is_some_and(|s| s != iface.ip) {
                    return None; // the client took another server's offer
                }
                let wanted = msg.requested?;
                match self.address_for(msg.client_mac, iface, router_owns) {
                    Some(ip) if ip == wanted => {
                        self.bindings.retain(|b| b.mac != msg.client_mac || !iface.contains(b.ip));
                        self.bindings.push(DhcpBinding { ip, mac: msg.client_mac });
                        Some(reply(DhcpOp::Ack, ip))
                    }
                    _ => Some(reply(DhcpOp::Nak, Ipv4Addr::UNSPECIFIED)),
                }
            }
            _ => None,
        }
    }
}
