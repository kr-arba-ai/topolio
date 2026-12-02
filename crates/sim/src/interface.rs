//! Network ports, shared by every device type.

use crate::addr::{self, MacAddr};
use crate::LinkId;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceAddr {
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
}

impl IfaceAddr {
    pub fn prefix_len(&self) -> u8 {
        addr::mask_to_prefix(self.mask).unwrap_or(0)
    }

    pub fn network(&self) -> Ipv4Addr {
        addr::network(self.ip, self.mask)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        addr::network(ip, self.mask) == self.network()
    }
}

/// The last link state announced on the console, so state changes print
/// `%LINK-5-CHANGED` messages exactly once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LinkReport {
    #[default]
    AdminDown,
    Down,
    Up,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub mac: MacAddr,
    /// IP address (routers and PCs; switch ports have none).
    pub addr: Option<IfaceAddr>,
    /// `no shutdown` sets this. Router ports start shut down, as on real
    /// gear; switch and PC ports start enabled.
    pub admin_up: bool,
    pub description: Option<String>,
    pub link: Option<LinkId>,
    /// Subinterfaces (`GigabitEthernet0/0.10`): index of the physical port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    /// Subinterfaces: VLAN set with `encapsulation dot1Q`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dot1q: Option<u16>,
    /// Port security shut the port down (`violation shutdown`). Cleared by
    /// `shutdown` followed by `no shutdown`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub err_disabled: bool,
    /// Router tunnel interfaces (`interface Tunnel0`): source, destination
    /// and IPsec protection. See `tunnel.rs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<crate::tunnel::TunnelConfig>,
    /// Physically up: cable present, right cable type, both ends enabled.
    /// Derived by the topology, never saved.
    #[serde(skip)]
    pub oper_up: bool,
    /// Switch port put in blocking state by spanning tree. Derived.
    #[serde(skip)]
    pub blocking: bool,
    #[serde(skip)]
    pub reported: LinkReport,
}

impl Interface {
    pub fn new(name: String, mac: MacAddr, admin_up: bool) -> Self {
        Interface {
            name,
            mac,
            addr: None,
            admin_up,
            description: None,
            link: None,
            parent: None,
            dot1q: None,
            err_disabled: false,
            tunnel: None,
            oper_up: false,
            blocking: false,
            reported: LinkReport::AdminDown,
        }
    }

    pub fn is_subinterface(&self) -> bool {
        self.parent.is_some()
    }

    pub fn is_tunnel(&self) -> bool {
        self.tunnel.is_some()
    }

    /// Subinterfaces and tunnels: interfaces no cable plugs into.
    pub fn is_logical(&self) -> bool {
        self.is_subinterface() || self.is_tunnel()
    }

    /// `GigabitEthernet0/1` -> `Gig0/1`, `FastEthernet0/3` -> `Fa0/3`.
    pub fn short_name(&self) -> String {
        self.name.replace("GigabitEthernet", "Gig").replace("FastEthernet", "Fa")
    }

    /// The name IOS uses in tables like `show mac address-table` (`Fa0/1`, `Gi0/1`).
    pub fn table_name(&self) -> String {
        self.name.replace("GigabitEthernet", "Gi").replace("FastEthernet", "Fa")
    }

    /// `FastEthernet` or `GigabitEthernet`.
    pub fn kind_name(&self) -> &str {
        split_iface_name(&self.name).0
    }

    pub fn is_gigabit(&self) -> bool {
        self.name.starts_with("Gigabit")
    }

    /// Forwarding state: up and not blocked by spanning tree.
    pub fn forwarding(&self) -> bool {
        self.oper_up && !self.blocking
    }
}

/// Splits `GigabitEthernet0/1` into (`GigabitEthernet`, `0/1`).
pub fn split_iface_name(name: &str) -> (&str, &str) {
    let at = name.find(|c: char| c.is_ascii_digit()).unwrap_or(name.len());
    name.split_at(at)
}

/// Finds a port by any unambiguous abbreviation: `g0/0`, `gig0/0`,
/// `GigabitEthernet0/0`, `fa0/1`.
pub fn find_interface(ports: &[Interface], text: &str) -> Option<usize> {
    let (kind, number) = split_iface_name(text);
    if kind.is_empty() || number.is_empty() {
        return None;
    }
    let kind = kind.to_ascii_lowercase();
    ports.iter().position(|ifc| {
        let (ikind, inum) = split_iface_name(&ifc.name);
        ikind.to_ascii_lowercase().starts_with(&kind) && inum == number
    })
}

/// Builds one port per number, named `{prefix}{number}`.
pub fn make_ports(
    prefix: &str,
    numbers: impl Iterator<Item = usize>,
    admin_up: bool,
    next_mac: &mut impl FnMut() -> MacAddr,
) -> Vec<Interface> {
    numbers
        .map(|n| Interface::new(format!("{prefix}{n}"), next_mac(), admin_up))
        .collect()
}
