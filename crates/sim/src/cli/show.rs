//! `show ...` command output, formatted like IOS.

use crate::addr;
use crate::router::{RouteSource, RouteTarget, Router, ROUTER_MODEL, ROUTER_PORT_COUNT};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

impl Router {
    pub fn show_ip_interface_brief(&self) -> String {
        let mut out = format!(
            "{:<23}{:<16}{:<4}{:<7}{:<22}{}\n",
            "Interface", "IP-Address", "OK?", "Method", "Status", "Protocol"
        );
        for ifc in &self.interfaces {
            let (ip, method) = match ifc.addr {
                Some(a) => (a.ip.to_string(), "manual"),
                None => ("unassigned".to_string(), "unset"),
            };
            let status = if !ifc.admin_up {
                "administratively down"
            } else if ifc.oper_up {
                "up"
            } else {
                "down"
            };
            let protocol = if ifc.oper_up { "up" } else { "down" };
            let _ = writeln!(out, "{:<23}{:<16}{:<4}{:<7}{:<22}{}", ifc.name, ip, "YES", method, status, protocol);
        }
        out
    }

    pub fn show_interfaces(&self, only: Option<usize>) -> String {
        let mut out = String::new();
        for (i, ifc) in self.interfaces.iter().enumerate() {
            if only.is_some_and(|o| o != i) {
                continue;
            }
            let state = if !ifc.admin_up {
                "administratively down, line protocol is down (disabled)"
            } else if ifc.oper_up {
                "up, line protocol is up (connected)"
            } else {
                "down, line protocol is down (disabled)"
            };
            let _ = writeln!(out, "{} is {}", ifc.name, state);
            let _ = writeln!(out, "  Hardware is NetSim Gigabit Ethernet, address is {} (bia {})", ifc.mac, ifc.mac);
            if let Some(d) = &ifc.description {
                let _ = writeln!(out, "  Description: {d}");
            }
            if let Some(a) = ifc.addr {
                let _ = writeln!(out, "  Internet address is {}/{}", a.ip, a.prefix_len());
            }
            out.push_str("  MTU 1500 bytes, BW 1000000 Kbit, DLY 10 usec,\n");
            out.push_str("  Encapsulation ARPA, loopback not set\n");
            out.push_str("  Full-duplex, 1000Mb/s, media type is RJ45\n");
        }
        out
    }

    pub fn show_arp(&self, now: u64) -> String {
        let mut rows: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
        for ifc in self.interfaces.iter().filter(|i| i.oper_up) {
            if let Some(a) = ifc.addr {
                rows.insert(a.ip, format!("{:<10}{:<17}{:>9}   {:<16}{:<7}{}", "Internet", a.ip, "-", ifc.mac, "ARPA", ifc.name));
            }
        }
        for (ip, e) in &self.rt.arp {
            let age = now.saturating_sub(e.learned_at_ms) / 60_000;
            let name = &self.interfaces[e.iface].name;
            rows.insert(*ip, format!("{:<10}{:<17}{:>9}   {:<16}{:<7}{}", "Internet", ip, age, e.mac, "ARPA", name));
        }
        let mut out = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n".to_string();
        for row in rows.values() {
            out.push_str(row);
            out.push('\n');
        }
        out
    }

    pub fn show_ip_route(&self) -> String {
        let mut out = String::from(
            "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n\
             \x20      D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area\n\
             \x20      N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n\
             \x20      E1 - OSPF external type 1, E2 - OSPF external type 2, E - EGP\n\
             \x20      i - IS-IS, L1 - IS-IS level-1, L2 - IS-IS level-2, ia - IS-IS inter area\n\
             \x20      * - candidate default, U - per-user static route, o - ODR\n\
             \x20      P - periodic downloaded static route\n\n",
        );

        let routes = self.routing_table();
        let default = routes
            .iter()
            .find(|r| r.source == RouteSource::Static && u32::from(r.mask) == 0);
        match default.and_then(|r| r.next_hop) {
            Some(nh) => {
                let _ = writeln!(out, "Gateway of last resort is {nh} to network 0.0.0.0\n");
            }
            None => out.push_str("Gateway of last resort is not set\n\n"),
        }

        // Group by classful major network, as IOS does.
        let mut groups: BTreeMap<(Ipv4Addr, u8), Vec<_>> = BTreeMap::new();
        for r in &routes {
            let class = addr::classful_prefix(r.network);
            let major = addr::network(r.network, addr::prefix_to_mask(class));
            groups.entry((major, class)).or_default().push(r);
        }

        for ((major, class), mut members) in groups {
            members.sort_by_key(|r| (u32::from(r.network), addr::mask_to_prefix(r.mask)));
            let prefix_of = |r: &&crate::router::Route| addr::mask_to_prefix(r.mask).unwrap_or(0);
            let subnetted = members.iter().any(|r| prefix_of(r) != class);
            if subnetted {
                let mut masks: Vec<u8> = members.iter().map(prefix_of).collect();
                masks.sort_unstable();
                masks.dedup();
                if masks.len() > 1 {
                    let _ = writeln!(
                        out,
                        "     {major}/{class} is variably subnetted, {} subnets, {} masks",
                        members.len(),
                        masks.len()
                    );
                } else {
                    let _ = writeln!(out, "     {major}/{} is subnetted, {} subnets", masks[0], members.len());
                }
            }
            for r in members {
                let code = match r.source {
                    RouteSource::Connected => "C",
                    RouteSource::Local => "L",
                    RouteSource::Static if u32::from(r.mask) == 0 => "S*",
                    RouteSource::Static => "S",
                };
                let pad = if subnetted { 8 } else { 5 };
                let target = match (r.next_hop, r.iface) {
                    (Some(nh), _) => format!("[1/0] via {nh}"),
                    (None, Some(i)) => format!("is directly connected, {}", self.interfaces[i].name),
                    _ => String::new(),
                };
                let _ = writeln!(out, "{code:<pad$}{}/{} {target}", r.network, prefix_of(&r));
            }
        }
        out
    }

    pub fn show_running_config(&self) -> String {
        let mut body = String::from(
            "!\nversion 1.0\nno service timestamps log datetime msec\n\
             no service timestamps debug datetime msec\nno service password-encryption\n!\n",
        );
        let _ = writeln!(body, "hostname {}\n!\n!", self.hostname);
        for ifc in &self.interfaces {
            let _ = writeln!(body, "interface {}", ifc.name);
            if let Some(d) = &ifc.description {
                let _ = writeln!(body, " description {d}");
            }
            match ifc.addr {
                Some(a) => {
                    let _ = writeln!(body, " ip address {} {}", a.ip, a.mask);
                }
                None => body.push_str(" no ip address\n"),
            }
            body.push_str(" duplex auto\n speed auto\n");
            if !ifc.admin_up {
                body.push_str(" shutdown\n");
            }
            body.push_str("!\n");
        }
        body.push_str("ip classless\n");
        for r in &self.static_routes {
            let target = match r.target {
                RouteTarget::NextHop(nh) => nh.to_string(),
                RouteTarget::Interface(i) => self.interfaces[i].name.clone(),
            };
            let _ = writeln!(body, "ip route {} {} {target}", r.network, r.mask);
        }
        body.push_str("!\n!\nline con 0\n!\nend\n");
        format!(
            "Building configuration...\n\nCurrent configuration : {} bytes\n{body}\n",
            body.len()
        )
    }

    /// Like IOS, lists the most recent commands (the last 10 by default).
    pub fn show_history(&self) -> String {
        let skip = self.history.len().saturating_sub(10);
        self.history.iter().skip(skip).map(|l| format!("  {l}\n")).collect()
    }

    pub fn show_version(&self) -> String {
        format!(
            "NetSim IOS-style Software, {ROUTER_MODEL} (simulated)\n\
             Phase 1 build: static routing, ARP, ICMP\n\n\
             {} uptime is 0 minutes\n\
             {ROUTER_MODEL} processor with 512K bytes of memory.\n\
             {ROUTER_PORT_COUNT} Gigabit Ethernet interfaces\n\
             Configuration register is 0x2102\n",
            self.hostname
        )
    }
}
