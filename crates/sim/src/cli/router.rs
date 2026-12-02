//! Router-only commands: addressing, static routes, ping, ARP and routing
//! table output.

use super::commands::{iface_arg, ip_arg};
use super::parser::{Arg, Cmd};
use super::{CliMode, IosDevice, IosShell, Platform};
use crate::addr;
use crate::device::Action;
use crate::interface::{IfaceAddr, Interface};
use crate::router::{RouteSource, RouteTarget, Router, StaticRoute, ROUTER_MODEL};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

impl IosDevice for Router {
    const PLATFORM: Platform = Platform::Router;
    const DEFAULT_HOSTNAME: &'static str = "Router";

    fn shell(&self) -> &IosShell {
        &self.shell
    }
    fn shell_mut(&mut self) -> &mut IosShell {
        &mut self.shell
    }
    fn ports(&self) -> &[Interface] {
        &self.interfaces
    }
    fn ports_mut(&mut self) -> &mut [Interface] {
        &mut self.interfaces
    }

    fn is_busy(&self) -> bool {
        self.rt.ping.is_some()
    }

    fn run_own(&mut self, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        match cmd {
            Cmd::Ping => self.start_ping(ip_arg(args, 0), actions),
            Cmd::ShowArp => say(actions, self.show_arp(now)),
            Cmd::ShowIpInterfaceBrief => say(actions, self.show_ip_interface_brief()),
            Cmd::ShowIpRoute => say(actions, self.show_ip_route()),
            Cmd::ClearArp => self.rt.arp.clear(),
            Cmd::IpRoute | Cmd::NoIpRoute => self.configure_static_route(cmd == Cmd::IpRoute, args, actions),
            Cmd::IpAddress | Cmd::NoIpAddress => {
                let CliMode::InterfaceConfig(i) = self.shell.mode else { return };
                self.configure_address(i, cmd, args, actions);
            }
            _ => {}
        }
    }

    fn config_iface_lines(&self, port: usize, out: &mut String) {
        match self.interfaces[port].addr {
            Some(a) => {
                let _ = writeln!(out, " ip address {} {}", a.ip, a.mask);
            }
            None => out.push_str(" no ip address\n"),
        }
        out.push_str(" duplex auto\n speed auto\n");
    }

    fn config_global_lines(&self, out: &mut String) {
        out.push_str("ip classless\n");
        for r in &self.static_routes {
            let target = match r.target {
                RouteTarget::NextHop(nh) => nh.to_string(),
                RouteTarget::Interface(i) => self.interfaces[i].name.clone(),
            };
            let _ = writeln!(out, "ip route {} {} {target}", r.network, r.mask);
        }
    }

    fn show_version(&self) -> String {
        format!(
            "NetSim IOS-style Software, {ROUTER_MODEL} (simulated)\n\
             Build: static routing, ARP, ICMP\n\n\
             {} uptime is 0 minutes\n\
             {ROUTER_MODEL} processor with 512K bytes of memory.\n\
             {} Gigabit Ethernet interfaces\n\
             Configuration register is 0x2102\n",
            self.shell.hostname,
            self.interfaces.len()
        )
    }

    fn port_config_changed(&mut self, port: usize) {
        self.forget_arp_on(port);
    }
}

impl Router {
    fn configure_address(&mut self, i: usize, cmd: Cmd, args: &[Arg], actions: &mut Vec<Action>) {
        if cmd == Cmd::IpAddress {
            let (ip, mask) = (ip_arg(args, 0), ip_arg(args, 1));
            if let Err(message) = self.validate_iface_addr(i, ip, mask) {
                actions.push(Action::Console(message));
                return;
            }
            self.interfaces[i].addr = Some(IfaceAddr { ip, mask });
        } else {
            self.interfaces[i].addr = None;
        }
        self.forget_arp_on(i);
        actions.push(Action::ConfigChanged);
    }

    fn validate_iface_addr(&self, i: usize, ip: Ipv4Addr, mask: Ipv4Addr) -> Result<(), String> {
        let prefix = match addr::mask_to_prefix(mask) {
            Some(p) if p > 0 => p,
            _ => return Err(format!("Bad mask 0x{:X} for address {ip}\n", u32::from(mask))),
        };
        let candidate = IfaceAddr { ip, mask };
        if prefix < 31 && (ip == candidate.network() || ip == addr::broadcast(ip, mask)) {
            return Err(format!("Bad mask /{prefix} for address {ip}\n"));
        }
        for (j, other) in self.interfaces.iter().enumerate() {
            if j == i {
                continue;
            }
            if let Some(b) = other.addr {
                if b.contains(ip) || candidate.contains(b.ip) {
                    return Err(format!("% {} overlaps with {}\n", candidate.network(), other.name));
                }
            }
        }
        Ok(())
    }

    fn configure_static_route(&mut self, add: bool, args: &[Arg], actions: &mut Vec<Action>) {
        let (network, mask) = (ip_arg(args, 0), ip_arg(args, 1));
        if addr::mask_to_prefix(mask).is_none() || addr::network(network, mask) != network {
            actions.push(Action::Console("%Inconsistent address and mask\n".into()));
            return;
        }
        let target = match args.get(2) {
            Some(Arg::Ip(nh)) => RouteTarget::NextHop(*nh),
            Some(Arg::Iface(_)) => RouteTarget::Interface(iface_arg(args, 2)),
            _ => return,
        };
        let route = StaticRoute { network, mask, target };
        let existing = self.static_routes.iter().position(|r| *r == route);
        match (add, existing) {
            (true, None) => self.static_routes.push(route),
            (true, Some(_)) => return,
            (false, Some(pos)) => {
                self.static_routes.remove(pos);
            }
            (false, None) => {
                actions.push(Action::Console("%No matching route to delete\n".into()));
                return;
            }
        }
        actions.push(Action::ConfigChanged);
    }

    // ----- show ----------------------------------------------------------

    fn show_ip_interface_brief(&self) -> String {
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

    fn show_arp(&self, now: u64) -> String {
        let row = |ip: Ipv4Addr, age: String, mac, name: &str| {
            format!("{:<10}{:<17}{:>9}   {:<16}{:<7}{}", "Internet", ip, age, mac, "ARPA", name)
        };
        let mut rows: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
        for ifc in self.interfaces.iter().filter(|i| i.oper_up) {
            if let Some(a) = ifc.addr {
                rows.insert(a.ip, row(a.ip, "-".into(), ifc.mac, &ifc.name));
            }
        }
        for (ip, e) in &self.rt.arp {
            let age = now.saturating_sub(e.learned_at_ms) / 60_000;
            rows.insert(*ip, row(*ip, age.to_string(), e.mac, &self.interfaces[e.iface].name));
        }
        let mut out = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n".to_string();
        for row in rows.values() {
            out.push_str(row);
            out.push('\n');
        }
        out
    }

    fn show_ip_route(&self) -> String {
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
}
