//! Router-only commands: addressing, static routes, ping, ARP and routing
//! table output.

use super::commands::{iface_arg, ip_arg, num_arg, word_arg};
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
    fn platform(&self) -> Platform {
        Platform::Router
    }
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
            Cmd::InterfaceSub => {
                let Some(Arg::SubIface(parent, number)) = args.first() else { return };
                let i = self.subinterface(*parent, *number);
                self.shell.mode = CliMode::InterfaceConfig(i);
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoInterfaceSub => {
                let Some(Arg::SubIface(parent, number)) = args.first() else { return };
                let name = format!("{}.{number}", self.interfaces[*parent].name);
                if let Some(i) = self.interfaces.iter().position(|i| i.name == name) {
                    self.remove_subinterface(i);
                    actions.push(Action::ConfigChanged);
                }
            }
            Cmd::Encapsulation => {
                let CliMode::InterfaceConfig(i) = self.shell.mode else { return };
                if !self.interfaces[i].is_subinterface() {
                    say(actions, "% Encapsulation is only supported on subinterfaces in this simulator\n".into());
                    return;
                }
                let vlan = num_arg(args, 0) as u16;
                let parent = self.interfaces[i].parent;
                let taken = self
                    .interfaces
                    .iter()
                    .enumerate()
                    .any(|(j, o)| j != i && o.parent == parent && o.dot1q == Some(vlan));
                if taken {
                    say(actions, format!("% VLAN {vlan} is already in use on another subinterface\n"));
                    return;
                }
                self.interfaces[i].dot1q = Some(vlan);
                self.forget_arp_on(i);
                actions.push(Action::ConfigChanged);
            }
            Cmd::IpDhcpPool => {
                let i = self.dhcp.pool_index(&word_arg(args, 0));
                self.shell.mode = CliMode::DhcpConfig(i);
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoIpDhcpPool => {
                if self.dhcp.remove_pool(&word_arg(args, 0)) {
                    actions.push(Action::ConfigChanged);
                } else {
                    say(actions, "%Pool does not exist\n".into());
                }
            }
            Cmd::IpDhcpExcluded | Cmd::NoIpDhcpExcluded => {
                let low = ip_arg(args, 0);
                let high = if args.len() > 1 { ip_arg(args, 1) } else { low };
                if u32::from(high) < u32::from(low) {
                    say(actions, "% Invalid range\n".into());
                    return;
                }
                let range = (low, high);
                if cmd == Cmd::IpDhcpExcluded {
                    if !self.dhcp.excluded.contains(&range) {
                        self.dhcp.excluded.push(range);
                    }
                } else {
                    self.dhcp.excluded.retain(|r| *r != range);
                }
                actions.push(Action::ConfigChanged);
            }
            Cmd::DhcpNetwork | Cmd::DhcpDefaultRouter | Cmd::DhcpDnsServer => {
                let CliMode::DhcpConfig(p) = self.shell.mode else { return };
                let Some(pool) = self.dhcp.pools.get_mut(p) else { return };
                match cmd {
                    Cmd::DhcpNetwork => {
                        let (net, mask) = (ip_arg(args, 0), ip_arg(args, 1));
                        if addr::mask_to_prefix(mask).is_none() {
                            say(actions, "% Invalid mask\n".into());
                            return;
                        }
                        pool.network = Some((addr::network(net, mask), mask));
                    }
                    Cmd::DhcpDefaultRouter => pool.default_router = Some(ip_arg(args, 0)),
                    _ => pool.dns_server = Some(ip_arg(args, 0)),
                }
                actions.push(Action::ConfigChanged);
            }
            Cmd::ShowIpDhcpBinding => say(actions, self.show_ip_dhcp_binding()),
            Cmd::ShowClock => say(actions, self.show_clock(now)),
            Cmd::ShowNtpStatus => say(actions, self.show_ntp_status(now)),
            Cmd::ShowNtpAssociations => say(actions, self.show_ntp_associations(now)),
            Cmd::NtpServer | Cmd::NoNtpServer => {
                let ip = ip_arg(args, 0);
                self.ntp.servers.retain(|s| *s != ip);
                if cmd == Cmd::NtpServer {
                    self.ntp.servers.push(ip);
                }
                self.ntp_servers_changed(actions);
                actions.push(Action::ConfigChanged);
            }
            Cmd::ClockTimezone => {
                self.ntp.timezone = Some((word_arg(args, 0), num_arg(args, 1) as u8));
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoClockTimezone => {
                self.ntp.timezone = None;
                actions.push(Action::ConfigChanged);
            }
            Cmd::ShowStandby => say(actions, self.show_standby()),
            Cmd::ShowStandbyBrief => say(actions, self.show_standby_brief()),
            Cmd::StandbyIp | Cmd::StandbyPriority | Cmd::StandbyPreempt | Cmd::NoStandbyPreempt | Cmd::NoStandby => {
                let CliMode::InterfaceConfig(i) = self.shell.mode else { return };
                self.configure_standby(i, cmd, args, actions);
            }
            _ => {}
        }
    }

    fn config_iface_lines(&self, port: usize, out: &mut String) {
        let ifc = &self.interfaces[port];
        if let Some(vlan) = ifc.dot1q {
            let _ = writeln!(out, " encapsulation dot1Q {vlan}");
        }
        match ifc.addr {
            Some(a) => {
                let _ = writeln!(out, " ip address {} {}", a.ip, a.mask);
            }
            None => out.push_str(" no ip address\n"),
        }
        self.hsrp_config_lines(&ifc.name, out);
        if !ifc.is_subinterface() {
            out.push_str(" duplex auto\n speed auto\n");
        }
    }

    fn config_global_lines(&self, out: &mut String) {
        if let Some((name, hours)) = &self.ntp.timezone {
            let _ = writeln!(out, "clock timezone {name} {hours} 0\n!");
        }
        for (low, high) in &self.dhcp.excluded {
            if low == high {
                let _ = writeln!(out, "ip dhcp excluded-address {low}");
            } else {
                let _ = writeln!(out, "ip dhcp excluded-address {low} {high}");
            }
        }
        if !self.dhcp.excluded.is_empty() {
            out.push_str("!\n");
        }
        for pool in &self.dhcp.pools {
            let _ = writeln!(out, "ip dhcp pool {}", pool.name);
            if let Some((net, mask)) = pool.network {
                let _ = writeln!(out, " network {net} {mask}");
            }
            if let Some(gw) = pool.default_router {
                let _ = writeln!(out, " default-router {gw}");
            }
            if let Some(dns) = pool.dns_server {
                let _ = writeln!(out, " dns-server {dns}");
            }
            out.push_str("!\n");
        }
        out.push_str("ip classless\n");
        for r in &self.static_routes {
            let target = match r.target {
                RouteTarget::NextHop(nh) => nh.to_string(),
                RouteTarget::Interface(i) => self.interfaces[i].name.clone(),
            };
            let _ = writeln!(out, "ip route {} {} {target}", r.network, r.mask);
        }
        for server in &self.ntp.servers {
            let _ = writeln!(out, "!\nntp server {server}");
        }
    }

    fn show_version(&self) -> String {
        format!(
            "NetSim IOS-style Software, {ROUTER_MODEL} (simulated)\n\
             Build: static routing, ARP, ICMP, 802.1Q subinterfaces, DHCP server\n\n\
             {} uptime is 0 minutes\n\
             {ROUTER_MODEL} processor with 512K bytes of memory.\n\
             {} Gigabit Ethernet interfaces\n\
             Configuration register is 0x2102\n",
            self.shell.hostname,
            self.physical_count()
        )
    }

    fn port_config_changed(&mut self, port: usize) {
        self.forget_arp_on(port);
    }
}

impl Router {
    /// `standby <group> ip|priority|preempt`, `no standby <group> [preempt]`.
    fn configure_standby(&mut self, i: usize, cmd: Cmd, args: &[Arg], actions: &mut Vec<Action>) {
        let group = num_arg(args, 0) as u8;
        match cmd {
            Cmd::StandbyIp => {
                let vip = ip_arg(args, 1);
                match self.interfaces[i].addr {
                    Some(a) if !a.contains(vip) => {
                        actions.push(Action::Console(format!(
                            "% Warning: address {vip} is not within a subnet on this interface\n"
                        )));
                        return;
                    }
                    Some(a) if a.ip == vip => {
                        actions.push(Action::Console(format!("% address {vip} in group {group} is the interface address\n")));
                        return;
                    }
                    _ => {}
                }
                self.hsrp_group_mut(i, group).virtual_ip = Some(vip);
            }
            Cmd::StandbyPriority => self.hsrp_group_mut(i, group).priority = num_arg(args, 1) as u8,
            Cmd::StandbyPreempt => self.hsrp_group_mut(i, group).preempt = true,
            Cmd::NoStandbyPreempt => self.hsrp_group_mut(i, group).preempt = false,
            _ => {
                if !self.remove_hsrp_group(i, group) {
                    return;
                }
            }
        }
        actions.push(Action::ConfigChanged);
    }

    /// `standby ...` lines of an interface in `show running-config`.
    pub(crate) fn hsrp_config_lines(&self, iface: &str, out: &mut String) {
        for g in self.hsrp.iter().filter(|g| g.iface == iface) {
            if let Some(vip) = g.virtual_ip {
                let _ = writeln!(out, " standby {} ip {vip}", g.group);
            }
            if g.priority != crate::hsrp::DEFAULT_PRIORITY {
                let _ = writeln!(out, " standby {} priority {}", g.group, g.priority);
            }
            if g.preempt {
                let _ = writeln!(out, " standby {} preempt", g.group);
            }
        }
    }

    fn configure_address(&mut self, i: usize, cmd: Cmd, args: &[Arg], actions: &mut Vec<Action>) {
        if cmd == Cmd::IpAddress && self.interfaces[i].is_subinterface() && self.interfaces[i].dot1q.is_none() {
            actions.push(Action::Console(
                "% Configuring IP routing on a LAN subinterface is only allowed if that\n\
                 subinterface is already configured as part of an IEEE 802.10, IEEE 802.1Q,\n\
                 or ISL vLAN.\n\n"
                    .into(),
            ));
            return;
        }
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

    fn show_ip_dhcp_binding(&self) -> String {
        let mut out = String::from(
            "IP address       Client-ID/              Lease expiration        Type\n\
             \x20                Hardware address\n",
        );
        let mut rows: Vec<_> = self.dhcp.bindings.iter().collect();
        rows.sort_by_key(|b| u32::from(b.ip));
        for b in rows {
            let _ = writeln!(out, "{:<17}{:<24}{:<24}Automatic", b.ip, b.mac, "Infinite");
        }
        out
    }

    pub(crate) fn show_ip_interface_brief(&self) -> String {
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
