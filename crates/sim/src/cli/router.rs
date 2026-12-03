//! Router-only commands: addressing, static routes, ping, ARP and routing
//! table output.

use super::commands::{iface_arg, ip_arg, line_arg, num_arg, word_arg};
use super::parser::{Arg, Cmd};
use super::{CliMode, IosDevice, IosShell, Platform};
use crate::addr;
use crate::device::Action;
use crate::interface::{find_interface, IfaceAddr, Interface};
use crate::acl::{self, AclDir, AclPlace, NamedAcl};
use crate::nat::{NatPool, NatRule, NatTarget};
use crate::ospf::{OspfConfig, OspfNetwork};
use crate::rip::RipConfig;
use crate::router::{RouteSource, RouteTarget, Router, StaticRoute, ROUTER_MODEL};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

impl IosDevice for Router {
    fn platform(&self) -> Platform {
        if self.is_firewall() {
            Platform::Asa
        } else {
            Platform::Router
        }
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
            Cmd::Asa(c) => self.run_asa(c, args, now, actions),
            Cmd::Ping => self.start_ping(ip_arg(args, 0), actions),
            Cmd::ShowArp => say(actions, self.show_arp(now)),
            Cmd::ShowIpInterfaceBrief => say(actions, self.show_ip_interface_brief()),
            Cmd::ShowIpRoute => say(actions, self.show_ip_route(now)),
            Cmd::ClearArp => self.rt.arp.clear(),
            Cmd::IpRoute | Cmd::NoIpRoute => self.configure_static_route(cmd == Cmd::IpRoute, args, actions),
            Cmd::IpAddress | Cmd::NoIpAddress => {
                let CliMode::InterfaceConfig(i) = self.shell.mode else { return };
                self.configure_address(i, cmd, args, actions);
            }
            _ if self.run_routing(cmd, args, now, actions) => {}
            _ if self.run_security(cmd, args, now, actions) => {}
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
        self.acl_iface_config_lines(&ifc.name, out);
        self.nat_iface_config_lines(&ifc.name, out);
        self.firewall_iface_config_lines(&ifc.name, out);
        self.ospf_iface_config_lines(&ifc.name, out);
        self.hsrp_config_lines(&ifc.name, out);
        if let Some(tunnel) = &ifc.tunnel {
            tunnel.config_lines(out);
        }
        self.crypto_iface_config_lines(&ifc.name, out);
        if !ifc.is_logical() {
            out.push_str(" duplex auto\n speed auto\n");
        }
    }

    fn config_global_lines(&self, out: &mut String) {
        self.crypto_config_lines(out);
        self.firewall_config_lines(out);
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
        self.ospf_config_lines(out);
        self.rip_config_lines(out);
        self.nat_config_lines(out);
        out.push_str("ip classless\n");
        for r in &self.static_routes {
            let target = match r.target {
                RouteTarget::NextHop(nh) => nh.to_string(),
                RouteTarget::Interface(i) => self.interfaces[i].name.clone(),
            };
            let _ = writeln!(out, "ip route {} {} {target}", r.network, r.mask);
        }
        self.acl_config_lines(out);
        for server in &self.ntp.servers {
            let _ = writeln!(out, "!\nntp server {server}");
        }
    }

    fn own_running_config(&self) -> Option<String> {
        self.is_firewall().then(|| self.asa_running_config())
    }

    fn clock_ms(&self, now: u64) -> Option<u64> {
        Some(Router::clock_ms(self, now))
    }

    fn show_version(&self) -> String {
        if self.is_firewall() {
            return self.asa_show_version();
        }
        format!(
            "Topolio IOS-style Software, {ROUTER_MODEL} (simulated)\n\
             Build: static routing, OSPF, RIP, NAT/PAT, ACL, GRE tunnels, IPsec VPN, zone-based firewall, DHCP server\n\n\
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

    fn show_ip_route(&self, now: u64) -> String {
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
        let default = routes.iter().find(|r| u32::from(r.mask) == 0);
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
                    RouteSource::Rip if u32::from(r.mask) == 0 => "R*",
                    RouteSource::Rip => "R",
                    RouteSource::Ospf if r.inter_area => "O IA",
                    RouteSource::Ospf => "O",
                };
                let pad = if subnetted { 8 } else { 5 };
                let target = match (r.next_hop, r.iface) {
                    (Some(nh), Some(i)) if r.since.is_some() => format!(
                        "[{}/{}] via {nh}, {}, {}",
                        r.source.distance(),
                        r.metric,
                        crate::router::hms(now.saturating_sub(r.since.unwrap_or(now))),
                        self.interfaces[i].name
                    ),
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

impl Router {
    /// OSPF, RIP, NAT and access list commands. False if `cmd` is not one.
    fn run_routing(&mut self, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) -> bool {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        let mode = self.shell.mode;
        let iface_mode = match mode {
            CliMode::InterfaceConfig(i) => Some(i),
            _ => None,
        };
        match cmd {
            // ----- router ospf / rip ------------------------------------
            Cmd::RouterOspf => {
                let process = num_arg(args, 0) as u16;
                match &self.ospf {
                    Some(cfg) if cfg.process != process => {
                        say(actions, format!("% This simulator runs one OSPF process; process {} is configured\n", cfg.process));
                        return true;
                    }
                    Some(_) => {}
                    None => self.ospf = Some(OspfConfig::new(process)),
                }
                self.shell.mode = CliMode::RouterOspf;
            }
            Cmd::NoRouterOspf => {
                if self.ospf.as_ref().is_some_and(|c| c.process == num_arg(args, 0) as u16) {
                    self.ospf = None;
                }
            }
            Cmd::RouterRip => {
                if self.rip.is_none() {
                    self.rip = Some(RipConfig::default());
                }
                self.shell.mode = CliMode::RouterRip;
            }
            Cmd::NoRouterRip => self.rip = None,
            Cmd::OspfNetwork | Cmd::NoOspfNetwork => {
                let Some(cfg) = self.ospf.as_mut() else { return true };
                let (ip, wildcard) = (ip_arg(args, 0), ip_arg(args, 1));
                let network = Ipv4Addr::from(u32::from(ip) & !u32::from(wildcard));
                let n = OspfNetwork { network, wildcard, area: num_arg(args, 2) };
                cfg.networks.retain(|o| (o.network, o.wildcard) != (n.network, n.wildcard));
                if cmd == Cmd::OspfNetwork {
                    cfg.networks.push(n);
                }
            }
            Cmd::OspfRouterId | Cmd::NoOspfRouterId => {
                let Some(cfg) = self.ospf.as_mut() else { return true };
                cfg.router_id = (cmd == Cmd::OspfRouterId).then(|| ip_arg(args, 0));
                // A new router ID takes effect at once (IOS would ask for
                // `clear ip ospf process`).
                self.rt.ospf.router_id = None;
            }
            Cmd::ClearIpOspfProcess => {
                self.rt.ospf = Default::default();
            }
            Cmd::PassiveInterface | Cmd::NoPassiveInterface => {
                let text = word_arg(args, 0);
                let Some(i) = find_interface(&self.interfaces, &text) else {
                    say(actions, format!("% Interface {text} does not exist\n"));
                    return true;
                };
                let name = self.interfaces[i].name.clone();
                let list = match mode {
                    CliMode::RouterOspf => self.ospf.as_mut().map(|c| &mut c.passive),
                    _ => self.rip.as_mut().map(|c| &mut c.passive),
                };
                let Some(list) = list else { return true };
                list.retain(|n| *n != name);
                if cmd == Cmd::PassiveInterface {
                    list.push(name);
                }
            }
            Cmd::RipVersion | Cmd::NoRipVersion => {
                let Some(cfg) = self.rip.as_mut() else { return true };
                cfg.version = (cmd == Cmd::RipVersion).then(|| num_arg(args, 0) as u8);
            }
            Cmd::RipNetwork | Cmd::NoRipNetwork => {
                let Some(cfg) = self.rip.as_mut() else { return true };
                let net = crate::rip::classful_network(ip_arg(args, 0));
                cfg.networks.retain(|n| *n != net);
                if cmd == Cmd::RipNetwork {
                    cfg.networks.push(net);
                }
            }
            Cmd::AutoSummary | Cmd::NoAutoSummary => {
                let Some(cfg) = self.rip.as_mut() else { return true };
                cfg.auto_summary = cmd == Cmd::AutoSummary;
            }
            Cmd::IpOspfCost | Cmd::NoIpOspfCost | Cmd::IpOspfPriority | Cmd::NoIpOspfPriority => {
                let Some(i) = iface_mode else { return true };
                let name = self.interfaces[i].name.clone();
                let entry = self.ospf_ifaces.entry(name.clone()).or_default();
                match cmd {
                    Cmd::IpOspfCost => entry.cost = Some(num_arg(args, 0)),
                    Cmd::NoIpOspfCost => entry.cost = None,
                    Cmd::IpOspfPriority => entry.priority = Some(num_arg(args, 0) as u8),
                    _ => entry.priority = None,
                }
                if entry.is_default() {
                    self.ospf_ifaces.remove(&name);
                }
            }
            Cmd::ShowIpProtocols => {
                let text = self.show_ospf_protocol(now) + &self.show_rip_protocol(now);
                say(actions, text);
                return true;
            }
            Cmd::ShowIpOspf => {
                say(actions, self.show_ip_ospf(now));
                return true;
            }
            Cmd::ShowIpOspfNeighbor => {
                say(actions, self.show_ip_ospf_neighbor(now));
                return true;
            }
            Cmd::ShowIpOspfInterfaceBrief => {
                say(actions, self.show_ip_ospf_interface_brief());
                return true;
            }
            Cmd::ShowIpOspfDatabase => {
                say(actions, self.show_ip_ospf_database(now));
                return true;
            }
            Cmd::ShowIpRipDatabase => {
                say(actions, self.show_ip_rip_database(now));
                return true;
            }

            // ----- NAT ---------------------------------------------------
            Cmd::NatInside | Cmd::NatOutside | Cmd::NoNatInside | Cmd::NoNatOutside => {
                let Some(i) = iface_mode else { return true };
                let name = self.interfaces[i].name.clone();
                let list = if matches!(cmd, Cmd::NatInside | Cmd::NoNatInside) { &mut self.nat.inside } else { &mut self.nat.outside };
                list.retain(|n| *n != name);
                if matches!(cmd, Cmd::NatInside | Cmd::NatOutside) {
                    list.push(name);
                }
            }
            Cmd::NatStatic | Cmd::NoNatStatic => {
                let pair = (ip_arg(args, 0), ip_arg(args, 1));
                if cmd == Cmd::NatStatic {
                    if self.nat.statics.iter().any(|(l, g)| (*l == pair.0) != (*g == pair.1) && (*l == pair.0 || *g == pair.1)) {
                        say(actions, format!("% {} already mapped\n", pair.0));
                        return true;
                    }
                    if !self.nat.statics.contains(&pair) {
                        self.nat.statics.push(pair);
                    }
                } else {
                    self.nat.statics.retain(|p| *p != pair);
                    self.rt.nat.entries.retain(|e| e.local.0 != pair.0);
                }
            }
            Cmd::NatListPool | Cmd::NatListPoolOverload | Cmd::NatListInterfaceOverload => {
                let acl = num_arg(args, 0) as u16;
                let target = match cmd {
                    Cmd::NatListInterfaceOverload => NatTarget::Interface(self.interfaces[iface_arg(args, 1)].name.clone()),
                    _ => NatTarget::Pool(word_arg(args, 1)),
                };
                if let NatTarget::Pool(name) = &target {
                    if !self.nat.pools.iter().any(|p| &p.name == name) {
                        say(actions, format!("%Pool {name} not found\n"));
                        return true;
                    }
                }
                self.nat.rules.retain(|r| r.acl != acl);
                self.nat.rules.push(NatRule { acl, target, overload: cmd != Cmd::NatListPool });
            }
            Cmd::NoNatList => {
                let acl = num_arg(args, 0) as u16;
                self.nat.rules.retain(|r| r.acl != acl);
            }
            Cmd::NatPool => {
                let (name, start, end, mask) = (word_arg(args, 0), ip_arg(args, 1), ip_arg(args, 2), ip_arg(args, 3));
                if addr::mask_to_prefix(mask).is_none() || u32::from(end) < u32::from(start) {
                    say(actions, "%Pool start/end address or netmask invalid\n".into());
                    return true;
                }
                if addr::network(start, mask) != addr::network(end, mask) {
                    say(actions, "%End address is not in the same subnet as the start address\n".into());
                    return true;
                }
                self.nat.pools.retain(|p| p.name != name);
                self.nat.pools.push(NatPool { name, start, end, mask });
            }
            Cmd::NoNatPool => {
                let name = word_arg(args, 0);
                if self.nat.rules.iter().any(|r| r.target == NatTarget::Pool(name.clone())) {
                    say(actions, format!("%Pool {name} in use, cannot destroy\n"));
                    return true;
                }
                self.nat.pools.retain(|p| p.name != name);
            }
            Cmd::AccessListPermit | Cmd::AccessListDeny => {
                let n = num_arg(args, 0) as u16;
                let entry = acl::parse_entry(acl::number_is_extended(n), cmd == Cmd::AccessListPermit, &line_arg(args, 1));
                match entry.and_then(|e| self.acl_add(&n.to_string(), e, AclPlace::End)) {
                    Ok(()) => {}
                    Err(msg) => {
                        say(actions, format!("{msg}\n"));
                        return true;
                    }
                }
            }
            Cmd::NoAccessList => {
                self.acl_delete(&num_arg(args, 0).to_string());
            }
            Cmd::IpAccessListStandard | Cmd::IpAccessListExtended => {
                let (name, extended) = (word_arg(args, 0), cmd == Cmd::IpAccessListExtended);
                if name.parse::<u16>().is_ok() {
                    say(actions, "% Named access lists cannot be numbers here; use \"access-list <number> ...\"\n".into());
                    return true;
                }
                match self.named_acls.iter().position(|a| a.name == name) {
                    Some(i) if self.named_acls[i].extended != extended => {
                        let kind = if self.named_acls[i].extended { "an extended" } else { "a standard" };
                        say(actions, format!("% Access-list {name} is {kind} list\n"));
                        return true;
                    }
                    Some(i) => self.shell.mode = CliMode::AclConfig(i, extended),
                    None => {
                        self.named_acls.push(NamedAcl { name, extended, entries: Vec::new() });
                        self.shell.mode = CliMode::AclConfig(self.named_acls.len() - 1, extended);
                    }
                }
            }
            Cmd::NoIpAccessList => {
                if !self.acl_delete(&word_arg(args, 0)) {
                    say(actions, "% Access list does not exist\n".into());
                    return true;
                }
            }
            Cmd::AclPermit | Cmd::AclDeny | Cmd::AclSeqPermit | Cmd::AclSeqDeny | Cmd::NoAclSeq => {
                let CliMode::AclConfig(index, extended) = mode else { return false };
                let Some(id) = self.named_acls.get(index).map(|a| a.name.clone()) else { return true };
                let result = match cmd {
                    Cmd::NoAclSeq => {
                        if self.acl_remove_seq(&id, num_arg(args, 0)) {
                            Ok(())
                        } else {
                            Err("% Invalid sequence number".to_string())
                        }
                    }
                    _ => {
                        let permit = matches!(cmd, Cmd::AclPermit | Cmd::AclSeqPermit);
                        let (place, line) = match cmd {
                            Cmd::AclPermit | Cmd::AclDeny => (AclPlace::End, line_arg(args, 0)),
                            _ => (AclPlace::Seq(num_arg(args, 0)), line_arg(args, 1)),
                        };
                        acl::parse_entry(extended, permit, &line).and_then(|e| self.acl_add(&id, e, place))
                    }
                };
                if let Err(msg) = result {
                    say(actions, format!("{msg}\n"));
                    return true;
                }
            }
            Cmd::IpAccessGroupIn | Cmd::IpAccessGroupOut | Cmd::NoIpAccessGroupIn | Cmd::NoIpAccessGroupOut => {
                let Some(i) = iface_mode else { return true };
                let dir = if matches!(cmd, Cmd::IpAccessGroupIn | Cmd::NoIpAccessGroupIn) { AclDir::In } else { AclDir::Out };
                let id = matches!(cmd, Cmd::IpAccessGroupIn | Cmd::IpAccessGroupOut).then(|| word_arg(args, 0));
                self.acl_bind(i, dir, id);
            }
            Cmd::ClearAccessListCounters => {
                let id = args.first().map(|_| word_arg(args, 0));
                self.acl_clear_counters(id.as_deref());
                return true;
            }
            Cmd::ShowIpNatTranslations => {
                say(actions, self.show_ip_nat_translations(now));
                return true;
            }
            Cmd::ShowIpNatStatistics => {
                say(actions, self.show_ip_nat_statistics(now));
                return true;
            }
            Cmd::ShowAccessLists => {
                let only = args.first().map(|_| word_arg(args, 0));
                say(actions, self.show_access_lists(only.as_deref()));
                return true;
            }
            Cmd::ClearIpNatTranslations => {
                self.rt.nat.entries.clear();
                return true;
            }
            _ => return false,
        }
        actions.push(Action::ConfigChanged);
        true
    }
}
