//! Switch-only commands: VLANs, switchport modes, MAC address table,
//! spanning tree and EtherChannel. A layer 3 switch adds SVIs, `ip
//! routing`, static routes, HSRP and the DHCP server; those commands are
//! handed to its routing engine (a [`Router`] without ports), so they
//! behave exactly as on a router.

use super::commands::{num_arg, word_arg};
use super::parser::{Arg, Cmd};
use super::{CliMode, IosDevice, IosShell, Platform};
use crate::device::Action;
use crate::interface::Interface;
use crate::router::Router;
use crate::switch::{
    ChannelGroup, ChannelMode, PortMode, PortRole, PortState, StpMode, Switch, SwitchPort, DEFAULT_STP_PRIORITY,
    ROOT_PRIMARY_PRIORITY, ROOT_SECONDARY_PRIORITY,
    DEFAULT_VLAN, FAST_PORT_COUNT, GIGABIT_PORT_COUNT, L3_SWITCH_MODEL, SWITCH_MODEL,
};
use std::collections::BTreeSet;
use std::fmt::Write;

impl IosDevice for Switch {
    fn platform(&self) -> Platform {
        if self.is_layer3() {
            Platform::L3Switch
        } else {
            Platform::Switch
        }
    }
    const DEFAULT_HOSTNAME: &'static str = "Switch";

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
        Switch::is_busy(self)
    }

    fn run_own(&mut self, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        let mode = self.shell.mode;
        if !self.is_layer3() && self.run_l2_mgmt(cmd, args, now, actions) {
            return;
        }
        match cmd {
            Cmd::ShowMacAddressTable => say(actions, self.show_mac_address_table(now)),
            Cmd::ClearMacAddressTable => self.rt.mac_table.clear(),
            Cmd::ShowSpanningTree => say(actions, self.show_spanning_tree(now, None)),
            Cmd::ShowSpanningTreeVlan => {
                let vlan = num_arg(args, 0) as u16;
                let text = self.show_spanning_tree(now, Some(vlan));
                if text.is_empty() {
                    say(actions, format!("Spanning tree instance(s) for vlan {vlan} does not exist.\n"));
                } else {
                    say(actions, text);
                }
            }
            Cmd::SpanningTreeVlanPriority
            | Cmd::NoSpanningTreeVlanPriority
            | Cmd::SpanningTreeVlanRootPrimary
            | Cmd::SpanningTreeVlanRootSecondary
            | Cmd::NoSpanningTreeVlanRoot => self.run_spanning_tree_vlan(cmd, args, actions),
            Cmd::ShowVlanBrief => say(actions, self.show_vlan_brief()),
            Cmd::ShowInterfacesTrunk => say(actions, self.show_interfaces_trunk()),
            Cmd::ShowEtherchannelSummary => say(actions, self.show_etherchannel_summary()),
            Cmd::ShowLacpNeighbor => say(actions, self.show_lacp_neighbor(now)),
            _ if self.run_port_security(cmd, args, actions) => {}

            Cmd::Vlan => {
                let id = num_arg(args, 0) as u16;
                self.ensure_vlan(id);
                self.shell.mode = CliMode::VlanConfig(id);
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoVlan => {
                let id = num_arg(args, 0) as u16;
                if id == DEFAULT_VLAN {
                    say(actions, "%Default VLAN 1 may not be deleted.\n".into());
                    return;
                }
                if self.vlans.remove(&id).is_some() {
                    self.rt.mac_table.retain(|(v, _), _| *v != id);
                    actions.push(Action::ConfigChanged);
                }
            }
            Cmd::VlanName => {
                let CliMode::VlanConfig(id) = mode else { return };
                let name: String = word_arg(args, 0).chars().take(32).collect();
                self.vlans.insert(id, name);
                actions.push(Action::ConfigChanged);
            }
            Cmd::SpanningTreeModePvst | Cmd::SpanningTreeModeRapidPvst => {
                self.stp_mode = if cmd == Cmd::SpanningTreeModePvst { StpMode::Pvst } else { StpMode::RapidPvst };
                actions.push(Action::ConfigChanged);
            }

            Cmd::SwitchportModeAccess
            | Cmd::SwitchportModeTrunk
            | Cmd::SwitchportAccessVlan
            | Cmd::NoSwitchportAccessVlan
            | Cmd::SwitchportTrunkNativeVlan
            | Cmd::NoSwitchportTrunkNativeVlan => {
                let vlan = num_arg(args, 0) as u16;
                if let CliMode::InterfaceConfig(port) = mode {
                    if self.switchports[port].routed {
                        say(actions, format!("% {} is a routed port: enter 'switchport' first\n", self.interfaces[port].name));
                        return;
                    }
                }
                if cmd == Cmd::SwitchportAccessVlan && self.ensure_vlan(vlan) {
                    say(actions, format!("% Access VLAN does not exist. Creating vlan {vlan}\n"));
                }
                let change = |sp: &mut SwitchPort| match cmd {
                    Cmd::SwitchportModeAccess => sp.mode = PortMode::Access,
                    Cmd::SwitchportModeTrunk => sp.mode = PortMode::Trunk,
                    Cmd::SwitchportAccessVlan => sp.access_vlan = vlan,
                    Cmd::NoSwitchportAccessVlan => sp.access_vlan = DEFAULT_VLAN,
                    Cmd::SwitchportTrunkNativeVlan => sp.native_vlan = vlan,
                    _ => sp.native_vlan = DEFAULT_VLAN,
                };
                match mode {
                    // A port channel passes its settings on to every member,
                    // and a member keeps the settings of its channel.
                    CliMode::PortChannelConfig(id) => self.set_channel_switchport(id, change),
                    CliMode::InterfaceConfig(port) => match self.switchports[port].channel {
                        Some(c) => self.set_channel_switchport(c.group, change),
                        None => self.set_switchport(port, change),
                    },
                    _ => return,
                }
                actions.push(Action::ConfigChanged);
            }

            Cmd::SwitchportTrunkAllowed
            | Cmd::SwitchportTrunkAllowedAdd
            | Cmd::SwitchportTrunkAllowedRemove
            | Cmd::SwitchportTrunkAllowedExcept
            | Cmd::SwitchportTrunkAllowedAll
            | Cmd::SwitchportTrunkAllowedNone
            | Cmd::NoSwitchportTrunkAllowed => {
                if let CliMode::InterfaceConfig(port) = mode {
                    if self.switchports[port].routed {
                        say(actions, format!("% {} is a routed port: enter 'switchport' first\n", self.interfaces[port].name));
                        return;
                    }
                }
                let listed: BTreeSet<u16> = match cmd {
                    Cmd::SwitchportTrunkAllowed
                    | Cmd::SwitchportTrunkAllowedAdd
                    | Cmd::SwitchportTrunkAllowedRemove
                    | Cmd::SwitchportTrunkAllowedExcept => match parse_vlan_list(&word_arg(args, 0)) {
                        Some(v) => v.into_iter().collect(),
                        None => {
                            say(actions, "% Invalid VLAN list. Use for example 1,3-5,7\n".into());
                            return;
                        }
                    },
                    _ => BTreeSet::new(),
                };
                let all: BTreeSet<u16> = (1..=4094).collect();
                let change = |sp: &mut SwitchPort| {
                    let current = sp.allowed_vlans.clone().unwrap_or_else(|| all.clone());
                    let next = match cmd {
                        Cmd::SwitchportTrunkAllowed => listed.clone(),
                        Cmd::SwitchportTrunkAllowedAdd => current.union(&listed).copied().collect(),
                        Cmd::SwitchportTrunkAllowedRemove => current.difference(&listed).copied().collect(),
                        Cmd::SwitchportTrunkAllowedExcept => all.difference(&listed).copied().collect(),
                        Cmd::SwitchportTrunkAllowedNone => BTreeSet::new(),
                        _ => all.clone(),
                    };
                    sp.allowed_vlans = (next != all).then_some(next);
                };
                match mode {
                    CliMode::PortChannelConfig(id) => self.set_channel_switchport(id, change),
                    CliMode::InterfaceConfig(port) => match self.switchports[port].channel {
                        Some(c) => self.set_channel_switchport(c.group, change),
                        None => self.set_switchport(port, change),
                    },
                    _ => return,
                }
                actions.push(Action::ConfigChanged);
            }

            Cmd::ChannelGroupActive | Cmd::ChannelGroupPassive | Cmd::ChannelGroupOn => {
                let CliMode::InterfaceConfig(port) = mode else { return };
                let group = num_arg(args, 0) as u16;
                let wanted = match cmd {
                    Cmd::ChannelGroupActive => ChannelMode::Active,
                    Cmd::ChannelGroupPassive => ChannelMode::Passive,
                    _ => ChannelMode::On,
                };
                self.configure_channel_group(port, group, wanted, actions);
            }
            Cmd::NoChannelGroup => {
                let CliMode::InterfaceConfig(port) = mode else { return };
                if self.switchports[port].channel.take().is_some() {
                    self.port_down(port);
                    actions.push(Action::ConfigChanged);
                }
            }
            Cmd::InterfacePortChannel => {
                let id = num_arg(args, 0) as u16;
                self.port_channel_mut(id, &SwitchPort::default());
                self.shell.mode = CliMode::PortChannelConfig(id);
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoInterfacePortChannel => {
                let id = num_arg(args, 0) as u16;
                if self.port_channel(id).is_none() {
                    say(actions, "% Interface not found\n".into());
                    return;
                }
                self.port_channels.retain(|p| p.id != id);
                for port in self.channel_members(id) {
                    self.switchports[port].channel = None;
                    self.port_down(port);
                }
                actions.push(Action::ConfigChanged);
            }
            Cmd::Shutdown | Cmd::NoShutdown | Cmd::Description | Cmd::NoDescription => {
                // Reached only for port channels and SVIs; ports are handled
                // by the shared code.
                self.configure_logical_iface(cmd, args, now, actions);
            }

            // ----- layer 3 ---------------------------------------------
            _ if !self.is_layer3() => {}
            Cmd::IpRouting | Cmd::NoIpRouting => {
                if let Some(engine) = self.l3.as_mut() {
                    engine.ip_routing = cmd == Cmd::IpRouting;
                    actions.push(Action::ConfigChanged);
                }
            }
            Cmd::InterfaceVlan => {
                let vlan = num_arg(args, 0) as u16;
                self.ensure_svi(vlan);
                self.shell.mode = CliMode::SviConfig(vlan);
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoInterfaceVlan => {
                if self.remove_svi(num_arg(args, 0) as u16) {
                    actions.push(Action::ConfigChanged);
                }
            }
            Cmd::ShowIpInterfaceBrief => say(actions, self.show_ip_interface_brief()),
            Cmd::NoSwitchport | Cmd::Switchport => {
                let CliMode::InterfaceConfig(port) = mode else { return };
                if cmd == Cmd::NoSwitchport && self.switchports[port].channel.is_some() {
                    say(actions, "% Command rejected: the port is in a channel-group; remove it first\n".into());
                    return;
                }
                if self.switchports[port].routed != (cmd == Cmd::NoSwitchport) {
                    self.set_routed(port, cmd == Cmd::NoSwitchport);
                    actions.push(Action::ConfigChanged);
                }
            }
            Cmd::IpAddress
            | Cmd::NoIpAddress
            | Cmd::IpAccessGroupIn
            | Cmd::IpAccessGroupOut
            | Cmd::NoIpAccessGroupIn
            | Cmd::NoIpAccessGroupOut
            | Cmd::StandbyIp
            | Cmd::StandbyPriority
            | Cmd::StandbyPreempt
            | Cmd::NoStandbyPreempt
            | Cmd::NoStandby
            | Cmd::IpOspfCost
            | Cmd::NoIpOspfCost
            | Cmd::IpOspfPriority
            | Cmd::NoIpOspfPriority => {
                // On an SVI or a routed port the command runs in the engine.
                let target = match mode {
                    CliMode::SviConfig(vlan) => self.svi(vlan),
                    CliMode::InterfaceConfig(port) => match self.routed_iface(port) {
                        Some(index) => Some(index),
                        None => {
                            say(actions, "% IP addresses may not be configured on L2 links (use 'no switchport' first).\n".into());
                            return;
                        }
                    },
                    _ => None,
                };
                let Some(index) = target else { return };
                self.delegate(cmd, args, CliMode::InterfaceConfig(index), now, actions);
            }
            Cmd::DhcpNetwork | Cmd::DhcpDefaultRouter | Cmd::DhcpDnsServer => {
                self.delegate(cmd, args, mode, now, actions)
            }
            // `router ospf` / `router rip` sub-commands run in the engine's
            // matching mode.
            _ if matches!(mode, CliMode::RouterOspf | CliMode::RouterRip | CliMode::AclConfig(..)) => {
                self.delegate(cmd, args, mode, now, actions)
            }
            // Routing table, ARP, ping, static routes, DHCP pools, HSRP status.
            _ => self.delegate(cmd, args, CliMode::GlobalConfig, now, actions),
        }
    }

    fn config_iface_lines(&self, port: usize, out: &mut String) {
        let sp = &self.switchports[port];
        if sp.routed {
            out.push_str(" no switchport\n");
            if let (Some(engine), Some(index)) = (self.l3.as_ref(), self.routed_iface(port)) {
                engine_iface_lines(engine, index, out);
            }
            return;
        }
        if sp.access_vlan != DEFAULT_VLAN {
            let _ = writeln!(out, " switchport access vlan {}", sp.access_vlan);
        }
        if sp.native_vlan != DEFAULT_VLAN {
            let _ = writeln!(out, " switchport trunk native vlan {}", sp.native_vlan);
        }
        if let Some(list) = &sp.allowed_vlans {
            let _ = writeln!(out, " switchport trunk allowed vlan {}", vlan_ranges(list, false));
        }
        match sp.mode {
            PortMode::Access if sp.access_vlan != DEFAULT_VLAN => out.push_str(" switchport mode access\n"),
            PortMode::Access => {}
            PortMode::Trunk => out.push_str(" switchport mode trunk\n"),
        }
        if let Some(c) = sp.channel {
            let _ = writeln!(out, " channel-group {} mode {}", c.group, c.mode.keyword());
        }
        sp.security.config_lines(out);
    }

    fn config_extra_interfaces(&self, out: &mut String) {
        for po in &self.port_channels {
            let _ = writeln!(out, "interface Port-channel{}", po.id);
            if let Some(d) = &po.description {
                let _ = writeln!(out, " description {d}");
            }
            let sp = &po.switchport;
            if sp.access_vlan != DEFAULT_VLAN {
                let _ = writeln!(out, " switchport access vlan {}", sp.access_vlan);
            }
            if sp.native_vlan != DEFAULT_VLAN {
                let _ = writeln!(out, " switchport trunk native vlan {}", sp.native_vlan);
            }
            if let Some(list) = &sp.allowed_vlans {
                let _ = writeln!(out, " switchport trunk allowed vlan {}", vlan_ranges(list, false));
            }
            if sp.mode == PortMode::Trunk {
                out.push_str(" switchport mode trunk\n");
            }
            out.push_str("!\n");
        }
        let Some(engine) = self.l3.as_ref() else { return };
        for (index, svi) in engine.interfaces.iter().enumerate().filter(|(_, i)| i.dot1q.is_some()) {
            let _ = writeln!(out, "interface {}", svi.name);
            if let Some(d) = &svi.description {
                let _ = writeln!(out, " description {d}");
            }
            engine_iface_lines(engine, index, out);
            if !svi.admin_up {
                out.push_str(" shutdown\n");
            }
            out.push_str("!\n");
        }
    }

    fn config_global_lines(&self, out: &mut String) {
        if let Some(engine) = self.l3.as_ref() {
            if engine.ip_routing {
                out.push_str("ip routing\n!\n");
            }
        }
        match self.stp_mode {
            StpMode::Pvst => out.push_str("spanning-tree mode pvst\n"),
            StpMode::RapidPvst => out.push_str("spanning-tree mode rapid-pvst\n"),
        }
        out.push_str("spanning-tree extend system-id\n");
        self.stp_priority_lines(out);
        out.push_str("!\n");
        for (id, name) in self.vlans.iter().filter(|(id, _)| **id != DEFAULT_VLAN) {
            let _ = writeln!(out, "vlan {id}");
            if *name != crate::switch::default_vlan_name(*id) {
                let _ = writeln!(out, " name {name}");
            }
            out.push_str("!\n");
        }
        match self.l3.as_ref() {
            Some(engine) if self.mgmt_only => {
                engine.acl_config_lines(out);
                if let Some(gw) = self.default_gateway {
                    let _ = writeln!(out, "ip default-gateway {gw}\n!");
                }
            }
            Some(engine) => engine.config_global_lines(out),
            None => {}
        }
    }

    fn show_version(&self) -> String {
        let (model, build) = if self.is_layer3() {
            (L3_SWITCH_MODEL, "VLANs, 802.1Q trunks, STP/RSTP, EtherChannel (LACP), SVIs, ip routing, OSPF, RIP, HSRP, DHCP server")
        } else {
            (SWITCH_MODEL, "VLANs, 802.1Q trunks, MAC learning, STP/RSTP, EtherChannel (LACP)")
        };
        format!(
            "Topolio IOS-style Software, {model} (simulated)\n\
             Build: {build}\n\n\
             {} uptime is 0 minutes\n\
             Base ethernet MAC Address: {}\n\
             {FAST_PORT_COUNT} FastEthernet interfaces\n\
             {GIGABIT_PORT_COUNT} Gigabit Ethernet interfaces\n\
             Configuration register is 0xF\n",
            self.shell.hostname, self.bridge_mac
        )
    }

    fn port_config_changed(&mut self, port: usize) {
        self.forget_port(port);
        // `shutdown` + `no shutdown` brings an err-disabled port back.
        self.clear_err_disabled_if_shut(port);
    }
}

impl Switch {
    /// Management address of a layer 2 switch: `interface vlan N` +
    /// `ip address`, `ip default-gateway`, ping, standard access lists
    /// (for `access-class`). False when `cmd` is not one of these.
    fn run_l2_mgmt(&mut self, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) -> bool {
        let mode = self.shell.mode;
        match cmd {
            Cmd::InterfaceVlan => {
                let vlan = num_arg(args, 0) as u16;
                self.mgmt_engine();
                self.ensure_svi(vlan);
                self.shell.mode = CliMode::SviConfig(vlan);
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoInterfaceVlan => {
                if self.remove_svi(num_arg(args, 0) as u16) {
                    actions.push(Action::ConfigChanged);
                }
            }
            Cmd::IpDefaultGateway | Cmd::NoIpDefaultGateway => {
                let gw = (cmd == Cmd::IpDefaultGateway).then(|| super::commands::ip_arg(args, 0));
                self.default_gateway = gw;
                let engine = self.mgmt_engine();
                engine.static_routes.retain(|r| r.network != std::net::Ipv4Addr::UNSPECIFIED);
                if let Some(gw) = gw {
                    engine.static_routes.push(crate::router::StaticRoute {
                        network: std::net::Ipv4Addr::UNSPECIFIED,
                        mask: std::net::Ipv4Addr::UNSPECIFIED,
                        target: crate::router::RouteTarget::NextHop(gw),
                    });
                }
                actions.push(Action::ConfigChanged);
            }
            Cmd::IpAddress | Cmd::NoIpAddress => {
                let CliMode::SviConfig(vlan) = mode else { return false };
                let Some(index) = self.svi(vlan) else { return true };
                self.delegate(cmd, args, CliMode::InterfaceConfig(index), now, actions);
            }
            Cmd::Ping | Cmd::ShowIpInterfaceBrief if self.l3.is_none() => {
                if cmd == Cmd::ShowIpInterfaceBrief {
                    actions.push(Action::Console(self.show_ip_interface_brief()));
                } else {
                    actions.push(Action::Console("% Unrecognized host or address, or protocol not running (no management address: interface vlan 1).\n".into()));
                }
            }
            Cmd::ShowIpInterfaceBrief => actions.push(Action::Console(self.show_ip_interface_brief())),
            Cmd::Ping => self.delegate(cmd, args, CliMode::GlobalConfig, now, actions),
            Cmd::AccessListPermit
            | Cmd::AccessListDeny
            | Cmd::NoAccessList
            | Cmd::IpAccessListStandard
            | Cmd::IpAccessListExtended
            | Cmd::NoIpAccessList
            | Cmd::ShowAccessLists => {
                self.mgmt_engine();
                self.delegate(cmd, args, CliMode::GlobalConfig, now, actions);
            }
            _ if matches!(mode, CliMode::AclConfig(..)) => {
                self.mgmt_engine();
                self.delegate(cmd, args, mode, now, actions);
            }
            _ => return false,
        }
        true
    }

    /// Runs a router command on the routing engine of a layer 3 switch.
    /// `engine_mode` is the mode the command runs in there (e.g. the
    /// SVI's interface mode); a DHCP pool mode is carried back.
    fn delegate(&mut self, cmd: Cmd, args: &[Arg], engine_mode: CliMode, now: u64, actions: &mut Vec<Action>) {
        let Some(engine) = self.l3.as_mut() else { return };
        engine.shell.mode = engine_mode;
        let mut out = Vec::new();
        <Router as IosDevice>::run_own(engine, cmd, args, now, &mut out);
        if let m @ (CliMode::DhcpConfig(_) | CliMode::RouterOspf | CliMode::RouterRip | CliMode::AclConfig(..)) = engine.shell.mode {
            self.shell.mode = m;
        }
        engine.shell.mode = CliMode::PrivExec;
        actions.extend(self.engine_out(out, now));
    }

    /// `channel-group N mode active|passive|on` on a port.
    fn configure_channel_group(&mut self, port: usize, group: u16, wanted: ChannelMode, actions: &mut Vec<Action>) {
        if self.switchports[port].routed {
            actions.push(Action::Console("% Command rejected: a routed port cannot join a channel-group\n".into()));
            return;
        }
        let others: Vec<ChannelMode> = self
            .channel_members(group)
            .into_iter()
            .filter(|&p| p != port)
            .filter_map(|p| self.switchports[p].channel.map(|c| c.mode))
            .collect();
        if others.iter().any(|m| m.is_lacp() != wanted.is_lacp()) {
            actions.push(Action::Console(format!(
                "% Command rejected (Port-channel{group}, {}): Invalid EtherChannel mode\n",
                self.interfaces[port].table_name()
            )));
            return;
        }
        if self.port_channel(group).is_none() {
            actions.push(Action::Console(format!("Creating a port-channel interface Port-channel {group}\n\n")));
        }
        let template = self.switchports[port].clone();
        let po = self.port_channel_mut(group, &template).switchport.clone();
        // The port takes over the port channel's settings.
        self.switchports[port] = SwitchPort { channel: Some(ChannelGroup { group, mode: wanted }), ..po };
        self.port_down(port);
        actions.push(Action::ConfigChanged);
    }

    /// shutdown / description on `interface Port-channel N` or `interface Vlan N`.
    fn configure_logical_iface(&mut self, cmd: Cmd, args: &[Arg], _now: u64, actions: &mut Vec<Action>) {
        let description = match args.first() {
            Some(Arg::Line(l)) => Some(l.chars().take(240).collect::<String>()),
            _ => None,
        };
        match self.shell.mode {
            CliMode::PortChannelConfig(id) => {
                match cmd {
                    Cmd::Shutdown | Cmd::NoShutdown => {
                        for port in self.channel_members(id) {
                            self.interfaces[port].admin_up = cmd == Cmd::NoShutdown;
                            self.forget_port(port);
                        }
                    }
                    _ => {
                        let template = SwitchPort::default();
                        self.port_channel_mut(id, &template).description = description;
                    }
                }
                actions.push(Action::ConfigChanged);
            }
            CliMode::SviConfig(vlan) => {
                let Some(svi) = self.svi(vlan) else { return };
                let Some(engine) = self.l3.as_mut() else { return };
                let ifc = &mut engine.interfaces[svi];
                match cmd {
                    Cmd::Shutdown => ifc.admin_up = false,
                    Cmd::NoShutdown => ifc.admin_up = true,
                    _ => ifc.description = description,
                }
                engine.forget_arp_on(svi);
                actions.push(Action::ConfigChanged);
            }
            _ => {}
        }
    }

    fn show_etherchannel_summary(&self) -> String {
        let mut out = String::from(
            "Flags:  D - down        P - bundled in port-channel\n\
             \x20       I - stand-alone s - suspended\n\
             \x20       H - Hot-standby (LACP only)\n\
             \x20       R - Layer3      S - Layer2\n\
             \x20       U - in use      f - failed to allocate aggregator\n\n",
        );
        let groups: Vec<u16> = self.port_channels.iter().map(|p| p.id).collect();
        let in_use = groups.iter().filter(|&&g| !self.bundled_ports(g).is_empty()).count();
        let _ = writeln!(out, "Number of channel-groups in use: {}", groups.len());
        let _ = writeln!(out, "Number of aggregators:           {in_use}\n");
        out.push_str("Group  Port-channel  Protocol    Ports\n");
        out.push_str("------+-------------+-----------+-----------------------------------------------\n");
        for g in groups {
            let members = self.channel_members(g);
            let protocol = match members.first().and_then(|&p| self.switchports[p].channel) {
                Some(c) if c.mode.is_lacp() => "LACP",
                Some(_) => "-",
                None => "",
            };
            let po_flags = if self.bundled_ports(g).is_empty() { "SD" } else { "SU" };
            let ports: Vec<String> = members
                .iter()
                .map(|&p| {
                    let flag = if self.bundle_of(p).is_some() {
                        "P"
                    } else if !self.interfaces[p].oper_up {
                        "D"
                    } else {
                        "I"
                    };
                    format!("{}({flag})", self.interfaces[p].table_name())
                })
                .collect();
            let po = format!("Po{g}({po_flags})");
            let _ = writeln!(out, "{g:<7}{po:<14}{protocol:<12}{}", ports.join(" "));
        }
        out
    }

    fn show_lacp_neighbor(&self, now: u64) -> String {
        let mut out = String::from(
            "Flags:  S - Device is requesting Slow LACPDUs\n\
             \x20       F - Device is requesting Fast LACPDUs\n\
             \x20       A - Device is in Active mode       P - Device is in Passive mode\n\n",
        );
        for po in &self.port_channels {
            let members: Vec<usize> = self
                .channel_members(po.id)
                .into_iter()
                .filter(|&p| self.switchports[p].channel.is_some_and(|c| c.mode.is_lacp()))
                .collect();
            if members.is_empty() {
                continue;
            }
            let _ = writeln!(out, "Channel group {} neighbors\n\nPartner's information:\n", po.id);
            out.push_str("          Partner         Partner                     Partner\n");
            out.push_str("Port      Flags  State    System ID       Age  Key    Port Number\n");
            for p in members {
                let name = self.interfaces[p].table_name();
                match self.rt.lacp.get(&p) {
                    Some(n) => {
                        let flags = if n.actor.active { "SA" } else { "SP" };
                        let state = if n.actor.in_sync { "bndl" } else { "indep" };
                        let age = now.saturating_sub(n.heard_at) / 1000;
                        let _ = writeln!(
                            out,
                            "{name:<10}{flags:<7}{state:<9}{:<16}{:<5}0x{:<5X}0x{:X}",
                            n.actor.system,
                            format!("{age}s"),
                            n.actor.key,
                            n.actor.port
                        );
                    }
                    None => {
                        let _ = writeln!(out, "{name:<10}(no partner heard)");
                    }
                }
            }
            out.push('\n');
        }
        out
    }

    fn show_ip_interface_brief(&self) -> String {
        let mut out = format!(
            "{:<23}{:<16}{:<4}{:<7}{:<22}{}\n",
            "Interface", "IP-Address", "OK?", "Method", "Status", "Protocol"
        );
        let row = |out: &mut String, name: &str, ip: String, method: &str, admin: bool, up: bool| {
            let status = if !admin {
                "administratively down"
            } else if up {
                "up"
            } else {
                "down"
            };
            let _ = writeln!(out, "{name:<23}{ip:<16}{:<4}{method:<7}{status:<22}{}", "YES", if up { "up" } else { "down" });
        };
        for po in &self.port_channels {
            let up = !self.bundled_ports(po.id).is_empty();
            row(&mut out, &format!("Port-channel{}", po.id), "unassigned".into(), "unset", true, up);
        }
        for (port, ifc) in self.interfaces.iter().enumerate() {
            let routed_addr = self.routed_iface(port).and_then(|i| self.l3.as_ref()?.interfaces[i].addr);
            match routed_addr {
                Some(a) => row(&mut out, &ifc.name, a.ip.to_string(), "manual", ifc.admin_up, ifc.oper_up),
                None => row(&mut out, &ifc.name, "unassigned".into(), "unset", ifc.admin_up, ifc.oper_up),
            }
        }
        if let Some(engine) = self.l3.as_ref() {
            for svi in engine.interfaces.iter().filter(|i| i.dot1q.is_some()) {
                let (ip, method) = match svi.addr {
                    Some(a) => (a.ip.to_string(), "manual"),
                    None => ("unassigned".to_string(), "unset"),
                };
                row(&mut out, &svi.name, ip, method, svi.admin_up, svi.oper_up);
            }
        }
        out
    }

    fn show_mac_address_table(&self, now: u64) -> String {
        let mut out = String::from(
            "          Mac Address Table\n\
             -------------------------------------------\n\n\
             Vlan    Mac Address       Type        Ports\n\
             ----    -----------       --------    -----\n\n",
        );
        for ((vlan, mac), e) in self.live_entries(now) {
            let port = self.logical_name(e.port);
            let _ = writeln!(out, "{vlan:>4}    {mac:<18}{:<12}{port}", "DYNAMIC");
        }
        out
    }

    fn show_vlan_brief(&self) -> String {
        let mut out = String::from(
            "VLAN Name                             Status    Ports\n\
             ---- -------------------------------- --------- -------------------------------\n",
        );
        for (id, name) in &self.vlans {
            let ports: Vec<String> = (0..self.interfaces.len())
                .filter(|&p| {
                    let sp = &self.switchports[p];
                    !sp.routed && sp.mode == PortMode::Access && sp.access_vlan == *id
                })
                .map(|p| self.interfaces[p].short_name())
                .collect();
            // IOS wraps the port list every few entries.
            let mut chunks = ports.chunks(4);
            let first = chunks.next().map(|c| c.join(", ")).unwrap_or_default();
            let _ = writeln!(out, "{id:<5}{name:<33}{:<10}{first}", "active");
            for chunk in chunks {
                let _ = writeln!(out, "{:<48}{}", "", chunk.join(", "));
            }
        }
        out
    }

    /// `show interfaces trunk`. Like IOS it lists only trunks that are up
    /// (a trunk port without a cable is left out) and a bundle once, as its
    /// port channel.
    fn show_interfaces_trunk(&self) -> String {
        let trunks: Vec<usize> = (0..self.interfaces.len())
            .filter(|&p| {
                let sp = &self.switchports[p];
                !sp.routed && sp.mode == PortMode::Trunk && self.logical(p) == p && self.interfaces[p].oper_up
            })
            .collect();
        if trunks.is_empty() {
            return String::new();
        }
        let mut out = String::from("Port        Mode         Encapsulation  Status        Native vlan\n");
        for &p in &trunks {
            let _ = writeln!(
                out,
                "{:<12}{:<13}{:<15}{:<14}{}",
                self.logical_name(p),
                "on",
                "802.1q",
                "trunking",
                self.switchports[p].native_vlan
            );
        }
        // The last three tables: allowed, allowed and existing, allowed and
        // existing and forwarding in spanning tree.
        let table = |out: &mut String, title: &str, vlans: &dyn Fn(usize) -> String| {
            let _ = write!(out, "\nPort        {title}\n");
            for &p in &trunks {
                let _ = writeln!(out, "{:<12}{}", self.logical_name(p), vlans(p));
            }
        };
        table(&mut out, "Vlans allowed on trunk", &|p| {
            self.switchports[p].allowed_vlans.as_ref().map_or("1-4094".to_string(), |l| vlan_ranges(l, true))
        });
        table(&mut out, "Vlans allowed and active in management domain", &|p| {
            let active: BTreeSet<u16> = self.vlans.keys().copied().filter(|&v| self.switchports[p].permits(v)).collect();
            vlan_ranges(&active, true)
        });
        table(&mut out, "Vlans in spanning tree forwarding state and not pruned", &|p| {
            let open: BTreeSet<u16> = self.vlans.keys().copied().filter(|&v| self.port_forwards(p, v)).collect();
            vlan_ranges(&open, true)
        });
        out
    }

    /// `spanning-tree vlan <list> priority|root ...` and their `no` forms.
    fn run_spanning_tree_vlan(&mut self, cmd: Cmd, args: &[Arg], actions: &mut Vec<Action>) {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        let Some(vlans) = parse_vlan_list(&word_arg(args, 0)) else {
            say(actions, "% Invalid VLAN list. Use for example 1,3-5,7\n".into());
            return;
        };
        for vlan in vlans {
            let priority = match cmd {
                Cmd::SpanningTreeVlanPriority => {
                    let wanted = num_arg(args, 1) as u16;
                    if wanted % 4096 != 0 {
                        say(
                            actions,
                            "% Bridge Priority must be in increments of 4096.\n% Allowed values are:\n  \
                             0     4096  8192  12288 16384 20480 24576 28672\n  \
                             32768 36864 40960 45056 49152 53248 57344 61440\n"
                                .into(),
                        );
                        return;
                    }
                    wanted
                }
                Cmd::SpanningTreeVlanRootSecondary => ROOT_SECONDARY_PRIORITY,
                Cmd::SpanningTreeVlanRootPrimary => match self.priority_to_become_root(vlan) {
                    Some(p) => p,
                    None => {
                        say(actions, format!("% Failed to make the bridge root for vlan {vlan}: another bridge already has priority 0\n"));
                        continue;
                    }
                },
                _ => DEFAULT_STP_PRIORITY,
            };
            self.set_stp_priority(vlan, priority);
        }
        actions.push(Action::ConfigChanged);
    }

    /// Priority that makes this bridge the root of a VLAN: 24576, or 4096
    /// below the current root's if that one is already lower.
    fn priority_to_become_root(&self, vlan: u16) -> Option<u16> {
        let mine = self.stp_priority(vlan);
        let Some(state) = self.rt.stp.get(&vlan) else { return Some(ROOT_PRIMARY_PRIORITY.min(mine)) };
        if state.root == self.bridge_mac {
            return Some(mine.min(ROOT_PRIMARY_PRIORITY));
        }
        let root_base = state.root_priority.saturating_sub(vlan);
        if root_base > ROOT_PRIMARY_PRIORITY {
            Some(ROOT_PRIMARY_PRIORITY)
        } else {
            root_base.checked_sub(4096)
        }
    }

    /// `spanning-tree vlan ... priority ...` lines of the running config;
    /// VLANs with the same priority share a line.
    fn stp_priority_lines(&self, out: &mut String) {
        let mut priorities: Vec<u16> = self.stp_priorities.iter().map(|(_, p)| *p).collect();
        priorities.sort_unstable();
        priorities.dedup();
        for priority in priorities {
            let vlans: Vec<String> =
                self.stp_priorities.iter().filter(|(_, p)| *p == priority).map(|(v, _)| v.to_string()).collect();
            let _ = writeln!(out, "spanning-tree vlan {} priority {priority}", vlans.join(","));
        }
    }

    /// `show spanning-tree [vlan N]`: one tree per VLAN (PVST+).
    fn show_spanning_tree(&self, now: u64, only: Option<u16>) -> String {
        let protocol = match self.stp_mode {
            StpMode::Pvst => "ieee",
            StpMode::RapidPvst => "rstp",
        };
        let mut out = String::new();
        for (&vlan, stp) in &self.rt.stp {
            if only.is_some_and(|v| v != vlan) {
                continue;
            }
            let ports: Vec<usize> = stp
                .roles
                .iter()
                .enumerate()
                .filter(|(p, role)| role.is_some() && self.switchports[*p].carries(vlan) && self.logical(*p) == *p)
                .map(|(p, _)| p)
                .collect();
            if ports.is_empty() {
                continue;
            }
            let _ = writeln!(out, "VLAN{vlan:04}\n  Spanning tree enabled protocol {protocol}");
            let _ = writeln!(out, "  Root ID    Priority    {}", stp.root_priority);
            let _ = writeln!(out, "             Address     {}", stp.root);
            match stp.root_port {
                None => out.push_str("             This bridge is the root\n"),
                Some(p) => {
                    let _ = writeln!(out, "             Cost        {}", stp.root_cost);
                    let name = match self.bundle_of(p) {
                        Some(g) => format!("Port-channel{g}"),
                        None => self.interfaces[p].name.clone(),
                    };
                    let _ = writeln!(out, "             Port        {}({name})", p + 1);
                }
            }
            out.push_str("             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n");
            let _ = writeln!(
                out,
                "  Bridge ID  Priority    {}  (priority {} sys-id-ext {vlan})",
                self.bridge_priority(vlan),
                self.stp_priority(vlan)
            );
            let _ = writeln!(out, "             Address     {}", self.bridge_mac);
            out.push_str("             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n");
            out.push_str("Interface        Role Sts Cost      Prio.Nbr Type\n");
            out.push_str("---------------- ---- --- --------- -------- --------------------------------\n");
            for p in ports {
                let role = match stp.roles[p] {
                    Some(PortRole::Root) => "Root",
                    Some(PortRole::Designated) => "Desg",
                    _ => "Altn",
                };
                let state = match self.port_state(p, vlan, now) {
                    PortState::Blocking => "BLK",
                    PortState::Listening => "LIS",
                    PortState::Learning => "LRN",
                    PortState::Forwarding => "FWD",
                };
                let name = self.logical_name(p);
                let _ = writeln!(out, "{name:<17}{role:<5}{state:<4}{:<10}128.{:<4} P2p", self.port_cost(p), p + 1);
            }
            out.push('\n');
        }
        out
    }
}

/// `10`, `1,3-5,7`: a list of VLAN ids.
/// A set of VLANs written as ranges, like IOS: `show interfaces trunk` joins
/// two neighbours ("5-6"), `show running-config` only three or more ("5,6").
fn vlan_ranges(list: &BTreeSet<u16>, join_pairs: bool) -> String {
    if list.is_empty() {
        return "none".into();
    }
    let mut parts: Vec<String> = Vec::new();
    let mut iter = list.iter().copied();
    let first = iter.next().unwrap_or(0);
    let (mut start, mut end) = (first, first);
    let flush = |start: u16, end: u16, parts: &mut Vec<String>| match end - start {
        0 => parts.push(start.to_string()),
        1 if !join_pairs => {
            parts.push(start.to_string());
            parts.push(end.to_string());
        }
        _ => parts.push(format!("{start}-{end}")),
    };
    for v in iter {
        if v == end + 1 {
            end = v;
            continue;
        }
        flush(start, end, &mut parts);
        (start, end) = (v, v);
    }
    flush(start, end, &mut parts);
    parts.join(",")
}

fn parse_vlan_list(text: &str) -> Option<Vec<u16>> {
    let mut vlans = Vec::new();
    for part in text.split(',') {
        let (low, high) = match part.split_once('-') {
            Some((a, b)) => (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?),
            None => {
                let v = part.parse::<u16>().ok()?;
                (v, v)
            }
        };
        if low == 0 || high > 4094 || low > high {
            return None;
        }
        vlans.extend(low..=high);
    }
    (!vlans.is_empty()).then_some(vlans)
}

/// Address, access list, OSPF and HSRP lines of an engine interface (an
/// SVI or a routed port) in `show running-config`.
fn engine_iface_lines(engine: &Router, index: usize, out: &mut String) {
    let ifc = &engine.interfaces[index];
    match ifc.addr {
        Some(a) => {
            let _ = writeln!(out, " ip address {} {}", a.ip, a.mask);
        }
        None => out.push_str(" no ip address\n"),
    }
    engine.acl_iface_config_lines(&ifc.name, out);
    engine.ospf_iface_config_lines(&ifc.name, out);
    engine.hsrp_config_lines(&ifc.name, out);
}
