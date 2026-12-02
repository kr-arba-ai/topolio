//! Switch-only commands: VLANs, switchport modes, MAC address table and
//! spanning tree.

use super::commands::{num_arg, word_arg};
use super::parser::{Arg, Cmd};
use super::{CliMode, IosDevice, IosShell, Platform};
use crate::device::Action;
use crate::interface::Interface;
use crate::switch::{
    PortMode, PortRole, PortState, StpMode, Switch, BRIDGE_PRIORITY, DEFAULT_VLAN, FAST_PORT_COUNT, GIGABIT_PORT_COUNT,
    SWITCH_MODEL,
};
use std::fmt::Write;

impl IosDevice for Switch {
    const PLATFORM: Platform = Platform::Switch;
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

    fn run_own(&mut self, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        let mode = self.shell.mode;
        match cmd {
            Cmd::ShowMacAddressTable => say(actions, self.show_mac_address_table(now)),
            Cmd::ClearMacAddressTable => self.rt.mac_table.clear(),
            Cmd::ShowSpanningTree => say(actions, self.show_spanning_tree(now)),
            Cmd::ShowVlanBrief => say(actions, self.show_vlan_brief()),
            Cmd::ShowInterfacesTrunk => say(actions, self.show_interfaces_trunk()),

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
                let CliMode::InterfaceConfig(port) = mode else { return };
                let vlan = num_arg(args, 0) as u16;
                if cmd == Cmd::SwitchportAccessVlan && self.ensure_vlan(vlan) {
                    say(actions, format!("% Access VLAN does not exist. Creating vlan {vlan}\n"));
                }
                self.set_switchport(port, |sp| match cmd {
                    Cmd::SwitchportModeAccess => sp.mode = PortMode::Access,
                    Cmd::SwitchportModeTrunk => sp.mode = PortMode::Trunk,
                    Cmd::SwitchportAccessVlan => sp.access_vlan = vlan,
                    Cmd::NoSwitchportAccessVlan => sp.access_vlan = DEFAULT_VLAN,
                    Cmd::SwitchportTrunkNativeVlan => sp.native_vlan = vlan,
                    _ => sp.native_vlan = DEFAULT_VLAN,
                });
                actions.push(Action::ConfigChanged);
            }
            _ => {}
        }
    }

    fn config_iface_lines(&self, port: usize, out: &mut String) {
        let sp = &self.switchports[port];
        if sp.access_vlan != DEFAULT_VLAN {
            let _ = writeln!(out, " switchport access vlan {}", sp.access_vlan);
        }
        if sp.native_vlan != DEFAULT_VLAN {
            let _ = writeln!(out, " switchport trunk native vlan {}", sp.native_vlan);
        }
        match sp.mode {
            PortMode::Access if sp.access_vlan != DEFAULT_VLAN => out.push_str(" switchport mode access\n"),
            PortMode::Access => {}
            PortMode::Trunk => out.push_str(" switchport mode trunk\n"),
        }
    }

    fn config_global_lines(&self, out: &mut String) {
        match self.stp_mode {
            StpMode::Pvst => out.push_str("spanning-tree mode pvst\n"),
            StpMode::RapidPvst => out.push_str("spanning-tree mode rapid-pvst\n"),
        }
        out.push_str("spanning-tree extend system-id\n!\n");
        for (id, name) in self.vlans.iter().filter(|(id, _)| **id != DEFAULT_VLAN) {
            let _ = writeln!(out, "vlan {id}");
            if *name != crate::switch::default_vlan_name(*id) {
                let _ = writeln!(out, " name {name}");
            }
            out.push_str("!\n");
        }
    }

    fn show_version(&self) -> String {
        format!(
            "NetSim IOS-style Software, {SWITCH_MODEL} (simulated)\n\
             Build: VLANs, 802.1Q trunks, MAC learning, spanning tree (PVST/RSTP)\n\n\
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
    }
}

impl Switch {
    fn show_mac_address_table(&self, now: u64) -> String {
        let mut out = String::from(
            "          Mac Address Table\n\
             -------------------------------------------\n\n\
             Vlan    Mac Address       Type        Ports\n\
             ----    -----------       --------    -----\n\n",
        );
        for ((vlan, mac), e) in self.live_entries(now) {
            let port = self.interfaces[e.port].table_name();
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
                .filter(|&p| self.switchports[p].mode == PortMode::Access && self.switchports[p].access_vlan == *id)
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

    fn show_interfaces_trunk(&self) -> String {
        let trunks: Vec<usize> =
            (0..self.interfaces.len()).filter(|&p| self.switchports[p].mode == PortMode::Trunk).collect();
        if trunks.is_empty() {
            return String::new();
        }
        let all_vlans: Vec<String> = self.vlans.keys().map(u16::to_string).collect();
        let mut out = String::from("Port        Mode         Encapsulation  Status        Native vlan\n");
        for &p in &trunks {
            let status = if self.interfaces[p].oper_up { "trunking" } else { "not-trunking" };
            let _ = writeln!(
                out,
                "{:<12}{:<13}{:<15}{:<14}{}",
                self.interfaces[p].table_name(),
                "on",
                "802.1q",
                status,
                self.switchports[p].native_vlan
            );
        }
        out.push_str("\nPort        Vlans allowed on trunk\n");
        for &p in &trunks {
            let _ = writeln!(out, "{:<12}1-4094", self.interfaces[p].table_name());
        }
        out.push_str("\nPort        Vlans allowed and active in management domain\n");
        for &p in &trunks {
            let _ = writeln!(out, "{:<12}{}", self.interfaces[p].table_name(), all_vlans.join(","));
        }
        out.push_str("\nPort        Vlans in spanning tree forwarding state and not pruned\n");
        for &p in &trunks {
            let forwarding = if self.interfaces[p].forwarding() { all_vlans.join(",") } else { "none".into() };
            let _ = writeln!(out, "{:<12}{forwarding}", self.interfaces[p].table_name());
        }
        out
    }

    /// One tree is computed for all VLANs (like a common spanning tree), but
    /// it is listed per VLAN the way PVST shows it.
    fn show_spanning_tree(&self, now: u64) -> String {
        let stp = &self.rt.stp;
        let protocol = match self.stp_mode {
            StpMode::Pvst => "ieee",
            StpMode::RapidPvst => "rstp",
        };
        let mut out = String::new();
        for &vlan in self.vlans.keys() {
            let ports: Vec<usize> = stp
                .roles
                .iter()
                .enumerate()
                .filter(|(p, role)| role.is_some() && self.switchports[*p].carries(vlan))
                .map(|(p, _)| p)
                .collect();
            if ports.is_empty() {
                continue;
            }
            let priority = BRIDGE_PRIORITY - 1 + vlan;
            let _ = writeln!(out, "VLAN{vlan:04}\n  Spanning tree enabled protocol {protocol}");
            let _ = writeln!(out, "  Root ID    Priority    {priority}");
            let _ = writeln!(out, "             Address     {}", stp.root);
            match stp.root_port {
                None => out.push_str("             This bridge is the root\n"),
                Some(p) => {
                    let _ = writeln!(out, "             Cost        {}", stp.root_cost);
                    let _ = writeln!(out, "             Port        {}({})", p + 1, self.interfaces[p].name);
                }
            }
            out.push_str("             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n");
            let _ = writeln!(out, "  Bridge ID  Priority    {priority}  (priority 32768 sys-id-ext {vlan})");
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
                let state = match self.port_state(p, now) {
                    PortState::Blocking => "BLK",
                    PortState::Listening => "LIS",
                    PortState::Learning => "LRN",
                    PortState::Forwarding => "FWD",
                };
                let name = self.interfaces[p].table_name();
                let _ = writeln!(out, "{name:<17}{role:<5}{state:<4}{:<10}128.{:<4} P2p", self.port_cost(p), p + 1);
            }
            out.push('\n');
        }
        out
    }
}
