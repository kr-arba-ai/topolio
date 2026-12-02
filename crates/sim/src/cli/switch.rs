//! Switch-only commands: MAC address table and spanning tree.

use super::parser::{Arg, Cmd};
use super::{IosDevice, IosShell, Platform};
use crate::device::Action;
use crate::interface::Interface;
use crate::switch::{PortRole, Switch, FAST_PORT_COUNT, GIGABIT_PORT_COUNT, SWITCH_MODEL};
use std::fmt::Write;

/// Spanning tree priority of every switch: default 32768 plus VLAN 1.
const BRIDGE_PRIORITY: u32 = 32769;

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

    fn run_own(&mut self, cmd: Cmd, _args: &[Arg], now: u64, actions: &mut Vec<Action>) {
        match cmd {
            Cmd::ShowMacAddressTable => actions.push(Action::Console(self.show_mac_address_table(now))),
            Cmd::ClearMacAddressTable => self.rt.mac_table.clear(),
            Cmd::ShowSpanningTree => actions.push(Action::Console(self.show_spanning_tree())),
            _ => {}
        }
    }

    fn config_iface_lines(&self, _port: usize, _out: &mut String) {}

    fn config_global_lines(&self, out: &mut String) {
        out.push_str("spanning-tree mode pvst\n");
    }

    fn show_version(&self) -> String {
        format!(
            "NetSim IOS-style Software, {SWITCH_MODEL} (simulated)\n\
             Build: MAC learning, spanning tree\n\n\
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
        let mut rows: Vec<_> = self.live_entries(now).collect();
        rows.sort_by_key(|(mac, e)| (e.port, **mac));
        for (mac, e) in rows {
            let port = self.interfaces[e.port].table_name();
            let _ = writeln!(out, "{:>4}    {:<18}{:<12}{}", 1, mac, "DYNAMIC", port);
        }
        out
    }

    fn show_spanning_tree(&self) -> String {
        let stp = &self.rt.stp;
        let mut out = String::from("VLAN0001\n  Spanning tree enabled protocol ieee\n");
        let _ = writeln!(out, "  Root ID    Priority    {BRIDGE_PRIORITY}");
        let _ = writeln!(out, "             Address     {}", stp.root);
        match stp.root_port {
            None => out.push_str("             This bridge is the root\n"),
            Some(p) => {
                let _ = writeln!(out, "             Cost        {}", stp.root_cost);
                let _ = writeln!(out, "             Port        {}({})", p + 1, self.interfaces[p].name);
            }
        }
        out.push_str("             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n");
        let _ = writeln!(out, "  Bridge ID  Priority    {BRIDGE_PRIORITY}  (priority 32768 sys-id-ext 1)");
        let _ = writeln!(out, "             Address     {}", self.bridge_mac);
        out.push_str("             Hello Time  2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n");
        out.push_str("Interface        Role Sts Cost      Prio.Nbr Type\n");
        out.push_str("---------------- ---- --- --------- -------- --------------------------------\n");
        for (i, role) in stp.roles.iter().enumerate() {
            let Some(role) = role else { continue };
            let (role, state) = match role {
                PortRole::Root => ("Root", "FWD"),
                PortRole::Designated => ("Desg", "FWD"),
                PortRole::Alternate => ("Altn", "BLK"),
            };
            let name = self.interfaces[i].table_name();
            let _ = writeln!(out, "{name:<17}{role:<5}{state:<4}{:<10}128.{:<4} P2p", self.port_cost(i), i + 1);
        }
        out.push('\n');
        out
    }
}
