//! Layer 2 switch: learns which MAC address lives behind which port and
//! forwards frames only where they need to go.
//!
//! Spanning tree is computed by the topology (see `stp.rs`) and handed to
//! each switch as an [`StpState`]; ports it blocks neither send nor receive.
//! Its command line lives in `cli::switch`.

use crate::addr::MacAddr;
use crate::cli::IosShell;
use crate::device::Action;
use crate::interface::{make_ports, Interface};
use crate::packet::Frame;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SWITCH_MODEL: &str = "NS-2400";
pub const FAST_PORT_COUNT: usize = 24;
pub const GIGABIT_PORT_COUNT: usize = 2;
/// Entries not refreshed for this long are forgotten (IOS default: 300 s).
pub const MAC_AGING_MS: u64 = 300_000;

#[derive(Clone, Copy, Debug)]
pub struct MacEntry {
    pub port: usize,
    pub learned_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortRole {
    /// Best path towards the root bridge.
    Root,
    /// Forwards for its segment.
    Designated,
    /// Redundant path: blocked to break a loop.
    Alternate,
}

/// This switch's view of the spanning tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StpState {
    /// Bridge address of the root bridge.
    pub root: MacAddr,
    pub root_cost: u32,
    pub root_port: Option<usize>,
    /// Role of each port; `None` while the port is down.
    pub roles: Vec<Option<PortRole>>,
}

#[derive(Debug, Default)]
pub struct SwitchRuntime {
    pub mac_table: BTreeMap<MacAddr, MacEntry>,
    pub stp: StpState,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Switch {
    /// Hostname, saved config and command history.
    #[serde(flatten)]
    pub shell: IosShell,
    /// Identifies the switch in spanning tree; the lowest one becomes root.
    pub bridge_mac: MacAddr,
    pub interfaces: Vec<Interface>,
    #[serde(skip)]
    pub rt: SwitchRuntime,
}

impl Switch {
    pub fn new(mut next_mac: impl FnMut() -> MacAddr) -> Self {
        let bridge_mac = next_mac();
        let mut interfaces = make_ports("FastEthernet0/", 1..=FAST_PORT_COUNT, true, &mut next_mac);
        interfaces.extend(make_ports("GigabitEthernet0/", 1..=GIGABIT_PORT_COUNT, true, &mut next_mac));
        Switch { shell: IosShell::new("Switch"), bridge_mac, interfaces, rt: SwitchRuntime::default() }
    }

    /// Path cost of a port for spanning tree (802.1D short costs).
    pub fn port_cost(&self, port: usize) -> u32 {
        if self.interfaces[port].is_gigabit() {
            4
        } else {
            19
        }
    }

    pub fn receive(&mut self, port: usize, frame: Frame, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        if !self.interfaces.get(port).is_some_and(|p| p.forwarding()) {
            return actions;
        }
        // Learn (or refresh) where the sender lives.
        if !frame.src.is_broadcast() {
            self.rt.mac_table.insert(frame.src, MacEntry { port, learned_at_ms: now });
        }

        let known = if frame.dst.is_broadcast() { None } else { self.lookup(frame.dst, now) };
        match known {
            // The destination is on the segment the frame came from.
            Some(out) if out == port => {}
            Some(out) => actions.push(Action::Send { iface: out, frame }),
            // Unknown or broadcast: flood out of every other forwarding port.
            None => {
                for (i, p) in self.interfaces.iter().enumerate() {
                    if i != port && p.forwarding() {
                        actions.push(Action::Send { iface: i, frame: frame.clone() });
                    }
                }
            }
        }
        actions
    }

    fn lookup(&self, mac: MacAddr, now: u64) -> Option<usize> {
        self.rt
            .mac_table
            .get(&mac)
            .filter(|e| now.saturating_sub(e.learned_at_ms) < MAC_AGING_MS)
            .map(|e| e.port)
    }

    /// Entries that have not aged out yet.
    pub fn live_entries(&self, now: u64) -> impl Iterator<Item = (&MacAddr, &MacEntry)> {
        self.rt
            .mac_table
            .iter()
            .filter(move |(_, e)| now.saturating_sub(e.learned_at_ms) < MAC_AGING_MS)
    }

    pub fn forget_port(&mut self, port: usize) {
        self.rt.mac_table.retain(|_, e| e.port != port);
    }

    /// Installs a new spanning tree result. Returns true when it changed,
    /// in which case the MAC table is flushed (like a topology change).
    pub fn set_stp(&mut self, stp: StpState) -> bool {
        if self.rt.stp == stp {
            return false;
        }
        for (port, role) in stp.roles.iter().enumerate() {
            self.interfaces[port].blocking = *role == Some(PortRole::Alternate);
        }
        self.rt.stp = stp;
        self.rt.mac_table.clear();
        true
    }
}

pub fn boot_banner() -> String {
    format!(
        "NetSim {SWITCH_MODEL} switch (simulated)\n\
         IOS-style command line: MAC learning, spanning tree\n\n\
         {FAST_PORT_COUNT} Fast Ethernet interfaces\n\
         {GIGABIT_PORT_COUNT} Gigabit Ethernet interfaces\n\n\n\
         Press RETURN to get started!\n\n"
    )
}
