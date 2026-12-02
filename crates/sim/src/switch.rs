//! Layer 2 switch: VLANs, MAC learning and spanning tree.
//!
//! * Each port is an access port (one VLAN, untagged frames) or a trunk
//!   (every VLAN, 802.1Q tagged except the native VLAN).
//! * The MAC table is kept per VLAN; frames never leave their VLAN.
//! * Spanning tree is computed by the topology (see `stp.rs`) and handed to
//!   each switch as an [`StpState`]; blocked ports neither send nor receive.
//!   Designated ports send a BPDU every two seconds carrying the real tree
//!   values, so the hellos show up in the packet list like on real gear.
//!
//! Its command line lives in `cli::switch`.

use crate::addr::MacAddr;
use crate::cli::IosShell;
use crate::device::{Action, Timer};
use crate::interface::{make_ports, Interface};
use crate::packet::{Bpdu, BpduRole, Frame, FramePayload};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SWITCH_MODEL: &str = "NS-2400";
pub const FAST_PORT_COUNT: usize = 24;
pub const GIGABIT_PORT_COUNT: usize = 2;
/// Entries not refreshed for this long are forgotten (IOS default: 300 s).
pub const MAC_AGING_MS: u64 = 300_000;
/// Spanning tree hello time.
pub const HELLO_MS: u64 = 2000;
/// Classic STP (pvst): a port spends this long listening, then the same
/// again learning, before it forwards. RSTP skips it.
pub const FORWARD_DELAY_MS: u64 = 15_000;
/// How long a topology change is announced (two hello times).
pub const TC_WHILE_MS: u64 = 2 * HELLO_MS;
pub const DEFAULT_VLAN: u16 = 1;
/// Spanning tree priority of every switch: default 32768 plus the VLAN id.
pub const BRIDGE_PRIORITY: u16 = 32769;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortMode {
    #[default]
    Access,
    Trunk,
}

/// `switchport ...` settings of one port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchPort {
    pub mode: PortMode,
    pub access_vlan: u16,
    pub native_vlan: u16,
}

impl Default for SwitchPort {
    fn default() -> Self {
        SwitchPort { mode: PortMode::Access, access_vlan: DEFAULT_VLAN, native_vlan: DEFAULT_VLAN }
    }
}

impl SwitchPort {
    /// The VLAN of a frame arriving on this port, or `None` to drop it.
    fn ingress_vlan(&self, tag: Option<u16>) -> Option<u16> {
        match (self.mode, tag) {
            (PortMode::Access, None) => Some(self.access_vlan),
            (PortMode::Access, Some(_)) => None,
            (PortMode::Trunk, None) => Some(self.native_vlan),
            (PortMode::Trunk, Some(v)) => Some(v),
        }
    }

    pub fn carries(&self, vlan: u16) -> bool {
        match self.mode {
            PortMode::Access => self.access_vlan == vlan,
            PortMode::Trunk => true,
        }
    }

    /// The 802.1Q tag to put on a frame of `vlan` leaving this port.
    fn egress_tag(&self, vlan: u16) -> Option<u16> {
        match self.mode {
            PortMode::Trunk if vlan != self.native_vlan => Some(vlan),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StpMode {
    /// Classic 802.1D per-VLAN spanning tree (IOS default).
    #[default]
    Pvst,
    /// 802.1w RSTP per VLAN.
    RapidPvst,
}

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
    /// Learned addresses per (VLAN, MAC).
    pub mac_table: BTreeMap<(u16, MacAddr), MacEntry>,
    pub stp: StpState,
    /// Classic STP: ports on their way to forwarding (listening, then
    /// learning) and when they get there.
    pub forward_at: BTreeMap<usize, u64>,
    /// No MAC learning before this time (a topology change is going on).
    pub learn_after_ms: u64,
}

/// Spanning tree state of one port, as `show spanning-tree` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortState {
    Blocking,
    Listening,
    Learning,
    Forwarding,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Switch {
    /// Hostname, saved config and command history.
    #[serde(flatten)]
    pub shell: IosShell,
    /// Identifies the switch in spanning tree; the lowest one becomes root.
    pub bridge_mac: MacAddr,
    pub interfaces: Vec<Interface>,
    /// One entry per port (filled in by [`Switch::after_load`]).
    #[serde(default)]
    pub switchports: Vec<SwitchPort>,
    /// VLAN database: id -> name. VLAN 1 always exists.
    #[serde(default = "default_vlans", with = "vlan_list")]
    pub vlans: BTreeMap<u16, String>,
    #[serde(default)]
    pub stp_mode: StpMode,
    #[serde(skip)]
    pub rt: SwitchRuntime,
}

fn default_vlans() -> BTreeMap<u16, String> {
    BTreeMap::from([(DEFAULT_VLAN, "default".to_string())])
}

/// Saves the VLAN database as a list of `[id, name]` pairs. (A map with
/// number keys can't be read back through the flattened device format.)
mod vlan_list {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(vlans: &BTreeMap<u16, String>, s: S) -> Result<S::Ok, S::Error> {
        vlans.iter().collect::<Vec<_>>().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<u16, String>, D::Error> {
        Ok(Vec::<(u16, String)>::deserialize(d)?.into_iter().collect())
    }
}

/// Name IOS gives a VLAN created without `name`: `VLAN0010`.
pub fn default_vlan_name(id: u16) -> String {
    format!("VLAN{id:04}")
}

impl Switch {
    pub fn new(mut next_mac: impl FnMut() -> MacAddr) -> Self {
        let bridge_mac = next_mac();
        let mut interfaces = make_ports("FastEthernet0/", 1..=FAST_PORT_COUNT, true, &mut next_mac);
        interfaces.extend(make_ports("GigabitEthernet0/", 1..=GIGABIT_PORT_COUNT, true, &mut next_mac));
        let switchports = vec![SwitchPort::default(); interfaces.len()];
        Switch {
            shell: IosShell::new("Switch"),
            bridge_mac,
            interfaces,
            switchports,
            vlans: default_vlans(),
            stp_mode: StpMode::default(),
            rt: SwitchRuntime::default(),
        }
    }

    /// Fills in settings missing from topologies saved before VLANs existed.
    pub fn after_load(&mut self) {
        self.switchports.resize(self.interfaces.len(), SwitchPort::default());
        self.vlans.entry(DEFAULT_VLAN).or_insert_with(|| "default".into());
    }

    /// Path cost of a port for spanning tree (802.1D short costs).
    pub fn port_cost(&self, port: usize) -> u32 {
        if self.interfaces[port].is_gigabit() {
            4
        } else {
            19
        }
    }

    /// Creates a VLAN if it does not exist yet. Returns true if it was new.
    pub fn ensure_vlan(&mut self, id: u16) -> bool {
        if self.vlans.contains_key(&id) {
            return false;
        }
        self.vlans.insert(id, default_vlan_name(id));
        true
    }

    /// Changes a port's VLAN settings; learned addresses on it are dropped.
    pub fn set_switchport(&mut self, port: usize, change: impl FnOnce(&mut SwitchPort)) {
        change(&mut self.switchports[port]);
        self.forget_port(port);
    }

    // ----- forwarding ----------------------------------------------------

    pub fn receive(&mut self, port: usize, frame: Frame, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        if !self.interfaces.get(port).is_some_and(|p| p.forwarding()) {
            return actions;
        }
        // BPDUs are for the switch itself and are never forwarded.
        if let FramePayload::Bpdu(_) = frame.payload {
            return actions;
        }
        let Some(vlan) = self.switchports[port].ingress_vlan(frame.vlan) else { return actions };
        if !self.vlans.contains_key(&vlan) {
            return actions;
        }
        // Learn (or refresh) where the sender lives.
        if !frame.src.is_broadcast() && now >= self.rt.learn_after_ms {
            self.rt.mac_table.insert((vlan, frame.src), MacEntry { port, learned_at_ms: now });
        }

        let known = if frame.dst.is_broadcast() { None } else { self.lookup(vlan, frame.dst, now) };
        let out_ports: Vec<usize> = match known {
            // The destination is on the segment the frame came from.
            Some(out) if out == port => Vec::new(),
            Some(out) => vec![out],
            // Unknown or broadcast: flood to every other port in the VLAN.
            None => (0..self.interfaces.len())
                .filter(|&i| i != port && self.interfaces[i].forwarding() && self.switchports[i].carries(vlan))
                .collect(),
        };
        for out in out_ports {
            let mut copy = frame.clone();
            copy.vlan = self.switchports[out].egress_tag(vlan);
            actions.push(Action::Send { iface: out, frame: copy });
        }
        actions
    }

    fn lookup(&self, vlan: u16, mac: MacAddr, now: u64) -> Option<usize> {
        self.rt
            .mac_table
            .get(&(vlan, mac))
            .filter(|e| now.saturating_sub(e.learned_at_ms) < MAC_AGING_MS)
            .map(|e| e.port)
    }

    /// Entries that have not aged out yet.
    pub fn live_entries(&self, now: u64) -> impl Iterator<Item = (&(u16, MacAddr), &MacEntry)> {
        self.rt
            .mac_table
            .iter()
            .filter(move |(_, e)| now.saturating_sub(e.learned_at_ms) < MAC_AGING_MS)
    }

    pub fn forget_port(&mut self, port: usize) {
        self.rt.mac_table.retain(|_, e| e.port != port);
    }

    // ----- spanning tree -------------------------------------------------

    /// Installs a new spanning tree result. Returns true when it changed,
    /// in which case the MAC table is flushed (like a topology change).
    ///
    /// A port that becomes root or designated forwards at once with RSTP
    /// (or when `immediate`, e.g. right after loading a saved topology).
    /// With classic STP it listens and learns for 2 x 15 s first and stays
    /// blocked meanwhile; the returned actions wake the switch up then.
    pub fn set_stp(&mut self, stp: StpState, now: u64, immediate: bool) -> (bool, Vec<Action>) {
        let mut actions = Vec::new();
        if self.rt.stp == stp {
            return (false, actions);
        }
        let forwards = |role: Option<PortRole>| matches!(role, Some(PortRole::Root | PortRole::Designated));
        let rapid = self.stp_mode == StpMode::RapidPvst;
        for (port, &role) in stp.roles.iter().enumerate() {
            let was_forwarding = forwards(self.rt.stp.roles.get(port).copied().flatten())
                && !self.rt.forward_at.contains_key(&port);
            if !forwards(role) {
                self.rt.forward_at.remove(&port);
                self.interfaces[port].blocking = role == Some(PortRole::Alternate);
            } else if was_forwarding || rapid || immediate {
                self.rt.forward_at.remove(&port);
                self.interfaces[port].blocking = false;
            } else if let std::collections::btree_map::Entry::Vacant(entry) = self.rt.forward_at.entry(port) {
                entry.insert(now + 2 * FORWARD_DELAY_MS);
                self.interfaces[port].blocking = true;
                actions.push(Action::Schedule { delay_ms: 2 * FORWARD_DELAY_MS, timer: Timer::StpForward });
            }
        }
        self.rt.stp = stp;
        self.rt.mac_table.clear();
        (true, actions)
    }

    /// The spanning tree changed somewhere: flush the MAC table and stop
    /// learning while the change is announced.
    pub fn topology_change(&mut self, now: u64) {
        self.rt.mac_table.clear();
        self.rt.learn_after_ms = now + TC_WHILE_MS;
    }

    /// Spanning tree state of a port at `now`.
    pub fn port_state(&self, port: usize, now: u64) -> PortState {
        match self.rt.forward_at.get(&port) {
            Some(&at) if at.saturating_sub(now) > FORWARD_DELAY_MS => PortState::Listening,
            Some(_) => PortState::Learning,
            None if self.interfaces[port].blocking => PortState::Blocking,
            None => PortState::Forwarding,
        }
    }

    pub fn on_timer(&mut self, timer: Timer, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        match timer {
            Timer::StpHello => {
                self.send_hellos(&mut actions);
                actions.push(Action::Schedule { delay_ms: HELLO_MS, timer: Timer::StpHello });
            }
            Timer::StpForward => {
                let ready: Vec<usize> =
                    self.rt.forward_at.iter().filter(|(_, &at)| at <= now).map(|(&p, _)| p).collect();
                for port in &ready {
                    self.rt.forward_at.remove(port);
                    self.interfaces[*port].blocking = false;
                }
                if !ready.is_empty() {
                    // Redraw the port lights.
                    actions.push(Action::ConfigChanged);
                }
            }
            _ => {}
        }
        actions
    }

    /// Designated ports advertise the tree to their segment.
    fn send_hellos(&self, actions: &mut Vec<Action>) {
        let stp = &self.rt.stp;
        for (port, role) in stp.roles.iter().enumerate() {
            if *role != Some(PortRole::Designated) || !self.interfaces[port].forwarding() {
                continue;
            }
            let bpdu = Bpdu {
                rstp: self.stp_mode == StpMode::RapidPvst,
                root_priority: BRIDGE_PRIORITY,
                root: stp.root,
                root_cost: stp.root_cost,
                bridge_priority: BRIDGE_PRIORITY,
                bridge: self.bridge_mac,
                port: port as u16 + 1,
                role: BpduRole::Designated,
                forwarding: true,
            };
            let frame = Frame::new(self.interfaces[port].mac, MacAddr::STP_MULTICAST, FramePayload::Bpdu(bpdu));
            actions.push(Action::Send { iface: port, frame });
        }
    }
}

pub fn boot_banner() -> String {
    format!(
        "NetSim {SWITCH_MODEL} switch (simulated)\n\
         IOS-style command line: VLANs, MAC learning, spanning tree (STP/RSTP)\n\n\
         {FAST_PORT_COUNT} Fast Ethernet interfaces\n\
         {GIGABIT_PORT_COUNT} Gigabit Ethernet interfaces\n\n\n\
         Press RETURN to get started!\n\n"
    )
}
