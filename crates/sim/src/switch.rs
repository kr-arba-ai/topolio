//! Switches: VLANs, MAC learning, spanning tree and EtherChannel (LACP).
//! A layer 3 switch is the same switch plus a routing engine whose
//! interfaces are the SVIs (`interface vlan 10`).
//!
//! * EtherChannel: ports with `channel-group N mode active|passive|on`
//!   bundle into `Port-channel N`. With LACP the ports bundle once a
//!   partner answers (at least one side active) and all bundled ports lead
//!   to the same partner switch. A bundle is one logical port: spanning
//!   tree and MAC learning see it once, and each frame leaves through one
//!   member picked by a MAC address hash.
//! * Layer 3: the SVI of a VLAN is an internal port in that VLAN. Frames
//!   to the switch's own MAC (or to an HSRP virtual MAC it is active for)
//!   go to the routing engine, broadcasts go there as well as out of the
//!   VLAN's ports, and what the engine sends is switched into the VLAN.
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
use crate::interface::{make_ports, Interface, LinkReport};
use crate::packet::{Bpdu, BpduRole, Frame, FramePayload, LacpActor, LacpPdu};
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SWITCH_MODEL: &str = "NS-2400";
pub const L3_SWITCH_MODEL: &str = "NS-3600";
/// LACP data units are sent this often (simulated "fast" rate is 1 s,
/// "slow" 30 s; this sits in between so the packet list stays readable).
pub const LACP_PERIOD_MS: u64 = 3000;
/// A partner not heard for this long is dropped from the bundle.
pub const LACP_TIMEOUT_MS: u64 = 3 * LACP_PERIOD_MS;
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

/// `channel-group N mode ...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelMode {
    /// Bundle without negotiating.
    On,
    /// LACP, starts the negotiation.
    Active,
    /// LACP, only answers.
    Passive,
}

impl ChannelMode {
    pub fn keyword(self) -> &'static str {
        match self {
            ChannelMode::On => "on",
            ChannelMode::Active => "active",
            ChannelMode::Passive => "passive",
        }
    }

    pub fn is_lacp(self) -> bool {
        self != ChannelMode::On
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelGroup {
    pub group: u16,
    pub mode: ChannelMode,
}

/// `switchport ...` settings of one port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchPort {
    pub mode: PortMode,
    pub access_vlan: u16,
    pub native_vlan: u16,
    /// EtherChannel membership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<ChannelGroup>,
    /// `switchport port-security ...` (see `portsec.rs`).
    #[serde(default, skip_serializing_if = "crate::portsec::PortSecurity::is_default")]
    pub security: crate::portsec::PortSecurity,
}

impl Default for SwitchPort {
    fn default() -> Self {
        SwitchPort {
            mode: PortMode::Access,
            access_vlan: DEFAULT_VLAN,
            native_vlan: DEFAULT_VLAN,
            channel: None,
            security: Default::default(),
        }
    }
}

/// `interface Port-channel N`: its switchport settings are copied to
/// every member port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortChannel {
    pub id: u16,
    pub switchport: SwitchPort,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// What a port last heard from its LACP partner.
#[derive(Clone, Copy, Debug)]
pub struct LacpPartner {
    pub actor: LacpActor,
    pub heard_at: u64,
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
    /// LACP partner heard on each port.
    pub lacp: BTreeMap<usize, LacpPartner>,
    /// Channel group each port is bundled in (empty until computed).
    pub bundle: Vec<Option<u16>>,
    /// Port security: learned addresses and violation counters.
    pub security: crate::portsec::PortSecurityRuntime,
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
    /// EtherChannel interfaces (`interface Port-channel N`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_channels: Vec<PortChannel>,
    /// Layer 3 switch: SVIs, routing table, ARP, HSRP, DHCP server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l3: Option<Box<Router>>,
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
            port_channels: Vec::new(),
            l3: None,
            rt: SwitchRuntime::default(),
        }
    }

    /// A layer 3 switch: the same ports plus a routing engine.
    pub fn new_layer3(next_mac: impl FnMut() -> MacAddr) -> Self {
        let mut switch = Switch::new(next_mac);
        switch.l3 = Some(Box::new(Router::engine()));
        switch
    }

    pub fn is_layer3(&self) -> bool {
        self.l3.is_some()
    }

    /// Fills in settings missing from topologies saved before VLANs existed.
    pub fn after_load(&mut self) {
        self.switchports.resize(self.interfaces.len(), SwitchPort::default());
        self.vlans.entry(DEFAULT_VLAN).or_insert_with(|| "default".into());
    }

    /// Path cost of a port for spanning tree (802.1D short costs). A
    /// bundle of several links costs less than one link.
    pub fn port_cost(&self, port: usize) -> u32 {
        let members = self.bundle_of(port).map(|g| self.bundled_ports(g).len()).unwrap_or(1);
        match (self.interfaces[port].is_gigabit(), members > 1) {
            (true, false) => 4,
            (true, true) => 3,
            (false, false) => 19,
            (false, true) => 12,
        }
    }

    // ----- EtherChannel --------------------------------------------------

    /// Channel group a port is currently bundled in.
    pub fn bundle_of(&self, port: usize) -> Option<u16> {
        self.rt.bundle.get(port).copied().flatten()
    }

    pub fn bundled_ports(&self, group: u16) -> Vec<usize> {
        (0..self.interfaces.len()).filter(|&p| self.bundle_of(p) == Some(group)).collect()
    }

    /// Ports configured with `channel-group <group>`.
    pub fn channel_members(&self, group: u16) -> Vec<usize> {
        (0..self.interfaces.len())
            .filter(|&p| self.switchports[p].channel.is_some_and(|c| c.group == group))
            .collect()
    }

    /// The port that stands for a whole bundle (its lowest member); any
    /// other port stands for itself. MAC learning and spanning tree work
    /// on these logical ports.
    pub fn logical(&self, port: usize) -> usize {
        match self.bundle_of(port) {
            Some(g) => self.bundled_ports(g).first().copied().unwrap_or(port),
            None => port,
        }
    }

    /// Name for tables: `Po1` for a bundle, else the port's short name.
    pub fn logical_name(&self, port: usize) -> String {
        match self.bundle_of(port) {
            Some(g) => format!("Po{g}"),
            None => self.interfaces[port].table_name(),
        }
    }

    pub fn port_channel(&self, id: u16) -> Option<&PortChannel> {
        self.port_channels.iter().find(|p| p.id == id)
    }

    /// Finds or creates `Port-channel <id>`; a new one takes `template`'s
    /// switchport settings.
    pub fn port_channel_mut(&mut self, id: u16, template: &SwitchPort) -> &mut PortChannel {
        if self.port_channel(id).is_none() {
            let switchport = SwitchPort { channel: None, ..template.clone() };
            self.port_channels.push(PortChannel { id, switchport, description: None });
            self.port_channels.sort_by_key(|p| p.id);
        }
        let pos = self.port_channels.iter().position(|p| p.id == id).unwrap_or(0);
        &mut self.port_channels[pos]
    }

    /// Changes the switchport settings of a port channel and all its members.
    pub fn set_channel_switchport(&mut self, id: u16, change: impl Fn(&mut SwitchPort)) {
        if let Some(pos) = self.port_channels.iter().position(|p| p.id == id) {
            change(&mut self.port_channels[pos].switchport);
        }
        for port in self.channel_members(id) {
            change(&mut self.switchports[port]);
            self.forget_port(port);
        }
    }

    /// Works out which ports are bundled. Returns true when that changed
    /// (spanning tree must then be recomputed). Called before every
    /// spanning tree run and whenever LACP hears something new.
    pub fn recompute_bundles(&mut self, now: u64) -> bool {
        let n = self.interfaces.len();
        let mut bundle = vec![None; n];
        let groups: BTreeSet<u16> = self.switchports.iter().filter_map(|sp| sp.channel.map(|c| c.group)).collect();
        for g in groups {
            let members: Vec<usize> =
                self.channel_members(g).into_iter().filter(|&p| self.interfaces[p].oper_up).collect();
            let Some(&first) = members.first() else { continue };
            let mode = self.switchports[first].channel.map(|c| c.mode).unwrap_or(ChannelMode::On);
            if !mode.is_lacp() {
                for p in members {
                    bundle[p] = Some(g);
                }
                continue;
            }
            // LACP: a port bundles once its partner talks to it and one of
            // the two sides is active; all of them must lead to one partner.
            let eligible: Vec<(usize, LacpActor)> = members
                .iter()
                .filter_map(|&p| {
                    let partner = self.rt.lacp.get(&p)?;
                    let mine = self.switchports[p].channel?.mode;
                    let fresh = now.saturating_sub(partner.heard_at) < LACP_TIMEOUT_MS;
                    (fresh && (mine == ChannelMode::Active || partner.actor.active)).then_some((p, partner.actor))
                })
                .collect();
            let Some(&(_, chosen)) = eligible.first() else { continue };
            for (p, actor) in eligible {
                if actor.system == chosen.system && actor.key == chosen.key {
                    bundle[p] = Some(g);
                }
            }
        }
        if bundle == self.rt.bundle {
            return false;
        }
        self.rt.bundle = bundle;
        self.rt.mac_table.clear();
        true
    }

    /// A port lost its link: forget what was learned through it.
    pub fn port_down(&mut self, port: usize) {
        self.forget_port(port);
        // Dynamic secure addresses are forgotten when the link goes down.
        self.rt.security.dynamic.remove(&port);
        self.rt.lacp.remove(&port);
    }

    fn lacp_pdu(&self, port: usize) -> Option<Frame> {
        let channel = self.switchports[port].channel.filter(|c| c.mode.is_lacp())?;
        let actor = LacpActor {
            system: self.bridge_mac,
            key: channel.group,
            port: port as u16 + 1,
            active: channel.mode == ChannelMode::Active,
            in_sync: self.bundle_of(port).is_some(),
        };
        let partner = self.rt.lacp.get(&port).map(|p| p.actor);
        Some(Frame::new(
            self.interfaces[port].mac,
            MacAddr::SLOW_PROTOCOLS,
            FramePayload::Lacp(LacpPdu { actor, partner }),
        ))
    }

    fn handle_lacp(&mut self, port: usize, pdu: LacpPdu, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        // A port without LACP configured ignores the data units.
        if !self.switchports[port].channel.is_some_and(|c| c.mode.is_lacp()) {
            return actions;
        }
        let first_contact = !self.rt.lacp.contains_key(&port);
        let was_bundled = self.bundle_of(port).is_some();
        self.rt.lacp.insert(port, LacpPartner { actor: pdu.actor, heard_at: now });
        if self.recompute_bundles(now) {
            actions.push(Action::ConfigChanged);
        }
        // Answer at once when something changed, so both sides agree fast.
        if first_contact || was_bundled != self.bundle_of(port).is_some() || pdu.partner.is_none_or(|p| !p.in_sync && was_bundled) {
            if let Some(frame) = self.lacp_pdu(port) {
                actions.push(Action::Send { iface: port, frame });
            }
        }
        actions
    }

    fn lacp_tick(&mut self, now: u64, actions: &mut Vec<Action>) {
        actions.push(Action::Schedule { delay_ms: LACP_PERIOD_MS, timer: Timer::LacpTick });
        self.rt.lacp.retain(|_, p| now.saturating_sub(p.heard_at) < LACP_TIMEOUT_MS);
        if self.recompute_bundles(now) {
            actions.push(Action::ConfigChanged);
        }
        for port in 0..self.interfaces.len() {
            let Some(channel) = self.switchports[port].channel else { continue };
            // Passive ports only talk once they have heard a partner.
            let talks = channel.mode == ChannelMode::Active
                || (channel.mode == ChannelMode::Passive && self.rt.lacp.contains_key(&port));
            if talks && self.interfaces[port].oper_up {
                if let Some(frame) = self.lacp_pdu(port) {
                    actions.push(Action::Send { iface: port, frame });
                }
            }
        }
    }

    /// The member port a frame leaves a bundle by (MAC address hash).
    fn pick_member(&self, logical: usize, frame: &Frame) -> usize {
        let Some(g) = self.bundle_of(logical) else { return logical };
        let members: Vec<usize> =
            self.bundled_ports(g).into_iter().filter(|&p| self.interfaces[p].forwarding()).collect();
        if members.is_empty() {
            return logical;
        }
        let hash = (frame.src.0[5] ^ frame.dst.0[5]) as usize;
        members[hash % members.len()]
    }

    /// Logical ports a frame of `vlan` may leave by.
    fn flood_ports(&self, vlan: u16, except: Option<usize>) -> Vec<usize> {
        (0..self.interfaces.len())
            .filter(|&i| self.logical(i) == i && Some(i) != except)
            .filter(|&i| self.interfaces[i].forwarding() && self.switchports[i].carries(vlan))
            .collect()
    }

    /// Sends a frame to a list of logical ports, tagging it per port.
    fn send_out(&self, frame: &Frame, vlan: u16, logical_ports: Vec<usize>, actions: &mut Vec<Action>) {
        for out in logical_ports {
            let port = self.pick_member(out, frame);
            let mut copy = frame.clone();
            copy.vlan = self.switchports[port].egress_tag(vlan);
            actions.push(Action::Send { iface: port, frame: copy });
        }
    }

    // ----- layer 3 -------------------------------------------------------

    /// Engine interface (SVI) of a VLAN.
    pub fn svi(&self, vlan: u16) -> Option<usize> {
        self.l3.as_ref()?.interfaces.iter().position(|i| i.dot1q == Some(vlan))
    }

    /// `interface vlan N`: finds or creates the SVI.
    pub fn ensure_svi(&mut self, vlan: u16) -> usize {
        if let Some(i) = self.svi(vlan) {
            return i;
        }
        let mac = self.bridge_mac;
        let Some(engine) = self.l3.as_mut() else { return 0 };
        let mut ifc = Interface::new(format!("Vlan{vlan}"), mac, true);
        ifc.dot1q = Some(vlan);
        engine.interfaces.push(ifc);
        engine.interfaces.sort_by_key(|i| i.dot1q);
        engine.rt.arp.clear();
        self.svi(vlan).unwrap_or(0)
    }

    pub fn remove_svi(&mut self, vlan: u16) -> bool {
        let Some(i) = self.svi(vlan) else { return false };
        let Some(engine) = self.l3.as_mut() else { return false };
        let name = engine.interfaces.remove(i).name;
        engine.remove_hsrp_iface(&name);
        engine.forget_iface_settings(&name);
        engine.rt.arp.clear();
        true
    }

    /// An SVI is up while it is enabled, its VLAN exists and at least one
    /// forwarding port carries the VLAN. Returns `%LINK` messages.
    pub fn refresh_svis(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        let ups: Vec<bool> = match &self.l3 {
            Some(engine) => engine
                .interfaces
                .iter()
                .map(|svi| {
                    let vlan = svi.dot1q.unwrap_or(0);
                    svi.admin_up
                        && self.vlans.contains_key(&vlan)
                        && (0..self.interfaces.len())
                            .any(|p| self.interfaces[p].forwarding() && self.switchports[p].carries(vlan))
                })
                .collect(),
            None => return actions,
        };
        let Some(engine) = self.l3.as_mut() else { return actions };
        for (i, up) in ups.into_iter().enumerate() {
            let svi = &mut engine.interfaces[i];
            if svi.oper_up && !up {
                engine.rt.arp.retain(|_, e| e.iface != i);
            }
            let svi = &mut engine.interfaces[i];
            svi.oper_up = up;
            let report = match (svi.admin_up, up) {
                (false, _) => LinkReport::AdminDown,
                (true, true) => LinkReport::Up,
                (true, false) => LinkReport::Down,
            };
            if report != svi.reported {
                let name = &svi.name;
                let text = match report {
                    LinkReport::Up => format!(
                        "\n%LINK-5-CHANGED: Interface {name}, changed state to up\n\n%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to up\n"
                    ),
                    LinkReport::Down => format!("\n%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to down\n"),
                    LinkReport::AdminDown => format!(
                        "\n%LINK-5-CHANGED: Interface {name}, changed state to administratively down\n"
                    ),
                };
                // Stay quiet for SVIs that never came up (e.g. right after loading).
                if !(svi.reported == LinkReport::AdminDown && report == LinkReport::Down) {
                    actions.push(Action::Console(text));
                }
                svi.reported = report;
            }
        }
        actions
    }

    /// Turns what the routing engine wants to send on an SVI into frames
    /// switched out of the VLAN's ports.
    pub fn engine_out(&self, actions: Vec<Action>, now: u64) -> Vec<Action> {
        let mut out = Vec::new();
        for action in actions {
            match action {
                Action::Send { iface, frame } => {
                    let vlan = self.l3.as_ref().and_then(|e| e.interfaces.get(iface)).and_then(|i| i.dot1q);
                    let Some(vlan) = vlan else { continue };
                    let known = if frame.dst.is_multicast() { None } else { self.lookup(vlan, frame.dst, now) };
                    let ports = match known {
                        Some(p) => vec![p],
                        None => self.flood_ports(vlan, None),
                    };
                    self.send_out(&frame, vlan, ports, &mut out);
                }
                other => out.push(other),
            }
        }
        out
    }

    /// Lets the routing engine's protocols react to SVI or config changes.
    pub fn routing_check(&mut self, now: u64) -> Vec<Action> {
        let Some(engine) = self.l3.as_mut() else { return Vec::new() };
        let actions = engine.routing_check(now);
        self.engine_out(actions, now)
    }

    /// Hands a frame to the routing engine on the SVI of `vlan`.
    /// `from_port` is where the frame came in: access list drops of the
    /// engine are shown on that port's cable.
    fn to_engine(&mut self, vlan: u16, frame: &Frame, from_port: usize, now: u64) -> Vec<Action> {
        let Some(svi) = self.svi(vlan) else { return Vec::new() };
        let Some(engine) = self.l3.as_mut() else { return Vec::new() };
        if !engine.interfaces[svi].oper_up {
            return Vec::new();
        }
        let mut copy = frame.clone();
        copy.vlan = None;
        let actions = engine.receive(svi, copy, now);
        let (drops, actions): (Vec<Action>, Vec<Action>) = actions.into_iter().partition(|a| matches!(a, Action::Dropped { .. }));
        let mut out = self.engine_out(actions, now);
        for drop in drops {
            if let Action::Dropped { frame, reason, .. } = drop {
                out.push(Action::Dropped { iface: from_port, frame, reason });
            }
        }
        out
    }

    /// True if a unicast frame is addressed to the routing engine itself.
    fn for_engine(&self, vlan: u16, dst: MacAddr) -> bool {
        let (Some(engine), Some(svi)) = (self.l3.as_ref(), self.svi(vlan)) else { return false };
        dst == engine.interfaces[svi].mac || (!dst.is_multicast() && engine.hsrp_accepts(svi, dst))
    }

    pub fn is_busy(&self) -> bool {
        self.l3.as_ref().is_some_and(|e| e.rt.ping.is_some())
    }

    /// Ctrl+C: stops a running ping.
    pub fn interrupt(&mut self, now: u64) -> Vec<Action> {
        let actions = match self.l3.as_mut() {
            Some(engine) => engine.abort_ping(),
            None => return Vec::new(),
        };
        self.engine_out(actions, now)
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
        if !self.interfaces.get(port).is_some_and(|p| p.oper_up) {
            return actions;
        }
        match frame.payload {
            // BPDUs are for the switch itself and are never forwarded.
            FramePayload::Bpdu(_) => return actions,
            // LACP runs even on ports spanning tree blocks.
            FramePayload::Lacp(pdu) => return self.handle_lacp(port, pdu, now),
            _ => {}
        }
        if !self.interfaces[port].forwarding() {
            return actions;
        }
        let Some(vlan) = self.switchports[port].ingress_vlan(frame.vlan) else { return actions };
        if !self.vlans.contains_key(&vlan) {
            return actions;
        }
        let secure = self.check_port_security(port, &frame, vlan);
        actions.extend(secure.actions);
        if secure.drop {
            return actions;
        }
        // A bundle counts as one port.
        let port = self.logical(port);
        // Learn (or refresh) where the sender lives.
        if !frame.src.is_multicast() && frame.src != self.bridge_mac && now >= self.rt.learn_after_ms {
            self.rt.mac_table.insert((vlan, frame.src), MacEntry { port, learned_at_ms: now });
        }

        if self.for_engine(vlan, frame.dst) {
            return self.to_engine(vlan, &frame, port, now);
        }
        let known = if frame.dst.is_multicast() { None } else { self.lookup(vlan, frame.dst, now) };
        let out_ports: Vec<usize> = match known {
            // The destination is on the segment the frame came from.
            Some(out) if out == port => Vec::new(),
            Some(out) => vec![out],
            // Unknown, broadcast or multicast: flood to every other port in the VLAN.
            None => self.flood_ports(vlan, Some(port)),
        };
        self.send_out(&frame, vlan, out_ports, &mut actions);
        // The SVI is a member of the VLAN too.
        if frame.dst.is_multicast() && self.is_layer3() {
            actions.extend(self.to_engine(vlan, &frame, port, now));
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
            Timer::LacpTick => self.lacp_tick(now, &mut actions),
            Timer::PingStep { .. } | Timer::HsrpTick | Timer::RoutingTick => {
                if let Some(engine) = self.l3.as_mut() {
                    let out = engine.on_timer(timer, now);
                    actions.extend(self.engine_out(out, now));
                }
            }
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
            if *role != Some(PortRole::Designated) || !self.interfaces[port].forwarding() || self.logical(port) != port {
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

pub fn boot_banner(layer3: bool) -> String {
    let (model, what) = if layer3 {
        (L3_SWITCH_MODEL, "layer 3 switch (simulated)\nIOS-style command line: VLANs, STP/RSTP, EtherChannel, SVIs, ip routing, HSRP")
    } else {
        (SWITCH_MODEL, "layer 2 switch (simulated)\nIOS-style command line: VLANs, MAC learning, STP/RSTP, EtherChannel (LACP)")
    };
    format!(
        "NetSim {model} {what}\n\n\
         {FAST_PORT_COUNT} Fast Ethernet interfaces\n\
         {GIGABIT_PORT_COUNT} Gigabit Ethernet interfaces\n\n\n\
         Press RETURN to get started!\n\n"
    )
}
