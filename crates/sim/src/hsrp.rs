//! HSRP (Hot Standby Router Protocol, version 1): two or more routers (or
//! layer 3 switch SVIs) share one virtual gateway address. The active one
//! answers ARP for the virtual IP with the virtual MAC `0000.0c07.acXX`
//! and routes what is sent to it; the standby one takes over when the
//! active one's hellos stop for the hold time.
//!
//! The model follows the real state machine closely enough to be watched:
//! a group starts in Speak, sends a hello every 3 s, and after the 10 s
//! hold time the best router (priority, then IP address) becomes Active
//! and the next best Standby. `preempt` lets a better router take over
//! from a worse active one (it sends a Coup); a resigning or vanished
//! active router is replaced by the standby once its hold time runs out.
//!
//! The groups live in [`Router`], so plain routers and the routing engine
//! inside a layer 3 switch share this code.

use crate::addr::MacAddr;
use crate::device::{Action, Timer};
use crate::packet::*;
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

pub const HELLO_MS: u64 = 3000;
pub const HOLD_MS: u64 = 10_000;
pub const DEFAULT_PRIORITY: u8 = 100;

fn default_priority() -> u8 {
    DEFAULT_PRIORITY
}

/// `standby <group> ...` settings of one interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HsrpGroup {
    /// Interface name (`Vlan10`, `GigabitEthernet0/0.10`): names survive
    /// subinterfaces being added or removed, indexes don't.
    pub iface: String,
    pub group: u8,
    #[serde(default)]
    pub virtual_ip: Option<Ipv4Addr>,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default)]
    pub preempt: bool,
}

/// Another router heard in the same group.
#[derive(Clone, Copy, Debug)]
pub struct HsrpPeer {
    pub priority: u8,
    pub state: HsrpState,
    pub heard_at: u64,
}

/// Running state of one group (rebuilt after loading, never saved).
#[derive(Clone, Debug)]
pub struct HsrpRuntime {
    pub state: HsrpState,
    /// When the group started speaking; no election before `since + HOLD_MS`.
    pub since: u64,
    pub peers: BTreeMap<Ipv4Addr, HsrpPeer>,
}

type Rank = (u8, Ipv4Addr);

impl Router {
    /// Finds or creates the settings of a group on an interface.
    pub fn hsrp_group_mut(&mut self, iface: usize, group: u8) -> &mut HsrpGroup {
        let name = self.interfaces[iface].name.clone();
        let pos = match self.hsrp.iter().position(|g| g.iface == name && g.group == group) {
            Some(pos) => pos,
            None => {
                self.hsrp.push(HsrpGroup {
                    iface: name,
                    group,
                    virtual_ip: None,
                    priority: DEFAULT_PRIORITY,
                    preempt: false,
                });
                self.hsrp.sort_by(|a, b| (&a.iface, a.group).cmp(&(&b.iface, b.group)));
                self.hsrp.iter().position(|g| g.iface == self.interfaces[iface].name && g.group == group).unwrap_or(0)
            }
        };
        &mut self.hsrp[pos]
    }

    /// `no standby <group>`.
    pub fn remove_hsrp_group(&mut self, iface: usize, group: u8) -> bool {
        let name = self.interfaces[iface].name.clone();
        let before = self.hsrp.len();
        self.hsrp.retain(|g| !(g.iface == name && g.group == group));
        self.rt.hsrp.remove(&(name, group));
        self.hsrp.len() != before
    }

    /// Drops the groups of an interface that is being deleted.
    pub fn remove_hsrp_iface(&mut self, name: &str) {
        self.hsrp.retain(|g| g.iface != name);
        self.rt.hsrp.retain(|(i, _), _| i != name);
    }

    fn hsrp_state(&self, iface: &str, group: u8) -> HsrpState {
        self.rt.hsrp.get(&(iface.to_string(), group)).map(|r| r.state).unwrap_or(HsrpState::Init)
    }

    /// Groups on an interface for which this router is active.
    fn active_groups(&self, iface: usize) -> impl Iterator<Item = &HsrpGroup> {
        let name = &self.interfaces[iface].name;
        self.hsrp
            .iter()
            .filter(move |g| &g.iface == name && self.hsrp_state(&g.iface, g.group) == HsrpState::Active)
    }

    /// Frames to the HSRP multicast group or to a virtual MAC we own are
    /// for us too.
    pub fn hsrp_accepts(&self, iface: usize, dst: MacAddr) -> bool {
        if dst == MacAddr::ALL_ROUTERS {
            return self.hsrp.iter().any(|g| g.iface == self.interfaces[iface].name);
        }
        self.active_groups(iface).any(|g| MacAddr::hsrp_virtual(g.group) == dst)
    }

    /// True if `ip` is the virtual address of a group we are active for.
    pub fn hsrp_owns(&self, ip: Ipv4Addr) -> bool {
        (0..self.interfaces.len()).any(|i| self.interfaces[i].oper_up && self.active_groups(i).any(|g| g.virtual_ip == Some(ip)))
    }

    /// The virtual MAC to answer an ARP request for `ip` with, if it is the
    /// virtual IP of a group we are active for on this interface.
    pub fn hsrp_arp_mac(&self, iface: usize, ip: Ipv4Addr) -> Option<MacAddr> {
        self.active_groups(iface).find(|g| g.virtual_ip == Some(ip)).map(|g| MacAddr::hsrp_virtual(g.group))
    }

    /// Every hello time: age out silent peers, run the election and send hellos.
    pub fn hsrp_tick(&mut self, now: u64, actions: &mut Vec<Action>) {
        actions.push(Action::Schedule { delay_ms: HELLO_MS, timer: Timer::HsrpTick });
        let groups = self.hsrp.clone();
        let mut live = Vec::new();
        for cfg in &groups {
            let key = (cfg.iface.clone(), cfg.group);
            let iface = self.interfaces.iter().position(|i| i.name == cfg.iface);
            let usable = iface.and_then(|i| {
                let ifc = &self.interfaces[i];
                let own = ifc.addr?;
                let vip = cfg.virtual_ip?;
                (ifc.oper_up && own.contains(vip)).then_some((i, own.ip))
            });
            let Some((i, my_ip)) = usable else {
                // Interface down or group incomplete: back to Init.
                if let Some(old) = self.rt.hsrp.remove(&key) {
                    if old.state != HsrpState::Init {
                        state_message(actions, cfg, old.state, HsrpState::Init);
                    }
                }
                continue;
            };
            live.push(key.clone());
            let rt = self.rt.hsrp.entry(key.clone()).or_insert_with(|| HsrpRuntime {
                state: HsrpState::Speak,
                since: now,
                peers: BTreeMap::new(),
            });
            rt.peers.retain(|_, p| now.saturating_sub(p.heard_at) < HOLD_MS);
            let old = rt.state;
            let new = evaluate(cfg, rt, my_ip, now);
            rt.state = new;
            if new != old {
                state_message(actions, cfg, old, new);
            }
            let coup = new == HsrpState::Active && old != HsrpState::Active && rt.peers.values().any(|p| p.state == HsrpState::Active);
            if matches!(new, HsrpState::Speak | HsrpState::Standby | HsrpState::Active) {
                let op = if coup { HsrpOp::Coup } else { HsrpOp::Hello };
                actions.push(self.hsrp_hello(i, cfg, new, op, my_ip));
            }
        }
        self.rt.hsrp.retain(|k, _| live.contains(k));
    }

    fn hsrp_hello(&self, iface: usize, cfg: &HsrpGroup, state: HsrpState, op: HsrpOp, my_ip: Ipv4Addr) -> Action {
        // The active router sends from the virtual MAC so switches learn
        // where the gateway is.
        let src_mac = if state == HsrpState::Active { MacAddr::hsrp_virtual(cfg.group) } else { self.interfaces[iface].mac };
        let msg = HsrpMessage {
            op,
            state,
            hello_secs: (HELLO_MS / 1000) as u8,
            hold_secs: (HOLD_MS / 1000) as u8,
            priority: cfg.priority,
            group: cfg.group,
            virtual_ip: cfg.virtual_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
        };
        let packet = Ipv4Packet {
            src: my_ip,
            dst: ALL_ROUTERS_IP,
            ttl: 1,
            payload: IpPayload::Udp(UdpDatagram { src_port: HSRP_PORT, dst_port: HSRP_PORT, data: UdpData::Hsrp(msg) }),
        };
        Action::Send { iface, frame: Frame::new(src_mac, MacAddr::ALL_ROUTERS, FramePayload::Ipv4(packet)) }
    }

    /// A hello (or coup/resign) from another router of the group.
    pub fn hsrp_receive(&mut self, iface: usize, src: Ipv4Addr, msg: &HsrpMessage, now: u64, actions: &mut Vec<Action>) {
        let name = self.interfaces[iface].name.clone();
        let Some(my_ip) = self.interfaces[iface].addr.map(|a| a.ip) else { return };
        if src == my_ip {
            return;
        }
        let Some(cfg) = self.hsrp.iter().find(|g| g.iface == name && g.group == msg.group).cloned() else { return };
        let Some(rt) = self.rt.hsrp.get_mut(&(name, msg.group)) else { return };
        if msg.op == HsrpOp::Resign {
            rt.peers.remove(&src);
        } else {
            rt.peers.insert(src, HsrpPeer { priority: msg.priority, state: msg.state, heard_at: now });
        }
        // React at once (a coup, a resign, a new active router) rather than
        // waiting for the next hello time.
        let old = rt.state;
        let new = evaluate(&cfg, rt, my_ip, now);
        if new == old {
            return;
        }
        rt.state = new;
        let coup = new == HsrpState::Active && rt.peers.values().any(|p| p.state == HsrpState::Active);
        state_message(actions, &cfg, old, new);
        if matches!(new, HsrpState::Speak | HsrpState::Standby | HsrpState::Active) {
            let op = if coup { HsrpOp::Coup } else { HsrpOp::Hello };
            actions.push(self.hsrp_hello(iface, &cfg, new, op, my_ip));
        }
    }

    // ----- show ----------------------------------------------------------

    pub fn show_standby(&self) -> String {
        let mut out = String::new();
        for cfg in &self.hsrp {
            let rt = self.rt.hsrp.get(&(cfg.iface.clone(), cfg.group));
            let state = rt.map(|r| r.state).unwrap_or(HsrpState::Init);
            let _ = writeln!(out, "{} - Group {}", cfg.iface, cfg.group);
            let _ = writeln!(out, "  State is {}", state.label());
            let vip = cfg.virtual_ip.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into());
            let _ = writeln!(out, "  Virtual IP address is {vip}");
            let _ = writeln!(out, "  Active virtual MAC address is {}", MacAddr::hsrp_virtual(cfg.group));
            let _ = writeln!(out, "    Local virtual MAC address is {} (v1 default)", MacAddr::hsrp_virtual(cfg.group));
            let _ = writeln!(out, "  Hello time {} sec, hold time {} sec", HELLO_MS / 1000, HOLD_MS / 1000);
            if cfg.preempt {
                out.push_str("  Preemption enabled\n");
            } else {
                out.push_str("  Preemption disabled\n");
            }
            let (active, standby) = self.hsrp_roles(cfg);
            let _ = writeln!(out, "  Active router is {active}");
            let _ = writeln!(out, "  Standby router is {standby}");
            let _ = writeln!(out, "  Priority {} (default {DEFAULT_PRIORITY})", cfg.priority);
            out.push('\n');
        }
        if out.is_empty() {
            out.push_str("% No HSRP groups configured\n");
        }
        out
    }

    pub fn show_standby_brief(&self) -> String {
        let mut out = String::from(
            "                     P indicates configured to preempt.\n\
             \x20                    |\n\
             Interface   Grp  Pri P State   Active          Standby         Virtual IP\n",
        );
        for cfg in &self.hsrp {
            let state = self.hsrp_state(&cfg.iface, cfg.group);
            let (active, standby) = self.hsrp_roles(cfg);
            let short = cfg.iface.replace("GigabitEthernet", "Gi").replace("FastEthernet", "Fa").replace("Vlan", "Vl");
            let vip = cfg.virtual_ip.map(|v| v.to_string()).unwrap_or_else(|| "unknown".into());
            let _ = writeln!(
                out,
                "{short:<12}{:<5}{:<4}{:<2}{:<8}{active:<16}{standby:<16}{vip}",
                cfg.group,
                cfg.priority,
                if cfg.preempt { "P" } else { "" },
                state.label()
            );
        }
        out
    }

    /// ("local" / peer address / "unknown") of the active and standby routers.
    fn hsrp_roles(&self, cfg: &HsrpGroup) -> (String, String) {
        let Some(rt) = self.rt.hsrp.get(&(cfg.iface.clone(), cfg.group)) else {
            return ("unknown".into(), "unknown".into());
        };
        let peer = |state: HsrpState| {
            rt.peers.iter().filter(|(_, p)| p.state == state).map(|(ip, p)| ((p.priority, *ip), *ip)).max().map(|(_, ip)| ip.to_string())
        };
        let active = if rt.state == HsrpState::Active { Some("local".to_string()) } else { peer(HsrpState::Active) };
        let standby = if rt.state == HsrpState::Standby { Some("local".to_string()) } else { peer(HsrpState::Standby) };
        (active.unwrap_or_else(|| "unknown".into()), standby.unwrap_or_else(|| "unknown".into()))
    }
}

/// The state a group should be in now, given what was heard from peers.
fn evaluate(cfg: &HsrpGroup, rt: &HsrpRuntime, my_ip: Ipv4Addr, now: u64) -> HsrpState {
    let me: Rank = (cfg.priority, my_ip);
    let ready = now >= rt.since + HOLD_MS;
    let rank_of = |state: &[HsrpState]| {
        rt.peers.iter().filter(|(_, p)| state.contains(&p.state)).map(|(ip, p)| (p.priority, *ip)).max()
    };
    let active = rank_of(&[HsrpState::Active]);
    let best_other = rank_of(&[HsrpState::Speak, HsrpState::Standby]);
    let best_of_rest = best_other.is_none_or(|o| me > o);

    if rt.state == HsrpState::Active {
        return match active {
            Some(a) if a > me => HsrpState::Speak,
            _ => HsrpState::Active,
        };
    }
    match active {
        Some(a) if cfg.preempt && me > a => HsrpState::Active,
        Some(_) if !ready => HsrpState::Speak,
        Some(_) if best_of_rest => HsrpState::Standby,
        Some(_) => HsrpState::Listen,
        None if !ready => HsrpState::Speak,
        None if best_of_rest => HsrpState::Active,
        // Someone better will take over; keep speaking until it does.
        None => HsrpState::Speak,
    }
}

fn state_message(actions: &mut Vec<Action>, cfg: &HsrpGroup, from: HsrpState, to: HsrpState) {
    let interesting = |s: HsrpState| matches!(s, HsrpState::Standby | HsrpState::Active | HsrpState::Init);
    if interesting(from) || interesting(to) {
        actions.push(Action::Console(format!(
            "\n%HSRP-6-STATECHANGE: {} Grp {} state {} -> {}\n",
            cfg.iface,
            cfg.group,
            from.label(),
            to.label()
        )));
    }
}
