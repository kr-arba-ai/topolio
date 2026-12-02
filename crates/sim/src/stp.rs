//! Spanning tree, computed for the whole topology at once.
//!
//! Real switches elect a root bridge and pick port roles by exchanging
//! BPDUs. Here the topology already knows every switch and cable, so it
//! computes the converged result directly whenever links change: same
//! election rules (lowest bridge address is root, lowest path cost wins,
//! ties broken by bridge address and port). The BPDUs switches send are
//! only for show; classic STP's listening/learning delay is applied by
//! each switch in [`Switch::set_stp`](crate::switch::Switch::set_stp).

use crate::device::Node;
use crate::switch::{PortRole, StpState};
use crate::topology::{Endpoint, Topology};
use crate::addr::MacAddr;
use crate::DeviceId;
use std::collections::BTreeMap;

/// What a switch advertises: the root it believes in and its cost to it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Vector {
    root: MacAddr,
    cost: u32,
}

/// An up link between two switch ports.
struct Segment {
    a: Endpoint,
    b: Endpoint,
}

impl Topology {
    /// Recomputes port roles on every switch. Returns true if anything
    /// changed (ports were blocked or unblocked). `immediate` skips the
    /// classic STP forward delay (used when loading a saved topology).
    pub(crate) fn update_spanning_tree(&mut self, immediate: bool) -> bool {
        let now = self.now_ms();
        let bridges: BTreeMap<DeviceId, MacAddr> = self
            .devices
            .values()
            .filter_map(|d| match &d.node {
                Node::Switch(s) => Some((d.id, s.bridge_mac)),
                _ => None,
            })
            .collect();
        if bridges.is_empty() {
            return false;
        }
        // EtherChannel bundles first: a bundle is one port for spanning tree.
        let mut bundles_changed = false;
        for dev in self.devices.values_mut() {
            if let Node::Switch(s) = &mut dev.node {
                bundles_changed |= s.recompute_bundles(now);
            }
        }
        let logical = |e: Endpoint| match self.devices.get(&e.device).map(|d| &d.node) {
            Some(Node::Switch(s)) => Endpoint { device: e.device, iface: s.logical(e.iface) },
            _ => e,
        };

        let is_up = |e: Endpoint| self.iface(e).is_some_and(|i| i.oper_up);
        let mut segments: Vec<Segment> = Vec::new();
        for l in self.links.values() {
            if !(bridges.contains_key(&l.a.device) && bridges.contains_key(&l.b.device) && is_up(l.a) && is_up(l.b)) {
                continue;
            }
            let (a, b) = (logical(l.a), logical(l.b));
            if !segments.iter().any(|s| (s.a == a && s.b == b) || (s.a == b && s.b == a)) {
                segments.push(Segment { a, b });
            }
        }
        let cost = |e: Endpoint| match self.devices.get(&e.device).map(|d| &d.node) {
            Some(Node::Switch(s)) => s.port_cost(e.iface),
            _ => 0,
        };

        // Root election and path costs: every bridge starts out believing it
        // is the root and adopts a better offer from a neighbour until
        // nothing changes (a distance-vector computation).
        let mut best: BTreeMap<DeviceId, Vector> =
            bridges.iter().map(|(&id, &mac)| (id, Vector { root: mac, cost: 0 })).collect();
        loop {
            let mut changed = false;
            for seg in &segments {
                for (here, there) in [(seg.a, seg.b), (seg.b, seg.a)] {
                    let offer = best[&there.device];
                    let offer = Vector { root: offer.root, cost: offer.cost + cost(here) };
                    if offer < best[&here.device] {
                        best.insert(here.device, offer);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Root port: the port with the best path to the root, ties broken by
        // the neighbour's bridge address and port.
        let mut root_port: BTreeMap<DeviceId, Endpoint> = BTreeMap::new();
        for (&id, &mine) in &best {
            if mine.root == bridges[&id] {
                continue;
            }
            let candidate = segments
                .iter()
                .flat_map(|s| [(s.a, s.b), (s.b, s.a)])
                .filter(|(here, _)| here.device == id)
                .filter(|(_, there)| best[&there.device].root == mine.root)
                .min_by_key(|(here, there)| {
                    (best[&there.device].cost + cost(*here), bridges[&there.device], there.iface, here.iface)
                });
            if let Some((here, _)) = candidate {
                root_port.insert(id, here);
            }
        }

        // Every other port on a switch-to-switch segment is designated if
        // its bridge offers the better path to the segment, else alternate.
        let mut roles: BTreeMap<DeviceId, Vec<Option<PortRole>>> = BTreeMap::new();
        for &id in bridges.keys() {
            let ports = self.devices[&id].node.ports();
            let initial = ports.iter().map(|p| p.oper_up.then_some(PortRole::Designated)).collect();
            roles.insert(id, initial);
        }
        for seg in &segments {
            for (here, there) in [(seg.a, seg.b), (seg.b, seg.a)] {
                let role = if root_port.get(&here.device) == Some(&here) {
                    PortRole::Root
                } else {
                    let ours = (best[&here.device].cost, bridges[&here.device], here.iface);
                    let theirs = (best[&there.device].cost, bridges[&there.device], there.iface);
                    if ours < theirs {
                        PortRole::Designated
                    } else {
                        PortRole::Alternate
                    }
                };
                roles.get_mut(&here.device).expect("switch")[here.iface] = Some(role);
            }
        }

        // Every member of a bundle takes the role of the bundle.
        for (&id, list) in roles.iter_mut() {
            if let Node::Switch(s) = &self.devices[&id].node {
                for p in 0..list.len() {
                    let rep = s.logical(p);
                    if rep != p {
                        list[p] = list[rep];
                    }
                }
            }
        }

        let mut changed = bundles_changed;
        for (id, roles) in roles {
            let state = StpState {
                root: best[&id].root,
                root_cost: best[&id].cost,
                root_port: root_port.get(&id).map(|e| e.iface),
                roles,
            };
            if let Some(Node::Switch(s)) = self.devices.get_mut(&id).map(|d| &mut d.node) {
                let (switch_changed, actions) = s.set_stp(state, now, immediate);
                changed |= switch_changed;
                self.apply(id, actions);
            }
        }
        if changed {
            // A topology change is announced through the whole tree: every
            // switch forgets the addresses it learned and, while the change
            // is being announced, floods instead of learning again from
            // frames that were still on the old path.
            for dev in self.devices.values_mut() {
                if let Node::Switch(s) = &mut dev.node {
                    s.topology_change(now);
                }
            }
        }
        changed
    }
}
