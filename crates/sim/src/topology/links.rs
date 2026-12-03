//! Link state: which ports are up, `%LINK` console messages, spanning tree.

use super::*;
use crate::interface::LinkReport;

impl Topology {
    // ----- link state ----------------------------------------------------

    pub(crate) fn iface(&self, end: Endpoint) -> Option<&Interface> {
        let dev = self.devices.get(&end.device)?;
        if end.iface == CONSOLE_PORT {
            return dev.console.as_ref();
        }
        dev.node.ports().get(end.iface)
    }

    pub(super) fn iface_mut(&mut self, end: Endpoint) -> Option<&mut Interface> {
        let dev = self.devices.get_mut(&end.device)?;
        if end.iface == CONSOLE_PORT {
            return dev.console.as_mut();
        }
        dev.node.ports_mut().get_mut(end.iface)
    }

    /// Re-derives which ports are up and, when `announce` is set, prints
    /// `%LINK` / `%LINEPROTO` messages on consoles whose ports changed.
    /// Then recomputes spanning tree.
    pub(super) fn update_link_states(&mut self, announce: bool) {
        let mut wanted = Vec::new();
        for dev in self.devices.values() {
            for (i, ifc) in dev.node.ports().iter().enumerate() {
                let here = Endpoint { device: dev.id, iface: i };
                let up = ifc.admin_up
                    && !ifc.err_disabled
                    && ifc.link.and_then(|l| self.links.get(&l)).is_some_and(|link| {
                        // An err-disabled port is dark, so its peer sees no link either.
                        let peer_up = link
                            .other(here)
                            .and_then(|p| self.iface(p))
                            .is_some_and(|p| p.admin_up && !p.err_disabled);
                        peer_up && self.cable_works(link)
                    });
                wanted.push((here, up));
            }
        }

        let mut messages = Vec::new();
        for (end, up) in wanted {
            let Some(dev) = self.devices.get_mut(&end.device) else { continue };
            let speaks = dev.node.announces_link_changes();
            let ifc = &mut dev.node.ports_mut()[end.iface];
            if ifc.oper_up != up {
                self.rt.dirty = true;
            }
            ifc.oper_up = up;
            let report = match (ifc.admin_up, up) {
                (false, _) => LinkReport::AdminDown,
                (true, true) => LinkReport::Up,
                (true, false) => LinkReport::Down,
            };
            if report != ifc.reported {
                if announce && speaks {
                    messages.push((end.device, link_change_message(&ifc.name, ifc.reported, report)));
                }
                ifc.reported = report;
            }
            if !up {
                dev.node.port_went_down(end.iface);
            }
        }
        for (device, text) in messages {
            self.device_output(device, text);
        }
        if self.update_spanning_tree(!announce) {
            self.rt.dirty = true;
        }
        // Let devices react (router subinterfaces follow their port, a DHCP
        // PC asks for an address once its cable is up).
        for id in self.devices.keys().copied().collect::<Vec<_>>() {
            let Some(dev) = self.devices.get_mut(&id) else { continue };
            let actions = dev.node.links_updated(self.rt.now_ms);
            self.apply(id, actions);
        }
    }
}

fn link_change_message(name: &str, from: LinkReport, to: LinkReport) -> String {
    let link = |state: &str| format!("\n%LINK-5-CHANGED: Interface {name}, changed state to {state}\n");
    let proto = |state: &str| {
        format!("\n%LINEPROTO-5-UPDOWN: Line protocol on Interface {name}, changed state to {state}\n")
    };
    match to {
        LinkReport::Up => link("up") + &proto("up"),
        LinkReport::Down if from == LinkReport::Up => link("down") + &proto("down"),
        LinkReport::Down => link("down"),
        LinkReport::AdminDown if from == LinkReport::Up => link("administratively down") + &proto("down"),
        LinkReport::AdminDown => link("administratively down"),
    }
}

