//! Port security commands (see `portsec.rs` in the engine for the rules).

use super::commands::{iface_arg, num_arg, word_arg};
use super::parser::{Arg, Cmd};
use super::CliMode;
use crate::addr::MacAddr;
use crate::device::Action;
use crate::portsec::Violation;
use crate::switch::{PortMode, Switch};

impl Switch {
    /// Runs a port security command. False if `cmd` is not one.
    pub(super) fn run_port_security(&mut self, cmd: Cmd, args: &[Arg], actions: &mut Vec<Action>) -> bool {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        match cmd {
            Cmd::ShowPortSecurity => say(actions, self.show_port_security()),
            Cmd::ShowPortSecurityInterface => say(actions, self.show_port_security_interface(iface_arg(args, 0))),
            Cmd::ShowPortSecurityAddress => say(actions, self.show_port_security_address()),
            Cmd::ShowInterfacesStatus => say(actions, self.show_interfaces_status()),
            Cmd::ClearPortSecurity => {
                let what = word_arg(args, 0).to_ascii_lowercase();
                for port in 0..self.interfaces.len() {
                    if what != "sticky" {
                        self.rt.security.dynamic.remove(&port);
                    }
                    if what != "dynamic" {
                        self.switchports[port].security.sticky_macs.clear();
                    }
                }
                actions.push(Action::ConfigChanged);
            }
            Cmd::PortSecurity
            | Cmd::NoPortSecurity
            | Cmd::PortSecurityMaximum
            | Cmd::NoPortSecurityMaximum
            | Cmd::PortSecurityViolationShutdown
            | Cmd::PortSecurityViolationRestrict
            | Cmd::PortSecurityViolationProtect
            | Cmd::NoPortSecurityViolation
            | Cmd::PortSecurityMac
            | Cmd::NoPortSecurityMac
            | Cmd::PortSecurityMacSticky
            | Cmd::NoPortSecurityMacSticky => {
                let CliMode::InterfaceConfig(port) = self.shell.mode else { return true };
                if self.configure_port_security(port, cmd, args, actions) {
                    actions.push(Action::ConfigChanged);
                }
            }
            _ => return false,
        }
        true
    }

    /// Returns true when the configuration changed.
    fn configure_port_security(&mut self, port: usize, cmd: Cmd, args: &[Arg], actions: &mut Vec<Action>) -> bool {
        let name = self.interfaces[port].name.clone();
        let reject = |actions: &mut Vec<Action>, why: &str| {
            actions.push(Action::Console(format!("Command rejected: {name} {why}\n")));
            false
        };
        match cmd {
            Cmd::PortSecurity => {
                if self.switchports[port].mode == PortMode::Trunk {
                    return reject(actions, "is a trunk port.");
                }
                if self.switchports[port].channel.is_some() {
                    return reject(actions, "is a member of an EtherChannel.");
                }
                self.switchports[port].security.enabled = true;
            }
            Cmd::NoPortSecurity => {
                self.switchports[port].security.enabled = false;
                self.rt.security.dynamic.remove(&port);
            }
            Cmd::PortSecurityMaximum => {
                let max = num_arg(args, 0) as u16;
                let sec = &self.switchports[port].security;
                if sec.static_macs.len() + sec.sticky_macs.len() > max as usize {
                    return reject(actions, "has more configured or sticky secure addresses than that maximum.");
                }
                let keep = max as usize - sec.static_macs.len() - sec.sticky_macs.len();
                self.switchports[port].security.maximum = max;
                if let Some(dynamic) = self.rt.security.dynamic.get_mut(&port) {
                    dynamic.truncate(keep);
                }
            }
            Cmd::NoPortSecurityMaximum => self.switchports[port].security.maximum = 1,
            Cmd::PortSecurityViolationShutdown => self.switchports[port].security.violation = Violation::Shutdown,
            Cmd::PortSecurityViolationRestrict => self.switchports[port].security.violation = Violation::Restrict,
            Cmd::PortSecurityViolationProtect => self.switchports[port].security.violation = Violation::Protect,
            Cmd::NoPortSecurityViolation => self.switchports[port].security.violation = Violation::Shutdown,
            Cmd::PortSecurityMac => {
                let Some(mac) = MacAddr::parse(&word_arg(args, 0)) else {
                    actions.push(Action::Console("% Invalid MAC address (use the form 0001.6364.1c7d)\n".into()));
                    return false;
                };
                if mac.is_multicast() {
                    actions.push(Action::Console("% A multicast address cannot be a secure address\n".into()));
                    return false;
                }
                // A learned copy of the same address becomes the configured one.
                if let Some(dynamic) = self.rt.security.dynamic.get_mut(&port) {
                    dynamic.retain(|m| *m != mac);
                }
                let sec = &mut self.switchports[port].security;
                sec.sticky_macs.retain(|m| *m != mac);
                if sec.static_macs.contains(&mac) {
                    return false;
                }
                if sec.static_macs.len() + sec.sticky_macs.len() >= sec.maximum as usize {
                    return reject(actions, "has reached the maximum number of secure addresses; raise it with \"switchport port-security maximum\".");
                }
                self.switchports[port].security.static_macs.push(mac);
            }
            Cmd::NoPortSecurityMac => {
                let Some(mac) = MacAddr::parse(&word_arg(args, 0)) else {
                    actions.push(Action::Console("% Invalid MAC address (use the form 0001.6364.1c7d)\n".into()));
                    return false;
                };
                let sec = &mut self.switchports[port].security;
                sec.static_macs.retain(|m| *m != mac);
                sec.sticky_macs.retain(|m| *m != mac);
            }
            Cmd::PortSecurityMacSticky => {
                // Addresses learned so far become sticky.
                let learned = self.rt.security.dynamic.remove(&port).unwrap_or_default();
                let sec = &mut self.switchports[port].security;
                sec.sticky = true;
                sec.sticky_macs.extend(learned);
            }
            Cmd::NoPortSecurityMacSticky => {
                // Sticky addresses turn back into dynamic ones.
                let sec = &mut self.switchports[port].security;
                sec.sticky = false;
                let stuck = std::mem::take(&mut sec.sticky_macs);
                self.rt.security.dynamic.entry(port).or_default().extend(stuck);
            }
            _ => return false,
        }
        true
    }
}
