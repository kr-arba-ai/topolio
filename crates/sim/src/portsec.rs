//! Port security on switch access ports.
//!
//! * `switchport port-security` turns it on; the port then accepts frames
//!   only from its secure MAC addresses, at most `maximum` of them
//!   (default 1).
//! * Secure addresses are *static* (`mac-address 0001.6364.1c7d`),
//!   *sticky* (learned and saved in the configuration) or *dynamic*
//!   (learned, forgotten when the port goes down or the switch restarts).
//!   A port learns until it holds `maximum` addresses.
//! * A frame from any other address is a violation:
//!   `shutdown` (default) puts the port in the err-disabled state, which
//!   shows as down on both ends; `restrict` drops the frame, logs it and
//!   counts it; `protect` drops it silently. Err-disabled ports come back
//!   with `shutdown` and `no shutdown`.
//! * Violations show up as `DROP` events in the packet list.
//!
//! Only access ports can be secured. Aging is not simulated.
//! The commands are in `cli::portsec`.

use crate::addr::MacAddr;
use crate::device::Action;
use crate::packet::Frame;
use crate::switch::{PortMode, Switch};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Violation {
    #[default]
    Shutdown,
    Restrict,
    Protect,
}

impl Violation {
    pub fn keyword(self) -> &'static str {
        match self {
            Violation::Shutdown => "shutdown",
            Violation::Restrict => "restrict",
            Violation::Protect => "protect",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Violation::Shutdown => "Shutdown",
            Violation::Restrict => "Restrict",
            Violation::Protect => "Protect",
        }
    }
}

fn one() -> u16 {
    1
}

/// The `switchport port-security ...` settings of a port (saved).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSecurity {
    pub enabled: bool,
    /// `maximum`: how many secure addresses the port may hold.
    #[serde(default = "one")]
    pub maximum: u16,
    #[serde(default)]
    pub violation: Violation,
    /// `mac-address <mac>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_macs: Vec<MacAddr>,
    /// `mac-address sticky`: learned addresses are kept in `sticky_macs`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sticky: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sticky_macs: Vec<MacAddr>,
}

impl Default for PortSecurity {
    fn default() -> Self {
        PortSecurity {
            enabled: false,
            maximum: 1,
            violation: Violation::Shutdown,
            static_macs: Vec::new(),
            sticky: false,
            sticky_macs: Vec::new(),
        }
    }
}

impl PortSecurity {
    pub fn is_default(&self) -> bool {
        *self == PortSecurity::default()
    }

    /// Lines of the port's block in `show running-config`.
    pub fn config_lines(&self, out: &mut String) {
        if self.is_default() {
            return;
        }
        if self.maximum != 1 {
            let _ = writeln!(out, " switchport port-security maximum {}", self.maximum);
        }
        if self.violation != Violation::Shutdown {
            let _ = writeln!(out, " switchport port-security violation {}", self.violation.keyword());
        }
        for mac in &self.static_macs {
            let _ = writeln!(out, " switchport port-security mac-address {mac}");
        }
        if self.sticky {
            out.push_str(" switchport port-security mac-address sticky\n");
        }
        for mac in &self.sticky_macs {
            let _ = writeln!(out, " switchport port-security mac-address sticky {mac}");
        }
        if self.enabled {
            out.push_str(" switchport port-security\n");
        }
    }
}

/// How a secure address got there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureKind {
    Configured,
    Sticky,
    Dynamic,
}

impl SecureKind {
    fn label(self) -> &'static str {
        match self {
            SecureKind::Configured => "SecureConfigured",
            SecureKind::Sticky => "SecureSticky",
            SecureKind::Dynamic => "SecureDynamic",
        }
    }
}

/// State that only exists while the simulation runs.
#[derive(Debug, Default)]
pub struct PortSecurityRuntime {
    /// Addresses learned without `sticky`, per port.
    pub dynamic: std::collections::BTreeMap<usize, Vec<MacAddr>>,
    pub violations: std::collections::BTreeMap<usize, u64>,
    /// (source address, VLAN) of the last violation per port.
    pub last: std::collections::BTreeMap<usize, (MacAddr, u16)>,
}

/// What the switch does with a frame after the port security check.
pub struct SecureOutcome {
    /// Drop the frame instead of switching it.
    pub drop: bool,
    pub actions: Vec<Action>,
}

impl Switch {
    /// Secure addresses of a port with how they were learned.
    pub fn secure_addresses(&self, port: usize) -> Vec<(MacAddr, SecureKind)> {
        let sec = &self.switchports[port].security;
        let mut all: Vec<(MacAddr, SecureKind)> = sec.static_macs.iter().map(|m| (*m, SecureKind::Configured)).collect();
        all.extend(sec.sticky_macs.iter().map(|m| (*m, SecureKind::Sticky)));
        all.extend(self.rt.security.dynamic.get(&port).into_iter().flatten().map(|m| (*m, SecureKind::Dynamic)));
        all
    }

    /// Is port security active on this port?
    pub fn is_secured(&self, port: usize) -> bool {
        self.switchports[port].security.enabled && self.switchports[port].mode == PortMode::Access
    }

    /// Checks the source address of a frame arriving on `port`. Learns it
    /// while the port has room, otherwise it is a violation.
    pub fn check_port_security(&mut self, port: usize, frame: &Frame, vlan: u16) -> SecureOutcome {
        let mut outcome = SecureOutcome { drop: false, actions: Vec::new() };
        let src = frame.src;
        if !self.is_secured(port) || src.is_multicast() {
            return outcome;
        }
        let known = self.secure_addresses(port);
        if known.iter().any(|(m, _)| *m == src) {
            return outcome;
        }
        let sec = &mut self.switchports[port].security;
        if known.len() < sec.maximum as usize {
            if sec.sticky {
                sec.sticky_macs.push(src);
                // The configuration changed: the workspace is saved again.
                outcome.actions.push(Action::ConfigChanged);
            } else {
                self.rt.security.dynamic.entry(port).or_default().push(src);
            }
            return outcome;
        }

        // Violation.
        let mode = sec.violation;
        let name = self.interfaces[port].name.clone();
        let short = self.interfaces[port].table_name();
        outcome.drop = true;
        self.rt.security.last.insert(port, (src, vlan));
        if mode != Violation::Protect {
            *self.rt.security.violations.entry(port).or_default() += 1;
        }
        outcome.actions.push(Action::Dropped {
            iface: port,
            frame: frame.clone(),
            reason: format!("Port security violation on {short} ({}): {src} is not a secure address", mode.keyword()),
        });
        match mode {
            Violation::Protect => {}
            Violation::Restrict => outcome.actions.push(Action::Console(format!(
                "\n%PORT_SECURITY-4-PSECURE_VIOLATION: Security violation occurred, caused by MAC address {src} on port {name}.\n"
            ))),
            Violation::Shutdown => {
                self.interfaces[port].err_disabled = true;
                outcome.actions.push(Action::Console(format!(
                    "\n%PM-4-ERR_DISABLE: psecure-violation error detected on {short}, putting {short} in err-disable state\n\
                     \n%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address {src} on port {name}.\n"
                )));
                outcome.actions.push(Action::ConfigChanged);
            }
        }
        outcome
    }

    /// `shutdown`: the err-disabled state ends once the port is bounced.
    pub fn clear_err_disabled_if_shut(&mut self, port: usize) {
        if !self.interfaces[port].admin_up {
            self.interfaces[port].err_disabled = false;
        }
    }

    // ----- show ----------------------------------------------------------

    /// `Secure-up`, `Secure-down` or `Secure-shutdown`.
    fn secure_status(&self, port: usize) -> &'static str {
        let ifc = &self.interfaces[port];
        if ifc.err_disabled {
            "Secure-shutdown"
        } else if ifc.oper_up {
            "Secure-up"
        } else {
            "Secure-down"
        }
    }

    fn secured_ports(&self) -> Vec<usize> {
        (0..self.interfaces.len()).filter(|&p| self.switchports[p].security.enabled).collect()
    }

    /// `show port-security`.
    pub fn show_port_security(&self) -> String {
        let mut out = String::from(
            "Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action\n\
             \x20               (Count)       (Count)          (Count)\n\
             --------------------------------------------------------------------\n",
        );
        let mut total = 0;
        for port in self.secured_ports() {
            let sec = &self.switchports[port].security;
            let current = self.secure_addresses(port).len();
            total += current.saturating_sub(1);
            let violations = self.rt.security.violations.get(&port).copied().unwrap_or(0);
            let _ = writeln!(
                out,
                "{:>11}  {:>14}  {:>11}  {:>17}  {:>15}",
                self.interfaces[port].table_name(),
                sec.maximum,
                current,
                violations,
                sec.violation.title()
            );
        }
        out.push_str("----------------------------------------------------------------------\n");
        let _ = writeln!(out, "Total Addresses in System (excluding one mac per port)     : {total}");
        out.push_str("Max Addresses limit in System (excluding one mac per port) : 4096\n");
        out
    }

    /// `show port-security interface <port>`.
    pub fn show_port_security_interface(&self, port: usize) -> String {
        let sec = &self.switchports[port].security;
        let addresses = self.secure_addresses(port);
        let count = |kind| addresses.iter().filter(|(_, k)| *k == kind).count();
        let enabled = if sec.enabled { "Enabled" } else { "Disabled" };
        let status = if sec.enabled { self.secure_status(port) } else { "Secure-down" };
        let last = match self.rt.security.last.get(&port) {
            Some((mac, vlan)) => format!("{}:{vlan}", mac.to_string().to_uppercase()),
            None => "0000.0000.0000:0".to_string(),
        };
        let mut out = String::new();
        let _ = writeln!(out, "Port Security              : {enabled}");
        let _ = writeln!(out, "Port Status                : {status}");
        let _ = writeln!(out, "Violation Mode             : {}", sec.violation.title());
        out.push_str("Aging Time                 : 0 mins\nAging Type                 : Absolute\nSecureStatic Address Aging : Disabled\n");
        let _ = writeln!(out, "Maximum MAC Addresses      : {}", sec.maximum);
        let _ = writeln!(out, "Total MAC Addresses        : {}", addresses.len());
        let _ = writeln!(out, "Configured MAC Addresses   : {}", count(SecureKind::Configured));
        let _ = writeln!(out, "Sticky MAC Addresses       : {}", count(SecureKind::Sticky));
        let _ = writeln!(out, "Last Source Address:Vlan   : {last}");
        let _ = writeln!(out, "Security Violation Count   : {}", self.rt.security.violations.get(&port).copied().unwrap_or(0));
        out
    }

    /// `show port-security address`.
    pub fn show_port_security_address(&self) -> String {
        let mut out = String::from(
            "          Secure Mac Address Table\n\
             -----------------------------------------------------------------------------\n\
             Vlan    Mac Address       Type                          Ports   Remaining Age\n\
             \x20                                                                  (mins)\n\
             ----    -----------       ----                          -----   -------------\n",
        );
        let mut total = 0usize;
        for port in self.secured_ports() {
            let vlan = self.switchports[port].access_vlan;
            for (mac, kind) in self.secure_addresses(port) {
                total += 1;
                let _ = writeln!(
                    out,
                    "{vlan:>4}    {:<16}  {:<28}  {:<6}  {:>10}",
                    mac.to_string().to_uppercase(),
                    kind.label(),
                    self.interfaces[port].table_name(),
                    "-"
                );
            }
        }
        out.push_str("-----------------------------------------------------------------------------\n");
        let _ = writeln!(out, "Total Addresses in System (excluding one mac per port)     : {}", total.saturating_sub(self.secured_ports().len()));
        out.push_str("Max Addresses limit in System (excluding one mac per port) : 4096\n");
        out
    }

    /// `show interfaces status`.
    pub fn show_interfaces_status(&self) -> String {
        let mut out = String::from("Port      Name               Status       Vlan       Duplex  Speed Type\n");
        for (i, ifc) in self.interfaces.iter().enumerate() {
            let status = if !ifc.admin_up {
                "disabled"
            } else if ifc.err_disabled {
                "err-disabled"
            } else if ifc.oper_up {
                "connected"
            } else {
                "notconnect"
            };
            let sp = &self.switchports[i];
            let vlan = if sp.routed {
                "routed".to_string()
            } else if sp.mode == PortMode::Trunk {
                "trunk".to_string()
            } else {
                sp.access_vlan.to_string()
            };
            let (speed, kind) = if ifc.is_gigabit() { ("a-1000", "10/100/1000BaseTX") } else { ("a-100", "10/100BaseTX") };
            let name: String = ifc.description.clone().unwrap_or_default().chars().take(18).collect();
            let _ = writeln!(out, "{:<9} {name:<18} {status:<12} {vlan:<10} a-full  {speed:<5} {kind}", ifc.table_name());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_settings_round_trip() {
        let mut sec = PortSecurity { enabled: true, maximum: 2, violation: Violation::Restrict, sticky: true, ..Default::default() };
        sec.static_macs.push(MacAddr::from_counter(7));
        sec.sticky_macs.push(MacAddr::from_counter(8));
        let back: PortSecurity = serde_json::from_str(&serde_json::to_string(&sec).unwrap()).unwrap();
        assert_eq!(back, sec);
        // Defaults fill in what was not saved.
        let minimal: PortSecurity = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert_eq!((minimal.maximum, minimal.violation), (1, Violation::Shutdown));
    }
}
