//! IOS-style command line, shared by routers and switches.
//!
//! * [`parser`] holds the command grammar of every platform and mode and
//!   matches input against it (abbreviations, `?` help, Tab completion,
//!   error carets).
//! * `commands` runs the commands every IOS device has (modes, hostname,
//!   interface shutdown/description, saving the config, ...).
//! * `show` renders the common `show ...` outputs.
//! * `router` and `switch` add the commands only that platform has.
//!
//! A device type opts in by implementing [`IosDevice`].

mod asa;
mod commands;
mod mgmt;
pub mod parser;
mod portsec;
mod router;
mod security;
mod show;
mod switch;

pub use commands::{console_complete, console_input, prompt};

/// What `show running-config` prints on this device (used for grading).
pub fn running_config_text<D: IosDevice>(dev: &D) -> String {
    dev.own_running_config().unwrap_or_else(|| show::running_config(dev))
}

use crate::device::Action;
use crate::interface::Interface;
use parser::{Arg, Cmd};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CliMode {
    #[default]
    UserExec,
    PrivExec,
    GlobalConfig,
    InterfaceConfig(usize),
    /// `vlan 10` on a switch.
    VlanConfig(u16),
    /// `ip dhcp pool NAME` on a router (index into the pools).
    DhcpConfig(usize),
    /// `interface vlan 10` on a layer 3 switch (an SVI).
    SviConfig(u16),
    /// `interface port-channel 1` on a switch.
    PortChannelConfig(u16),
    /// `interface range fa0/1 - 4`: the ports are in [`IosShell::range`].
    InterfaceRange,
    /// `router ospf N`.
    RouterOspf,
    /// `router rip`.
    RouterRip,
    /// `ip access-list standard|extended NAME`: index into the router's
    /// named lists, and whether the list is extended.
    AclConfig(usize, bool),
    /// `crypto isakmp policy N` (priority).
    IsakmpPolicy(u16),
    /// `crypto ipsec transform-set NAME` (index into the sets).
    TransformSet(usize),
    /// `crypto map NAME SEQ` (index into the entries).
    CryptoMap(usize),
    /// `crypto ipsec profile NAME`.
    IpsecProfile(usize),
    /// `zone security NAME`.
    ZoneConfig(usize),
    /// `class-map type inspect NAME`.
    ClassMapConfig(usize),
    /// `policy-map type inspect NAME`.
    PolicyMapConfig(usize),
    /// `class type inspect NAME` inside a policy map: (policy map, class
    /// index; `usize::MAX` = class-default).
    PolicyClassConfig(usize, usize),
    /// `zone-pair security NAME ...`.
    ZonePairConfig(usize),
    /// `line console 0` (false) or `line vty 0 4` (true).
    LineConfig(bool),
    /// Firewall: `object network NAME` (index into the objects).
    NetworkObject(usize),
    /// Firewall: `policy-map global_policy`.
    AsaPolicyMap,
    /// Firewall: `class inspection_default` inside the policy map.
    AsaPolicyClass,
}

/// Which command set a device understands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Router,
    Switch,
    L3Switch,
    /// The firewall appliance (its own command syntax).
    Asa,
}

/// The parts of an IOS device the command line itself owns. Saved inline
/// with the device (`hostname`, `startup_config`, `history` fields).
#[derive(Debug, Serialize, Deserialize)]
pub struct IosShell {
    pub hostname: String,
    /// Saved with `write memory` / `copy running-config startup-config`.
    #[serde(default)]
    pub startup_config: Option<String>,
    /// Lines typed at the console, oldest first, at most `HISTORY_LIMIT`.
    #[serde(default)]
    pub history: VecDeque<String>,
    #[serde(skip)]
    pub mode: CliMode,
    /// Ports selected with `interface range`.
    #[serde(skip)]
    pub range: Vec<usize>,
    /// Passwords, users, lines, SNMP and logging (see `mgmt.rs`).
    #[serde(default, skip_serializing_if = "crate::mgmt::MgmtConfig::is_default")]
    pub mgmt: crate::mgmt::MgmtConfig,
    /// Login / password prompt state and where the input comes from (the
    /// console, or a VTY session swapped in). `mode` and `range` above
    /// are the current session's; `cli.mode` and `cli.range` are unused.
    #[serde(skip)]
    pub cli: crate::mgmt::CliState,
    /// VTY sessions, log buffer, counters.
    #[serde(skip)]
    pub mgmt_rt: crate::mgmt::MgmtRuntime,
}

impl IosShell {
    pub fn new(hostname: &str) -> Self {
        IosShell {
            hostname: hostname.to_string(),
            startup_config: None,
            history: VecDeque::new(),
            mode: CliMode::UserExec,
            range: Vec::new(),
            mgmt: Default::default(),
            cli: Default::default(),
            mgmt_rt: Default::default(),
        }
    }

    /// Exchanges the current session's state with `other` (used to run a
    /// VTY session's line and to put the console back afterwards).
    pub fn swap_cli(&mut self, other: &mut crate::mgmt::CliState) {
        std::mem::swap(&mut self.mode, &mut other.mode);
        std::mem::swap(&mut self.range, &mut other.range);
        std::mem::swap(&mut self.cli.pending, &mut other.pending);
        std::mem::swap(&mut self.cli.origin, &mut other.origin);
        std::mem::swap(&mut self.cli.close, &mut other.close);
    }
}

/// Implemented by every device with an IOS command line.
pub trait IosDevice {
    /// Which command set the device understands.
    fn platform(&self) -> Platform;
    /// Hostname restored by `no hostname`.
    const DEFAULT_HOSTNAME: &'static str;

    fn shell(&self) -> &IosShell;
    fn shell_mut(&mut self) -> &mut IosShell;
    fn ports(&self) -> &[Interface];
    fn ports_mut(&mut self) -> &mut [Interface];

    /// True while a command (ping) is running; input is ignored meanwhile.
    fn is_busy(&self) -> bool {
        false
    }

    /// Runs a command only this platform has.
    fn run_own(&mut self, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>);

    /// Lines of `show running-config` inside an `interface` block.
    fn config_iface_lines(&self, port: usize, out: &mut String);

    /// Lines of `show running-config` after the interfaces.
    fn config_global_lines(&self, out: &mut String);

    /// Interface blocks that are not ports (`Port-channel1`, `Vlan10`).
    fn config_extra_interfaces(&self, _out: &mut String) {}

    fn show_version(&self) -> String;

    /// A platform with its own `show running-config` format (the firewall).
    fn own_running_config(&self) -> Option<String> {
        None
    }

    /// Simulated clock (UTC ms) for log timestamps; `None` without one.
    fn clock_ms(&self, _now: u64) -> Option<u64> {
        None
    }

    /// A port was shut down or re-enabled.
    fn port_config_changed(&mut self, _port: usize) {}

    /// Sub-modes reached from global configuration
    /// (`config-if`, `config-subif`, `config-vlan`, `dhcp-config`).
    fn is_submode(mode: CliMode) -> bool {
        matches!(
            mode,
            CliMode::InterfaceConfig(_)
                | CliMode::VlanConfig(_)
                | CliMode::DhcpConfig(_)
                | CliMode::SviConfig(_)
                | CliMode::PortChannelConfig(_)
                | CliMode::InterfaceRange
                | CliMode::RouterOspf
                | CliMode::RouterRip
                | CliMode::AclConfig(..)
                | CliMode::IsakmpPolicy(_)
                | CliMode::TransformSet(_)
                | CliMode::CryptoMap(_)
                | CliMode::IpsecProfile(_)
                | CliMode::ZoneConfig(_)
                | CliMode::ClassMapConfig(_)
                | CliMode::PolicyMapConfig(_)
                | CliMode::PolicyClassConfig(..)
                | CliMode::ZonePairConfig(_)
                | CliMode::LineConfig(_)
                | CliMode::NetworkObject(_)
                | CliMode::AsaPolicyMap
                | CliMode::AsaPolicyClass
        )
    }
}
