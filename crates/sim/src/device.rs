//! What every device type has in common.
//!
//! A device never touches the topology directly. Every method returns a
//! list of [`Action`]s ("send this frame out of port 1", "print this text",
//! "wake me up in 2 s") and the topology carries them out. That keeps the
//! device logic testable on its own and lets new device types plug in by
//! adding a [`Node`] variant.

use crate::interface::Interface;
use crate::packet::Frame;
use crate::pc::Pc;
use crate::router::Router;
use crate::switch::Switch;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Commands remembered per device (saved with the topology).
pub const HISTORY_LIMIT: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Router,
    /// Layer 2 switch.
    Switch,
    /// Layer 3 (multilayer) switch.
    L3Switch,
    Pc,
    /// A host with services (DNS, DHCP, HTTP, NTP).
    Server,
    /// Firewall appliance (security levels, stateful inspection, object NAT).
    Firewall,
}

/// What a device asks the topology to do.
#[derive(Debug)]
pub enum Action {
    Send { iface: usize, frame: Frame },
    Console(String),
    /// Wipe the console scroll-back (`cls`).
    ClearConsole,
    Schedule { delay_ms: u64, timer: Timer },
    /// Interface/addressing config changed: link states must be re-evaluated.
    ConfigChanged,
    /// Prompt or busy state of the console changed.
    ConsoleStateChanged,
    /// Something clients show changed (a syslog message arrived): only
    /// send the topology again.
    ViewChanged,
    /// The web browser finished loading a page (or gave up).
    Browser(crate::pc::BrowserPage),
    /// The MIB browser got its answer (or gave up).
    Snmp(crate::pc::SnmpResult),
    /// A frame was dropped on purpose (access list, port security). It
    /// shows up in the packet list as a `DROP` event on `iface`'s cable.
    Dropped { iface: usize, frame: Frame, reason: String },
    /// A log message (`%LINK-3-UPDOWN: ...`): kept in the log buffer,
    /// printed on the console when console logging is on and sent to
    /// syslog servers (`logging host`).
    Log(String),
    /// A management packet (Telnet, SSH, SNMP) reached the device's IP
    /// stack: handled by the device's management plane (`mgmt.rs`).
    Mgmt { iface: usize, pkt: crate::packet::Ipv4Packet },
}

/// A wake-up a device asked for. `generation` lets stale timeouts be ignored.
#[derive(Clone, Copy, Debug)]
pub enum Timer {
    /// Advance the router's running ping.
    PingStep { generation: u64 },
    /// Advance the PC's running ping or tracert.
    PcStep { generation: u64 },
    /// PC: resend a DHCP message that got no answer.
    DhcpRetry { generation: u64 },
    /// Switch: send spanning tree BPDUs (every 2 s).
    StpHello,
    /// Switch: classic STP ports finish listening/learning.
    StpForward,
    /// Switch: send LACP data units and age out silent partners.
    LacpTick,
    /// Router / layer 3 switch: HSRP hello time.
    HsrpTick,
    /// PC: the web browser's current step timed out.
    BrowserStep { generation: u64 },
    /// Router: ask the NTP servers for the time.
    NtpPoll { generation: u64 },
    /// Router / layer 3 switch: OSPF, RIP and NAT timers (every second).
    RoutingTick,
    /// PC: Telnet/SSH connection attempt timed out.
    RemoteStep { generation: u64 },
    /// PC: the MIB browser's request timed out.
    SnmpStep { generation: u64 },
}

/// Result of one line of console input.
pub struct ConsoleOutcome {
    pub actions: Vec<Action>,
    /// After `?` help IOS re-types the line so the user can continue it.
    pub refill: Option<String>,
}

/// Adds a command to a history list, skipping immediate repeats.
pub fn remember(history: &mut VecDeque<String>, line: &str) {
    if line.is_empty() || history.back().map(String::as_str) == Some(line) {
        return;
    }
    history.push_back(line.to_string());
    while history.len() > HISTORY_LIMIT {
        history.pop_front();
    }
}

/// The device-type specific part of a device. Saved as `"router": {...}`,
/// `"switch": {...}` or `"pc": {...}` next to the device's common fields.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Node {
    Router(Router),
    Switch(Switch),
    Pc(Pc),
}

impl Node {
    pub fn kind(&self) -> DeviceKind {
        match self {
            Node::Router(r) if r.is_firewall() => DeviceKind::Firewall,
            Node::Router(_) => DeviceKind::Router,
            Node::Switch(s) if s.is_layer3() => DeviceKind::L3Switch,
            Node::Switch(_) => DeviceKind::Switch,
            Node::Pc(p) if p.is_server() => DeviceKind::Server,
            Node::Pc(_) => DeviceKind::Pc,
        }
    }

    /// Physical ports, the ones cables plug into.
    pub fn ports(&self) -> &[Interface] {
        match self {
            Node::Router(r) => &r.interfaces[..r.physical_count()],
            Node::Switch(s) => &s.interfaces,
            Node::Pc(p) => &p.interfaces,
        }
    }

    pub fn ports_mut(&mut self) -> &mut [Interface] {
        match self {
            Node::Router(r) => {
                let n = r.physical_count();
                &mut r.interfaces[..n]
            }
            Node::Switch(s) => &mut s.interfaces,
            Node::Pc(p) => &mut p.interfaces,
        }
    }

    /// Physical ports followed by subinterfaces (routers).
    pub fn all_interfaces(&self) -> &[Interface] {
        match self {
            Node::Router(r) => &r.interfaces,
            _ => self.ports(),
        }
    }

    /// Called once after loading a saved topology.
    pub fn after_load(&mut self) {
        match self {
            Node::Switch(s) => s.after_load(),
            Node::Pc(p) if p.dhcp && p.addr().is_some() => p.rt.dhcp = crate::pc::DhcpState::Bound,
            _ => {}
        }
    }

    /// Timers a device needs from the start (switch hellos).
    pub fn start_timers(&self) -> Vec<Action> {
        match self {
            Node::Switch(s) => {
                let mut timers = vec![
                    Action::Schedule { delay_ms: 0, timer: Timer::StpHello },
                    Action::Schedule { delay_ms: 500, timer: Timer::LacpTick },
                ];
                if s.is_layer3() {
                    timers.push(Action::Schedule { delay_ms: 1000, timer: Timer::HsrpTick });
                    timers.push(Action::Schedule { delay_ms: 1000, timer: Timer::RoutingTick });
                }
                timers
            }
            Node::Router(_) => vec![
                Action::Schedule { delay_ms: 1000, timer: Timer::HsrpTick },
                Action::Schedule { delay_ms: 1000, timer: Timer::RoutingTick },
                Action::Schedule { delay_ms: crate::ntp::FIRST_POLL_MS, timer: Timer::NtpPoll { generation: 0 } },
            ],
            Node::Pc(_) => Vec::new(),
        }
    }

    /// Called after the topology re-derived which ports are up.
    pub fn links_updated(&mut self, now: u64) -> Vec<Action> {
        match self {
            Node::Router(r) => {
                r.rt.now_ms = now;
                r.refresh_subinterfaces();
                let mut actions = Vec::new();
                r.refresh_tunnels(&mut actions);
                actions.extend(r.routing_check(now));
                r.finish_actions(actions)
            }
            Node::Switch(s) => {
                let mut actions = s.refresh_svis();
                actions.extend(s.routing_check(now));
                actions
            }
            Node::Pc(p) => p.links_updated(),
        }
    }

    /// `show running-config` of routers, switches and firewalls; PCs have none.
    pub fn running_config(&self) -> Option<String> {
        match self {
            Node::Router(r) => Some(crate::cli::running_config_text(r)),
            Node::Switch(s) => Some(crate::cli::running_config_text(s)),
            Node::Pc(_) => None,
        }
    }

    /// Configured hostname; PCs have none and show their canvas name.
    pub fn hostname(&self) -> Option<&str> {
        match self {
            Node::Router(r) => Some(&r.shell.hostname),
            Node::Switch(s) => Some(&s.shell.hostname),
            Node::Pc(_) => None,
        }
    }

    pub fn prompt(&self) -> String {
        match self {
            Node::Router(r) => crate::cli::prompt(r),
            Node::Switch(s) => crate::cli::prompt(s),
            Node::Pc(p) => p.prompt(),
        }
    }

    /// True while a ping/tracert runs; the console ignores input meanwhile.
    pub fn is_busy(&self) -> bool {
        match self {
            Node::Router(r) => r.rt.ping.is_some(),
            Node::Switch(s) => s.is_busy(),
            Node::Pc(p) => p.is_busy(),
        }
    }

    /// The console prompt asks for a password (input is not shown).
    pub fn console_hidden(&self) -> bool {
        match self {
            Node::Pc(p) => p.console_hidden(),
            _ => self.ios_shell().is_some_and(|s| s.cli.pending.hidden()),
        }
    }

    pub fn history(&self) -> &VecDeque<String> {
        match self {
            Node::Router(r) => &r.shell.history,
            Node::Switch(s) => &s.shell.history,
            Node::Pc(p) => &p.history,
        }
    }

    pub fn console_input(&mut self, line: &str, now: u64) -> ConsoleOutcome {
        match self {
            Node::Router(r) => {
                r.rt.now_ms = now;
                let mut outcome = crate::cli::console_input(r, line, now);
                outcome.actions = r.finish_actions(outcome.actions);
                outcome.actions = self.process_mgmt(outcome.actions, now);
                outcome
            }
            Node::Switch(s) => {
                let mut outcome = crate::cli::console_input(s, line, now);
                outcome.actions = self.process_mgmt(outcome.actions, now);
                outcome
            }
            Node::Pc(p) => p.console_input(line, now),
        }
    }

    /// Tab completion; `None` when nothing unique matches.
    pub fn console_complete(&self, line: &str) -> Option<String> {
        match self {
            Node::Router(r) => crate::cli::console_complete(r, line),
            Node::Switch(s) => crate::cli::console_complete(s, line),
            Node::Pc(_) => None,
        }
    }

    /// Ctrl+C: stops a running ping or tracert.
    pub fn interrupt(&mut self) -> Vec<Action> {
        match self {
            Node::Router(r) => {
                let actions = r.abort_ping();
                let actions = r.finish_actions(actions);
                self.process_mgmt(actions, 0)
            }
            Node::Switch(s) => {
                let actions = s.interrupt(0);
                self.process_mgmt(actions, 0)
            }
            Node::Pc(p) => p.interrupt(),
        }
    }

    pub fn receive(&mut self, port: usize, frame: Frame, now: u64) -> Vec<Action> {
        let actions = match self {
            Node::Router(r) => {
                r.rt.now_ms = now;
                let actions = r.receive(port, frame, now);
                r.finish_actions(actions)
            }
            Node::Switch(s) => s.receive(port, frame, now),
            Node::Pc(p) => return p.receive(port, frame, now),
        };
        self.process_mgmt(actions, now)
    }

    pub fn on_timer(&mut self, timer: Timer, now: u64) -> Vec<Action> {
        let mut actions = match self {
            Node::Router(r) => {
                r.rt.now_ms = now;
                let actions = r.on_timer(timer, now);
                r.finish_actions(actions)
            }
            Node::Switch(s) => s.on_timer(timer, now),
            Node::Pc(p) => return p.on_timer(timer, now),
        };
        // VTY exec timeouts, checked on a timer every device already has.
        let tick = match self {
            Node::Router(_) => matches!(timer, Timer::RoutingTick),
            _ => matches!(timer, Timer::LacpTick),
        };
        if tick {
            actions.extend(self.mgmt_tick(now));
        }
        self.process_mgmt(actions, now)
    }

    /// Called when a port loses its link: drop what was learned through it.
    pub fn port_went_down(&mut self, port: usize) {
        match self {
            Node::Router(r) => r.forget_arp_on(port),
            Node::Switch(s) => s.port_down(port),
            Node::Pc(p) => p.forget_neighbors(),
        }
    }

    /// IOS devices print `%LINK-5-CHANGED` messages; PCs stay quiet.
    pub fn announces_link_changes(&self) -> bool {
        !matches!(self, Node::Pc(_))
    }

    pub fn boot_banner(&self) -> String {
        match self {
            Node::Router(r) if r.is_firewall() => crate::asa::boot_banner(),
            Node::Router(_) => crate::router::boot_banner(),
            Node::Switch(s) => crate::switch::boot_banner(s.is_layer3()),
            Node::Pc(p) => crate::pc::boot_banner(p.is_server()),
        }
    }
}
