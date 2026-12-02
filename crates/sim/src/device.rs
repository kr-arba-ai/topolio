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
    Switch,
    Pc,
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
}

/// A wake-up a device asked for. `generation` lets stale timeouts be ignored.
#[derive(Clone, Copy, Debug)]
pub enum Timer {
    /// Advance the router's running ping.
    PingStep { generation: u64 },
    /// Advance the PC's running ping or tracert.
    PcStep { generation: u64 },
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
            Node::Router(_) => DeviceKind::Router,
            Node::Switch(_) => DeviceKind::Switch,
            Node::Pc(_) => DeviceKind::Pc,
        }
    }

    pub fn ports(&self) -> &[Interface] {
        match self {
            Node::Router(r) => &r.interfaces,
            Node::Switch(s) => &s.interfaces,
            Node::Pc(p) => &p.interfaces,
        }
    }

    pub fn ports_mut(&mut self) -> &mut [Interface] {
        match self {
            Node::Router(r) => &mut r.interfaces,
            Node::Switch(s) => &mut s.interfaces,
            Node::Pc(p) => &mut p.interfaces,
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
            Node::Switch(_) => false,
            Node::Pc(p) => p.rt.job.is_some(),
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
            Node::Router(r) => crate::cli::console_input(r, line, now),
            Node::Switch(s) => crate::cli::console_input(s, line, now),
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
            Node::Router(r) => r.abort_ping(),
            Node::Switch(_) => Vec::new(),
            Node::Pc(p) => p.interrupt(),
        }
    }

    pub fn receive(&mut self, port: usize, frame: Frame, now: u64) -> Vec<Action> {
        match self {
            Node::Router(r) => r.receive(port, frame, now),
            Node::Switch(s) => s.receive(port, frame, now),
            Node::Pc(p) => p.receive(port, frame, now),
        }
    }

    pub fn on_timer(&mut self, timer: Timer, now: u64) -> Vec<Action> {
        match self {
            Node::Router(r) => r.on_timer(timer, now),
            Node::Switch(_) => Vec::new(),
            Node::Pc(p) => p.on_timer(timer, now),
        }
    }

    /// Called when a port loses its link: drop what was learned through it.
    pub fn port_went_down(&mut self, port: usize) {
        match self {
            Node::Router(r) => r.forget_arp_on(port),
            Node::Switch(s) => s.forget_port(port),
            Node::Pc(p) => p.forget_neighbors(),
        }
    }

    /// IOS devices print `%LINK-5-CHANGED` messages; PCs stay quiet.
    pub fn announces_link_changes(&self) -> bool {
        !matches!(self, Node::Pc(_))
    }

    pub fn boot_banner(&self) -> String {
        match self {
            Node::Router(_) => crate::router::boot_banner(),
            Node::Switch(_) => crate::switch::boot_banner(),
            Node::Pc(_) => crate::pc::boot_banner(),
        }
    }
}
