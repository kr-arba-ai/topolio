//! Syslog (UDP 514): devices send their log messages to a collector.
//!
//! * Every message a router, switch or firewall logs (`%LINK-3-UPDOWN`,
//!   `%OSPF-5-ADJCHG`, `%SYS-5-CONFIG_I`, ...) goes into its log buffer
//!   (`show logging`), is printed on the console while `logging console`
//!   is on, and is sent to each `logging host` when its severity is at
//!   or below `logging trap` (informational by default).
//! * The severity is the digit in the message name: `%LINK-3-UPDOWN` is 3
//!   (errors). The facility is local7, as on IOS.
//! * Timestamps use the device's clock, so with `ntp server` the times are
//!   the real date and time; without, they count from boot and start with
//!   `*` (not authoritative).
//! * A server with the Syslog service on keeps the last messages it
//!   received; the Services tab lists them.

use crate::device::{Action, Node};
use crate::events::Layer;
use crate::mgmt::SEVERITIES;
use crate::packet::*;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Messages kept in a device's log buffer.
const BUFFER_LIMIT: usize = 100;
/// Messages kept by a syslog server.
pub const SERVER_LIMIT: usize = 200;
/// local7.
pub const FACILITY_LOCAL7: u8 = 23;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyslogMessage {
    pub facility: u8,
    pub severity: u8,
    /// `000042: *Mar  1 00:01:23.456: %SYS-5-CONFIG_I: ...`
    pub text: String,
}

impl SyslogMessage {
    pub fn priority(&self) -> u16 {
        self.facility as u16 * 8 + self.severity as u16
    }

    pub fn len(&self) -> u64 {
        self.text.len() as u64 + 6
    }

    pub fn summary(&self) -> String {
        let short: String = self.text.chars().take(80).collect();
        format!("LOCAL7.{}: {short}", SEVERITIES[self.severity as usize % 8].to_ascii_uppercase())
    }

    pub fn layer(&self) -> Layer {
        Layer::new("Syslog message")
            .field("Priority", format!("<{}>", self.priority()))
            .field("Facility", format!("LOCAL7 - reserved for local use ({})", self.facility))
            .field("Severity", format!("{} ({})", SEVERITIES[self.severity as usize % 8], self.severity))
            .field("Message", &self.text)
    }
}

/// `%LINK-3-UPDOWN: ...` → Some(3). `% Invalid input` → None.
pub fn severity_of(line: &str) -> Option<u8> {
    let rest = line.strip_prefix('%')?;
    let (name, _) = rest.split_once(':')?;
    let mut parts = name.split('-');
    let facility = parts.next()?;
    let severity = parts.next()?;
    let mnemonic = parts.next()?;
    let word = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !word(facility) || !word(mnemonic) || severity.len() != 1 {
        return None;
    }
    severity.parse().ok().filter(|s| *s <= 7)
}

/// The log messages among console text, one per line.
pub fn log_lines(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| severity_of(l).is_some()).map(str::to_string).collect()
}

/// Console text without its log message lines (`no logging console`).
pub fn without_log_lines(text: &str) -> String {
    let kept: Vec<&str> = text.split('\n').filter(|l| severity_of(l.trim()).is_none()).collect();
    let joined = kept.join("\n");
    // Log messages are framed by blank lines; drop what is left of them.
    let mut out = String::new();
    let mut blank_run = 0;
    for line in joined.split_inclusive('\n') {
        if line.trim().is_empty() {
            blank_run += 1;
            if blank_run > 1 {
                continue;
            }
        } else {
            blank_run = 0;
        }
        out.push_str(line);
    }
    if out.trim().is_empty() {
        String::new()
    } else {
        out
    }
}

impl Node {
    /// Log messages show on the console (`logging console`; the firewall
    /// also needs `logging enable`).
    pub fn logs_to_console(&self) -> bool {
        let Some(shell) = self.ios_shell() else { return false };
        let logging = &shell.mgmt.logging;
        if self.kind() == crate::DeviceKind::Firewall {
            return logging.enabled && logging.console;
        }
        logging.console
    }

    /// The device's clock for log timestamps: (UTC ms with the time zone
    /// applied, synchronized by NTP).
    fn log_clock(&self, now: u64) -> (u64, bool) {
        let Some(engine) = self.engine() else { return (crate::ntp::IOS_EPOCH_MS + now, false) };
        let hours = engine.ntp.timezone.as_ref().map(|(_, h)| *h as u64).unwrap_or(0);
        (engine.clock_ms(now) + hours * 3_600_000, engine.rt.clock.synced)
    }

    /// Records a log message and sends it to the syslog servers.
    pub fn syslog(&mut self, text: &str, now: u64) -> Vec<Action> {
        let text = text.trim();
        let Some(severity) = severity_of(text) else { return Vec::new() };
        let (clock, synced) = self.log_clock(now);
        let firewall = self.kind() == crate::DeviceKind::Firewall;
        let Some(shell) = self.ios_shell_mut() else { return Vec::new() };
        let logging = shell.mgmt.logging.clone();
        if firewall && !logging.enabled {
            return Vec::new();
        }
        shell.mgmt_rt.log_seq += 1;
        let seq = shell.mgmt_rt.log_seq;
        let line = match (logging.timestamps, firewall) {
            (true, true) => format!("{}: {text}", crate::ntp::format_log_stamp(clock, false)),
            (true, false) => {
                let mark = if synced { "" } else { "*" };
                format!("{seq:06}: {mark}{}: {text}", crate::ntp::format_log_stamp(clock, true))
            }
            (false, true) => text.to_string(),
            (false, false) => format!("{seq:06}: {text}"),
        };
        let buffer = &mut shell.mgmt_rt.log;
        buffer.push_back(line.clone());
        while buffer.len() > BUFFER_LIMIT {
            buffer.pop_front();
        }
        if severity > logging.trap {
            return Vec::new();
        }
        let mut actions = Vec::new();
        for host in logging.hosts {
            let Some(src) = self.source_ip_for(host) else { continue };
            let msg = SyslogMessage { facility: FACILITY_LOCAL7, severity, text: line.clone() };
            let pkt = Ipv4Packet {
                src,
                dst: host,
                ttl: DEFAULT_TTL,
                payload: IpPayload::Udp(UdpDatagram { src_port: SYSLOG_PORT, dst_port: SYSLOG_PORT, data: UdpData::Syslog(msg) }),
            };
            actions.extend(self.engine_send(pkt, now));
        }
        actions
    }
}

// ----- the collector (server Syslog service) ---------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SyslogEntry {
    /// When the server received it (server clock, UTC ms).
    pub time_ms: u64,
    pub host: Ipv4Addr,
    pub severity: u8,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SyslogService {
    pub enabled: bool,
    #[serde(default)]
    pub entries: Vec<SyslogEntry>,
}

impl Default for SyslogService {
    fn default() -> Self {
        SyslogService { enabled: true, entries: Vec::new() }
    }
}

impl SyslogService {
    /// Stores a received message; false when the service is off.
    pub fn receive(&mut self, from: Ipv4Addr, msg: &SyslogMessage, time_ms: u64) -> bool {
        if !self.enabled {
            return false;
        }
        self.entries.push(SyslogEntry { time_ms, host: from, severity: msg.severity, message: msg.text.clone() });
        if self.entries.len() > SERVER_LIMIT {
            let extra = self.entries.len() - SERVER_LIMIT;
            self.entries.drain(..extra);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_comes_from_the_message_name() {
        assert_eq!(severity_of("%LINK-3-UPDOWN: Interface Gi0/0, changed state to up"), Some(3));
        assert_eq!(severity_of("%SYS-5-CONFIG_I: Configured from console by console"), Some(5));
        assert_eq!(severity_of("%FW-6-302013: Built outbound TCP connection"), Some(6));
        assert_eq!(severity_of("% Invalid input detected at '^' marker."), None);
        assert_eq!(severity_of("%Please create RSA keys"), None);
    }

    #[test]
    fn log_lines_are_removed_from_console_text() {
        let text = "\n%LINK-5-CHANGED: Interface Fa0/1, changed state to up\n\n%LINEPROTO-5-UPDOWN: Line protocol on Interface Fa0/1, changed state to up\n";
        assert_eq!(log_lines(text).len(), 2);
        assert_eq!(without_log_lines(text), "");
        assert_eq!(without_log_lines("Building...\n%SYS-5-CONFIG_I: x\n[OK]\n"), "Building...\n[OK]\n");
    }
}
