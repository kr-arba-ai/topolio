//! The router's software clock and NTP client.
//!
//! ```text
//! ntp server 192.168.1.40
//! clock timezone KST 9
//! ```
//!
//! A router starts with the IOS default time (00:00 UTC, 1 March 1993),
//! which `show clock` marks with `*` as not authoritative. With an
//! `ntp server` it asks for the time every few seconds (UDP 123); the first
//! answer sets its clock and `show ntp status` reports it synchronized.
//! When the server stops answering for three polls, the clock keeps running
//! but is no longer synchronized.

use crate::device::{Action, Timer};
use crate::packet::*;
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::net::Ipv4Addr;

/// First poll after start (or after `ntp server` is typed).
pub const FIRST_POLL_MS: u64 = 1500;
/// Poll interval while not synchronized, and once synchronized. Real NTP
/// starts at 64 s; the simulation is kept short so changes show quickly.
const POLL_UNSYNCED_MS: u64 = 4000;
const POLL_SYNCED_MS: u64 = 16000;
/// Unanswered polls before the clock counts as unsynchronized.
const MISSED_LIMIT: u32 = 3;
const ARP_RETRY_MS: u64 = 1000;
/// 00:00:00 UTC, 1 March 1993: where an IOS clock starts.
pub const IOS_EPOCH_MS: u64 = 730_944_000_000;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NtpConfig {
    #[serde(default)]
    pub servers: Vec<Ipv4Addr>,
    /// `clock timezone NAME HOURS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<(String, u8)>,
}

impl NtpConfig {
    pub fn is_default(&self) -> bool {
        *self == NtpConfig::default()
    }
}

#[derive(Debug, Default)]
pub struct ClockRuntime {
    /// UTC ms = simulated ms + offset. `None` until the first NTP answer.
    pub offset_ms: Option<i64>,
    pub synced: bool,
    /// The server we last synchronized with.
    pub peer: Option<Ipv4Addr>,
    /// Round trip of the last answer (ms).
    pub delay_ms: u64,
    /// When the last answer arrived (simulated ms).
    pub last_answer: Option<u64>,
    /// Polls sent since the last answer.
    pub missed: u32,
    /// Answers in the last 8 polls, as a bit register (`reach`).
    pub reach: u8,
    /// Bumped when the server list changes, so an old poll chain stops.
    pub generation: u64,
    /// Request in flight: (server, sent at simulated ms).
    pub waiting: Vec<(Ipv4Addr, u64)>,
}

/// The host computer's clock in ms since 1970 UTC.
pub fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Router {
    /// The router's clock (UTC ms) at simulated time `now`.
    pub fn clock_ms(&self, now: u64) -> u64 {
        match self.rt.clock.offset_ms {
            Some(offset) => (now as i64 + offset).max(0) as u64,
            None => IOS_EPOCH_MS + now,
        }
    }

    /// `ntp server` / `no ntp server`: restart polling right away.
    pub fn ntp_servers_changed(&mut self, actions: &mut Vec<Action>) {
        let clock = &mut self.rt.clock;
        clock.generation += 1;
        clock.waiting.clear();
        if self.ntp.servers.is_empty() {
            clock.synced = false;
            clock.peer = None;
            clock.reach = 0;
        }
        let generation = clock.generation;
        actions.push(Action::Schedule { delay_ms: 500, timer: Timer::NtpPoll { generation } });
    }

    pub fn ntp_poll(&mut self, generation: u64, now: u64, actions: &mut Vec<Action>) {
        if generation != self.rt.clock.generation || self.ntp.servers.is_empty() {
            return;
        }
        let clock = &mut self.rt.clock;
        if !clock.waiting.is_empty() {
            clock.missed += 1;
            clock.reach <<= 1;
            if clock.missed >= MISSED_LIMIT {
                clock.synced = false;
            }
        }
        clock.waiting.clear();
        let originate_ms = self.clock_ms(now);
        let mut lost_to_arp = false;
        for server in self.ntp.servers.clone() {
            let src = self.resolve_next_hop(server).and_then(|(i, _)| self.interfaces[i].addr).map(|a| a.ip);
            let Some(src) = src else { continue };
            let msg = NtpMessage { mode: NtpMode::Client, stratum: 16, originate_ms, transmit_ms: 0 };
            let pkt = Ipv4Packet {
                src,
                dst: server,
                ttl: DEFAULT_TTL,
                payload: IpPayload::Udp(UdpDatagram { src_port: NTP_PORT, dst_port: NTP_PORT, data: UdpData::Ntp(msg) }),
            };
            if self.send_ip_public(pkt, actions) {
                self.rt.clock.waiting.push((server, now));
            } else {
                lost_to_arp = true;
            }
        }
        // A router drops the packet that starts ARP; ask again soon then.
        let delay_ms = match (lost_to_arp, self.rt.clock.synced) {
            (true, _) => ARP_RETRY_MS,
            (false, true) => POLL_SYNCED_MS,
            (false, false) => POLL_UNSYNCED_MS,
        };
        actions.push(Action::Schedule { delay_ms, timer: Timer::NtpPoll { generation } });
    }

    /// A server answered: set the clock to its time plus half the round trip.
    pub fn ntp_response(&mut self, from: Ipv4Addr, msg: &NtpMessage, now: u64) {
        if msg.mode != NtpMode::Server || msg.stratum >= 16 {
            return;
        }
        let clock = &mut self.rt.clock;
        let Some(i) = clock.waiting.iter().position(|(s, _)| *s == from) else { return };
        let (_, sent_at) = clock.waiting.remove(i);
        clock.waiting.clear(); // one answer per poll is enough
        let round_trip = now.saturating_sub(sent_at);
        let utc = msg.transmit_ms + round_trip / 2;
        clock.offset_ms = Some(utc as i64 - now as i64);
        clock.synced = true;
        clock.peer = Some(from);
        clock.delay_ms = round_trip;
        clock.last_answer = Some(now);
        clock.missed = 0;
        clock.reach = (clock.reach << 1) | 1;
    }

    // ----- show commands -------------------------------------------------

    /// `show clock`: `*` marks a time that is not authoritative.
    pub fn show_clock(&self, now: u64) -> String {
        let (name, hours) = self.ntp.timezone.clone().unwrap_or(("UTC".into(), 0));
        let local = self.clock_ms(now) + hours as u64 * 3_600_000;
        let mark = if self.rt.clock.synced { "" } else { "*" };
        format!("{mark}{}\n", format_ios(local, &name))
    }

    pub fn show_ntp_status(&self, now: u64) -> String {
        let c = &self.rt.clock;
        match (c.synced, c.peer) {
            (true, Some(peer)) => {
                let mut out = format!("Clock is synchronized, stratum 2, reference is {peer}\n");
                out.push_str("nominal freq is 250.0000 Hz, actual freq is 250.0000 Hz, precision is 2**24\n");
                let when = c.last_answer.map(|t| now.saturating_sub(t) / 1000).unwrap_or(0);
                let _ = writeln!(out, "reference time is {} ({when} s ago)", format_utc(self.clock_ms(now) - when * 1000));
                let _ = writeln!(out, "clock offset is 0.00 msec, root delay is {}.00 msec", c.delay_ms);
                out.push_str("root dispersion is 0.02 msec, peer dispersion is 0.02 msec\n");
                out
            }
            _ => "Clock is unsynchronized, stratum 16, no reference clock\n\
                  nominal freq is 250.0000 Hz, actual freq is 250.0000 Hz, precision is 2**24\n\
                  reference time is 00000000.00000000 (00:00:00.000 UTC Mon Jan 1 1900)\n\
                  clock offset is 0.00 msec, root delay is 0.00 msec\n"
                .into(),
        }
    }

    pub fn show_ntp_associations(&self, now: u64) -> String {
        let c = &self.rt.clock;
        let mut out = String::from("\naddress         ref clock       st   when     poll    reach  delay          offset            disp\n");
        for server in &self.ntp.servers {
            let peer = c.peer == Some(*server);
            let (mark, refclock, st, when) = if peer && c.synced {
                let when = c.last_answer.map(|t| (now.saturating_sub(t) / 1000).to_string()).unwrap_or("-".into());
                ("*~", ".LOCL.", "1", when)
            } else {
                (" ~", ".INIT.", "16", "-".to_string())
            };
            let reach = if peer { c.reach } else { 0 };
            let delay = if peer { format!("{}.00", c.delay_ms) } else { "0.00".into() };
            let _ = writeln!(
                out,
                "{mark}{:<14}{refclock:<16}{st:<5}{when:<9}{:<8}{reach:<7o}{delay:<15}0.00              0.12",
                server.to_string(),
                POLL_SYNCED_MS / 1000,
            );
        }
        out.push_str(" * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured\n");
        out
    }
}

// ----- formatting dates without a date library ---------------------------

/// Days since 1970-01-01 → (year, month 1-12, day 1-31). Howard Hinnant's
/// `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

struct Parts {
    year: i64,
    month: u32,
    day: u32,
    weekday: usize,
    hour: u64,
    minute: u64,
    second: u64,
    millis: u64,
}

fn parts(ms: u64) -> Parts {
    let days = (ms / 86_400_000) as i64;
    let (year, month, day) = civil_from_days(days);
    let in_day = ms % 86_400_000;
    Parts {
        year,
        month,
        day,
        // 1970-01-01 was a Thursday.
        weekday: ((days + 4) % 7) as usize,
        hour: in_day / 3_600_000,
        minute: in_day / 60_000 % 60,
        second: in_day / 1000 % 60,
        millis: in_day % 1000,
    }
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// `09:00:01.234 KST Thu Dec 3 2026`, as IOS prints the clock.
pub fn format_ios(ms: u64, zone: &str) -> String {
    let p = parts(ms);
    format!(
        "{:02}:{:02}:{:02}.{:03} {zone} {} {} {} {}",
        p.hour,
        p.minute,
        p.second,
        p.millis,
        WEEKDAYS[p.weekday],
        MONTHS[p.month as usize - 1],
        p.day,
        p.year
    )
}

/// Log timestamp: `Dec  3 09:00:01.234` (IOS, `msec`) or
/// `Dec 03 2026 09:00:01` (firewall).
pub fn format_log_stamp(ms: u64, ios: bool) -> String {
    let p = parts(ms);
    let month = MONTHS[p.month as usize - 1];
    if ios {
        format!("{month} {:>2} {:02}:{:02}:{:02}.{:03}", p.day, p.hour, p.minute, p.second, p.millis)
    } else {
        format!("{month} {:02} {} {:02}:{:02}:{:02}", p.day, p.year, p.hour, p.minute, p.second)
    }
}

/// `2026-12-03 00:00:01 UTC`, for packet details.
pub fn format_utc(ms: u64) -> String {
    let p = parts(ms);
    format!("{}-{:02}-{:02} {:02}:{:02}:{:02} UTC", p.year, p.month, p.day, p.hour, p.minute, p.second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_formatted_like_ios() {
        assert_eq!(format_ios(IOS_EPOCH_MS, "UTC"), "00:00:00.000 UTC Mon Mar 1 1993");
        // 2026-12-03 00:00:00 UTC
        assert_eq!(format_utc(1_796_256_000_000), "2026-12-03 00:00:00 UTC");
        assert_eq!(format_ios(1_796_256_000_000 + 9 * 3_600_000 + 1234, "KST"), "09:00:01.234 KST Thu Dec 3 2026");
    }
}
