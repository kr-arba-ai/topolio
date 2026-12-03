//! A PC: one network port, an IP configuration and a command prompt with
//! `ping`, `tracert`, `ipconfig`, `arp` and `nslookup`, plus a web browser.
//!
//! A server is the same host with [`Services`] (DNS, DHCP, HTTP, AAA) turned
//! on; see `pc/apps.rs` for the applications and `services.rs` for what
//! each service answers.
//!
//! The address is either static or obtained by DHCP (Discover, Offer,
//! Request, Ack). Unlike a router, a PC holds packets while it resolves the
//! next hop's MAC address (as real hosts do), so its first ping does not
//! time out.

mod apps;
mod remote;
mod snmp;

pub use apps::{BrowserJob, BrowserPage, LookupJob};
pub use remote::{RemoteSession, RemoteStage};
pub use snmp::{SnmpOp, SnmpRequest, SnmpResult, SnmpRow};

use crate::addr::{self, MacAddr};
use crate::device::{remember, Action, ConsoleOutcome, Timer};
use crate::interface::{make_ports, IfaceAddr, Interface};
use crate::packet::*;
use crate::services::Services;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write;
use std::net::Ipv4Addr;

pub const PC_MODEL: &str = "PC-1";
pub const SERVER_MODEL: &str = "SV-100";
pub const PING_COUNT: u32 = 4;
/// Wait for each reply, in simulated milliseconds. Long because the
/// simulation slows packets down so they can be watched.
pub const REPLY_TIMEOUT_MS: u64 = 8000;
/// Pause between pings after a reply.
const PING_INTERVAL_MS: u64 = 500;
pub const TRACERT_MAX_HOPS: u8 = 30;
const TRACERT_PROBES: usize = 3;
/// TTL of packets a PC sends (Windows default).
const HOST_TTL: u8 = 128;
/// Packets held while waiting for ARP replies.
const PENDING_LIMIT: usize = 16;
const PROMPT: &str = "C:\\>";
/// Wait before resending an unanswered DHCP message; doubled after each
/// try (4, 8, 16, 32 s) so a switch port still in STP listening/learning
/// (30 s) doesn't make DHCP give up.
const DHCP_RETRY_MS: u64 = 4000;
/// DHCP gives up after this many unanswered messages.
const DHCP_ATTEMPTS: u8 = 4;

#[derive(Debug)]
pub struct PingJob {
    pub target: Ipv4Addr,
    /// `None` for `ping -t` (until Ctrl+C).
    pub count: Option<u32>,
    pub sent: u32,
    pub received: u32,
    pub id: u16,
    /// (sequence number, sent at) of the echo we are waiting for.
    pub awaiting: Option<(u16, u64)>,
    pub rtts: Vec<u64>,
}

#[derive(Debug)]
pub struct TraceJob {
    pub target: Ipv4Addr,
    pub id: u16,
    pub hop: u8,
    /// Round-trip times of this hop's probes so far; `None` = timed out.
    pub probes: Vec<Option<u64>>,
    /// Who answered this hop's probes.
    pub responder: Option<Ipv4Addr>,
    /// The answer said the destination is unreachable.
    pub unreachable: bool,
    /// The destination itself answered: this is the last hop.
    pub reached: bool,
    pub awaiting: Option<(u16, u64)>,
    pub next_seq: u16,
}

/// A command that keeps running after Enter.
#[derive(Debug)]
pub enum Job {
    Ping(PingJob),
    Trace(TraceJob),
    /// `nslookup NAME`, or `ping NAME` / `tracert NAME` resolving the name first.
    Lookup(LookupJob),
}

/// Where the DHCP client is.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum DhcpState {
    /// Static address, or DHCP not started yet.
    #[default]
    Idle,
    /// Discover sent, waiting for an offer.
    Selecting { xid: u32, tries: u8 },
    /// Took an offer, Request sent, waiting for the Ack.
    Requesting { xid: u32, tries: u8, offer: Box<DhcpMessage> },
    Bound,
    /// No server answered.
    Failed,
    /// `ipconfig /release`: stay without an address until `/renew`.
    Released,
}

#[derive(Debug, Default)]
pub struct PcRuntime {
    pub dhcp: DhcpState,
    /// Print the DHCP result in the command prompt (`ipconfig /renew`).
    dhcp_announce: bool,
    dhcp_generation: u64,
    /// Link state seen by the last `links_updated`, to notice a cable
    /// coming up.
    link_was_up: bool,
    pub arp: BTreeMap<Ipv4Addr, MacAddr>,
    /// Packets waiting for the MAC address of their next hop.
    pending: Vec<(Ipv4Addr, Ipv4Packet)>,
    pub job: Option<Job>,
    next_id: u16,
    /// Bumped whenever the running job moves on, so stale timers are ignored.
    generation: u64,
    /// The web browser's page load in progress.
    pub browser: Option<BrowserJob>,
    browser_generation: u64,
    /// Source ports and DNS ids handed out so far.
    next_port: u16,
    next_dns_id: u16,
    /// Telnet or SSH session of the command prompt.
    pub remote: Option<RemoteSession>,
    remote_generation: u64,
    /// MIB browser request in progress.
    pub snmp: Option<snmp::SnmpJob>,
    snmp_generation: u64,
    snmp_request_id: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Pc {
    /// A single port, `FastEthernet0`. Its `addr` is the PC's IP address.
    pub interfaces: Vec<Interface>,
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    /// Get the address from a DHCP server instead of the static settings.
    #[serde(default)]
    pub dhcp: bool,
    /// DNS server used by `nslookup`, `ping NAME` and the web browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_server: Option<Ipv4Addr>,
    #[serde(default)]
    pub history: VecDeque<String>,
    /// Present on servers: the services they offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Box<Services>>,
    #[serde(skip)]
    pub rt: PcRuntime,
}

/// Why an IP configuration was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum IpConfigError {
    BadMask,
    NetworkOrBroadcast,
    GatewayElsewhere,
    GatewayWithoutAddress,
}

impl IpConfigError {
    /// Message for the IP configuration form.
    pub fn message(&self) -> &'static str {
        match self {
            IpConfigError::BadMask => "서브넷 마스크가 올바르지 않습니다.",
            IpConfigError::NetworkOrBroadcast => "네트워크 주소나 브로드캐스트 주소는 PC에 쓸 수 없습니다.",
            IpConfigError::GatewayElsewhere => "기본 게이트웨이는 PC와 같은 네트워크에 있어야 합니다.",
            IpConfigError::GatewayWithoutAddress => "기본 게이트웨이를 쓰려면 IP 주소가 필요합니다.",
        }
    }

    /// Message for `ipconfig` in the command prompt.
    fn console_message(&self) -> &'static str {
        match self {
            IpConfigError::BadMask => "Invalid subnet mask.",
            IpConfigError::NetworkOrBroadcast => "Invalid IP address.",
            IpConfigError::GatewayElsewhere | IpConfigError::GatewayWithoutAddress => "Invalid default gateway.",
        }
    }
}

impl Pc {
    pub fn new(mut next_mac: impl FnMut() -> MacAddr) -> Self {
        let interfaces = make_ports("FastEthernet", 0..1, true, &mut next_mac);
        Pc {
            interfaces,
            gateway: None,
            dhcp: false,
            dns_server: None,
            history: VecDeque::new(),
            services: None,
            rt: PcRuntime::default(),
        }
    }

    /// A server: a host with services (web on by default).
    pub fn new_server(next_mac: impl FnMut() -> MacAddr) -> Self {
        let mut server = Pc::new(next_mac);
        server.services = Some(Box::new(Services::new_server()));
        server
    }

    pub fn is_server(&self) -> bool {
        self.services.is_some()
    }

    pub fn addr(&self) -> Option<IfaceAddr> {
        self.interfaces[0].addr
    }

    /// Sets (or with `None`, clears) the IP configuration.
    pub fn set_ip(&mut self, addr: Option<IfaceAddr>, gateway: Option<Ipv4Addr>) -> Result<(), IpConfigError> {
        if let Some(a) = addr {
            let prefix = match addr::mask_to_prefix(a.mask) {
                Some(p) if p > 0 => p,
                _ => return Err(IpConfigError::BadMask),
            };
            if prefix < 31 && (a.ip == a.network() || a.ip == addr::broadcast(a.ip, a.mask)) {
                return Err(IpConfigError::NetworkOrBroadcast);
            }
        }
        match (addr, gateway) {
            (None, Some(_)) => return Err(IpConfigError::GatewayWithoutAddress),
            (Some(a), Some(gw)) if !a.contains(gw) || gw == a.ip => return Err(IpConfigError::GatewayElsewhere),
            _ => {}
        }
        self.interfaces[0].addr = addr;
        self.gateway = gateway;
        self.dhcp = false;
        self.rt.dhcp = DhcpState::Idle;
        self.forget_neighbors();
        Ok(())
    }

    /// `dhcp_status` for the IP configuration form.
    pub fn dhcp_status(&self) -> Option<&'static str> {
        if !self.dhcp {
            return None;
        }
        Some(match self.rt.dhcp {
            DhcpState::Idle | DhcpState::Selecting { .. } | DhcpState::Requesting { .. } => "requesting",
            DhcpState::Bound => "bound",
            DhcpState::Failed => "failed",
            DhcpState::Released => "released",
        })
    }

    pub fn forget_neighbors(&mut self) {
        self.rt.arp.clear();
        self.rt.pending.clear();
    }

    pub fn prompt(&self) -> String {
        self.remote_prompt().unwrap_or_else(|| PROMPT.to_string())
    }

    /// A command runs (ping, tracert) or a remote device has not answered
    /// yet: the console ignores input meanwhile.
    pub fn is_busy(&self) -> bool {
        self.rt.job.is_some() || self.rt.remote.as_ref().is_some_and(|s| s.waiting)
    }

    // ----- command prompt ------------------------------------------------

    pub fn console_input(&mut self, line: &str, now: u64) -> ConsoleOutcome {
        let mut actions = Vec::new();
        if self.rt.job.is_some() {
            return ConsoleOutcome { actions, refill: None };
        }
        if self.rt.remote.is_some() {
            self.remote_input(line, &mut actions);
            return ConsoleOutcome { actions, refill: None };
        }
        actions.push(Action::Console(format!("{PROMPT}{line}\n")));
        let words: Vec<&str> = line.split_whitespace().collect();
        if let Some(first) = words.first() {
            remember(&mut self.history, line.trim());
            let args = &words[1..];
            match first.to_ascii_lowercase().as_str() {
                "ping" => self.ping_command(args, now, &mut actions),
                "tracert" => self.tracert_command(args, now, &mut actions),
                "ipconfig" => self.ipconfig_command(args, &mut actions),
                "arp" => self.arp_command(args, &mut actions),
                "nslookup" => self.nslookup_command(args, &mut actions),
                "telnet" => self.telnet_command(args, &mut actions),
                "ssh" => self.ssh_command(args, &mut actions),
                "cls" => actions.push(Action::ClearConsole),
                "help" | "?" => actions.push(Action::Console(HELP.into())),
                _ => actions.push(Action::Console("Invalid Command.\n\n".into())),
            }
        }
        actions.push(Action::ConsoleStateChanged);
        ConsoleOutcome { actions, refill: None }
    }

    fn ping_command(&mut self, args: &[&str], now: u64, actions: &mut Vec<Action>) {
        let mut count = Some(PING_COUNT);
        let mut target = None;
        let mut i = 0;
        while i < args.len() {
            match args[i].to_ascii_lowercase().as_str() {
                "-t" => count = None,
                "-n" => {
                    i += 1;
                    match args.get(i).and_then(|n| n.parse::<u32>().ok()).filter(|n| *n > 0) {
                        Some(n) => count = Some(n),
                        None => return say(actions, "Bad value for option -n.\n\n"),
                    }
                }
                _ if target.is_none() => target = Some(args[i]),
                _ => return say(actions, "Usage: ping [-t] [-n count] target\n\n"),
            }
            i += 1;
        }
        let Some(target) = target else {
            return say(actions, "Usage: ping [-t] [-n count] target\n\n");
        };
        match target.parse::<Ipv4Addr>() {
            Ok(ip) => {
                say(actions, &format!("\nPinging {ip} with 32 bytes of data:\n\n"));
                self.begin_ping(ip, count, now, actions);
            }
            Err(_) => self.start_lookup(target, apps::AfterLookup::Ping { count }, now, actions),
        }
    }

    /// Starts sending echoes (after the "Pinging ..." header was printed).
    fn begin_ping(&mut self, target: Ipv4Addr, count: Option<u32>, now: u64, actions: &mut Vec<Action>) {
        self.rt.next_id = self.rt.next_id.wrapping_add(1);
        self.rt.job = Some(Job::Ping(PingJob {
            target,
            count,
            sent: 0,
            received: 0,
            id: self.rt.next_id,
            awaiting: None,
            rtts: Vec::new(),
        }));
        self.step(self.rt.generation, now, actions);
    }

    fn tracert_command(&mut self, args: &[&str], now: u64, actions: &mut Vec<Action>) {
        let target = match args {
            [target] => match target.parse::<Ipv4Addr>() {
                Ok(ip) => ip,
                Err(_) => return self.start_lookup(target, apps::AfterLookup::Trace, now, actions),
            },
            _ => return say(actions, "Usage: tracert target\n\n"),
        };
        say(actions, &format!("\nTracing route to {target} over a maximum of {TRACERT_MAX_HOPS} hops: \n\n"));
        self.begin_trace(target, actions);
    }

    /// Starts sending probes (after the "Tracing route ..." header).
    fn begin_trace(&mut self, target: Ipv4Addr, actions: &mut Vec<Action>) {
        self.rt.next_id = self.rt.next_id.wrapping_add(1);
        self.rt.job = Some(Job::Trace(TraceJob {
            target,
            id: self.rt.next_id,
            hop: 1,
            probes: Vec::new(),
            responder: None,
            unreachable: false,
            reached: false,
            awaiting: None,
            next_seq: 0,
        }));
        actions.push(Action::Schedule { delay_ms: 0, timer: Timer::PcStep { generation: self.rt.generation } });
    }

    fn ipconfig_command(&mut self, args: &[&str], actions: &mut Vec<Action>) {
        match args {
            [] => say(actions, &self.ipconfig_text(false)),
            [flag] if flag.eq_ignore_ascii_case("/all") => say(actions, &self.ipconfig_text(true)),
            [flag] if flag.eq_ignore_ascii_case("/renew") => {
                actions.extend(self.use_dhcp(true));
            }
            [flag] if flag.eq_ignore_ascii_case("/release") => {
                if !self.dhcp {
                    return say(actions, "DHCP is not enabled on this interface.\n\n");
                }
                self.release_address();
                self.rt.dhcp = DhcpState::Released;
                actions.push(Action::ConfigChanged);
                say(actions, &self.ipconfig_text(false));
            }
            // `ipconfig 192.168.1.10 255.255.255.0 [192.168.1.1]`, as in Packet Tracer.
            [ip, mask, rest @ ..] if rest.len() <= 1 => {
                let parsed = (ip.parse::<Ipv4Addr>(), mask.parse::<Ipv4Addr>());
                let gateway = rest.first().map(|g| g.parse::<Ipv4Addr>());
                let (Ok(ip), Ok(mask)) = parsed else {
                    return say(actions, "Invalid IP address.\n\n");
                };
                let gateway = match gateway {
                    None => None,
                    Some(Ok(gw)) => Some(gw),
                    Some(Err(_)) => return say(actions, "Invalid default gateway.\n\n"),
                };
                match self.set_ip(Some(IfaceAddr { ip, mask }), gateway) {
                    Ok(()) => actions.push(Action::ConfigChanged),
                    Err(e) => say(actions, &format!("{}\n\n", e.console_message())),
                }
            }
            _ => say(
                actions,
                "Usage: ipconfig [/all | /renew | /release] | ipconfig IP_address subnet_mask [default_gateway]\n\n",
            ),
        }
    }

    fn ipconfig_text(&self, all: bool) -> String {
        let port = &self.interfaces[0];
        let mut out = format!("\n{} Connection:(default port)\n\n", port.name);
        if all {
            let _ = writeln!(out, "   Physical Address................: {}", port.mac.to_string().to_uppercase());
            let _ = writeln!(out, "   DHCP Enabled....................: {}", if self.dhcp { "Yes" } else { "No" });
        }
        let (ip, mask) = match port.addr {
            Some(a) => (a.ip.to_string(), a.mask.to_string()),
            None => ("0.0.0.0".into(), "0.0.0.0".into()),
        };
        let gateway = self.gateway.map(|g| g.to_string()).unwrap_or_else(|| "0.0.0.0".into());
        let _ = writeln!(out, "   IPv4 Address....................: {ip}");
        let _ = writeln!(out, "   Subnet Mask.....................: {mask}");
        let _ = writeln!(out, "   Default Gateway.................: {gateway}");
        if all {
            let dns = self.dns_server.map(|d| d.to_string()).unwrap_or_else(|| "0.0.0.0".into());
            let _ = writeln!(out, "   DNS Servers.....................: {dns}");
        }
        out.push('\n');
        out
    }

    fn arp_command(&mut self, args: &[&str], actions: &mut Vec<Action>) {
        match args.first().map(|a| a.to_ascii_lowercase()).as_deref() {
            Some("-a") => {
                if self.rt.arp.is_empty() {
                    return say(actions, "No ARP Entries Found\n\n");
                }
                let ip = self.addr().map(|a| a.ip.to_string()).unwrap_or_default();
                let mut out = format!("\nInterface: {ip} --- 0x1\n  Internet Address      Physical Address      Type\n");
                for (ip, mac) in &self.rt.arp {
                    let _ = writeln!(out, "  {:<22}{:<22}dynamic", ip.to_string(), mac.to_string());
                }
                out.push('\n');
                say(actions, &out);
            }
            Some("-d") => self.rt.arp.clear(),
            _ => say(actions, "Usage: arp -a | arp -d\n\n"),
        }
    }

    /// Ctrl+C stops a running ping or tracert.
    pub fn interrupt(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.rt.job.is_none() && self.rt.remote.is_some() {
            self.remote_interrupt(&mut actions);
            return actions;
        }
        match self.rt.job.take() {
            Some(Job::Ping(job)) => {
                // The echo still in flight counts as lost, as on Windows.
                actions.push(Action::Console(ping_statistics(&job, job.sent)));
                actions.push(Action::Console("Control-C\n^C\n".into()));
            }
            Some(Job::Trace(_) | Job::Lookup(_)) => actions.push(Action::Console("^C\n".into())),
            None => actions.push(Action::Console("^C\n".into())),
        }
        self.rt.generation += 1;
        actions.push(Action::ConsoleStateChanged);
        actions
    }

    // ----- running ping / tracert ----------------------------------------

    pub fn on_timer(&mut self, timer: Timer, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        match timer {
            Timer::PcStep { generation } => self.step(generation, now, &mut actions),
            Timer::DhcpRetry { generation } if generation == self.rt.dhcp_generation => {
                self.dhcp_retry(&mut actions)
            }
            Timer::BrowserStep { generation } => self.browser_step(generation, &mut actions),
            Timer::RemoteStep { generation } => self.remote_step(generation, &mut actions),
            Timer::SnmpStep { generation } => self.snmp_step(generation, &mut actions),
            _ => {}
        }
        actions
    }

    /// Moves the running job on: called when the previous probe was
    /// answered or timed out.
    fn step(&mut self, generation: u64, now: u64, actions: &mut Vec<Action>) {
        if generation != self.rt.generation {
            return;
        }
        self.rt.generation += 1;
        let generation = self.rt.generation;
        match self.rt.job.take() {
            Some(Job::Ping(job)) => self.ping_step(job, generation, now, actions),
            Some(Job::Trace(job)) => self.trace_step(job, generation, now, actions),
            Some(Job::Lookup(job)) => self.lookup_step(job, generation, actions),
            None => {}
        }
    }

    fn ping_step(&mut self, mut job: PingJob, generation: u64, now: u64, actions: &mut Vec<Action>) {
        if job.awaiting.take().is_some() {
            say(actions, "Request timed out.\n");
        }
        if job.count.is_some_and(|c| job.sent >= c) {
            say(actions, &ping_statistics(&job, job.sent));
            actions.push(Action::ConsoleStateChanged);
            return;
        }
        let seq = job.sent as u16;
        job.sent += 1;
        let echo = self.echo_request(job.target, job.id, seq, HOST_TTL);
        let (target, id) = (job.target, job.id);
        job.awaiting = Some((seq, now));
        self.rt.job = Some(Job::Ping(job));

        if self.addr().is_some_and(|a| a.ip == target) {
            // Pinging ourselves never touches the wire.
            self.icmp_response(target, IcmpMessage { kind: IcmpType::EchoReply, id, seq }, HOST_TTL, now, actions);
            return;
        }
        let delay_ms = match echo.map(|e| self.send_ip(e, actions)) {
            Some(true) => REPLY_TIMEOUT_MS,
            _ => {
                // No address or no gateway for this destination.
                if let Some(Job::Ping(job)) = self.rt.job.as_mut() {
                    job.awaiting = None;
                }
                say(actions, "PING: transmit failed. General failure. \n");
                1000
            }
        };
        actions.push(Action::Schedule { delay_ms, timer: Timer::PcStep { generation } });
    }

    fn trace_step(&mut self, mut job: TraceJob, generation: u64, now: u64, actions: &mut Vec<Action>) {
        if job.awaiting.take().is_some() {
            job.probes.push(None);
        }
        if job.probes.len() == TRACERT_PROBES {
            say(actions, &trace_line(&job));
            if job.reached || job.hop >= TRACERT_MAX_HOPS {
                say(actions, "\nTrace complete.\n\n");
                actions.push(Action::ConsoleStateChanged);
                return;
            }
            job.hop += 1;
            job.probes.clear();
            job.responder = None;
        }

        let seq = job.next_seq;
        job.next_seq = job.next_seq.wrapping_add(1);
        let probe = self.echo_request(job.target, job.id, seq, job.hop);
        job.awaiting = Some((seq, now));
        let target = job.target;
        self.rt.job = Some(Job::Trace(job));

        let sent = probe.is_some_and(|p| self.send_ip(p, actions));
        if !sent {
            self.rt.job = None;
            say(actions, &format!("  1     Transmit error: no route to {target}.\n\nTrace complete.\n\n"));
            actions.push(Action::ConsoleStateChanged);
            return;
        }
        actions.push(Action::Schedule { delay_ms: REPLY_TIMEOUT_MS, timer: Timer::PcStep { generation } });
    }

    fn echo_request(&self, target: Ipv4Addr, id: u16, seq: u16, ttl: u8) -> Option<Ipv4Packet> {
        let src = self.addr()?.ip;
        Some(Ipv4Packet {
            src,
            dst: target,
            ttl,
            payload: IpPayload::Icmp(IcmpMessage { kind: IcmpType::EchoRequest, id, seq }),
        })
    }

    /// An answer to one of our probes arrived from `from`.
    fn icmp_response(&mut self, from: Ipv4Addr, msg: IcmpMessage, ttl: u8, now: u64, actions: &mut Vec<Action>) {
        let generation = self.rt.generation;
        let delay_ms = match self.rt.job.as_mut() {
            Some(Job::Ping(job)) => {
                let Some((seq, sent_at)) = job.awaiting else { return };
                if msg.id != job.id || msg.seq != seq {
                    return;
                }
                job.awaiting = None;
                job.received += 1;
                let line = match msg.kind {
                    IcmpType::EchoReply => {
                        let rtt = now - sent_at;
                        job.rtts.push(rtt);
                        let time = if rtt == 0 { "<1ms".to_string() } else { format!("={rtt}ms") };
                        format!("Reply from {from}: bytes=32 time{time} TTL={ttl}\n")
                    }
                    IcmpType::DestinationUnreachable => format!("Reply from {from}: Destination host unreachable.\n"),
                    IcmpType::TimeExceeded => format!("Reply from {from}: TTL expired in transit.\n"),
                    IcmpType::EchoRequest => return,
                };
                say(actions, &line);
                PING_INTERVAL_MS
            }
            Some(Job::Trace(job)) => {
                let Some((seq, sent_at)) = job.awaiting else { return };
                if msg.id != job.id || msg.seq != seq {
                    return;
                }
                job.awaiting = None;
                job.probes.push(Some(now - sent_at));
                job.responder.get_or_insert(from);
                match msg.kind {
                    IcmpType::EchoReply => job.reached = true,
                    IcmpType::DestinationUnreachable => {
                        job.reached = true;
                        job.unreachable = true;
                    }
                    _ => {}
                }
                0
            }
            Some(Job::Lookup(_)) | None => return,
        };
        actions.push(Action::Schedule { delay_ms, timer: Timer::PcStep { generation } });
    }

    // ----- network -------------------------------------------------------

    pub fn receive(&mut self, port: usize, frame: Frame, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(ifc) = self.interfaces.get(port) else { return actions };
        if !ifc.oper_up || (frame.dst != ifc.mac && !frame.dst.is_broadcast()) {
            return actions;
        }
        if frame.vlan.is_some() {
            return actions; // PCs do not understand 802.1Q tags
        }
        if let FramePayload::Ipv4(Ipv4Packet {
            payload: IpPayload::Udp(UdpDatagram { dst_port: DHCP_CLIENT_PORT, data: UdpData::Dhcp(msg), .. }),
            ..
        }) = &frame.payload
        {
            self.dhcp_reply(msg, &mut actions);
            return actions;
        }
        if let FramePayload::Ipv4(Ipv4Packet {
            payload: IpPayload::Udp(UdpDatagram { dst_port: DHCP_SERVER_PORT, data: UdpData::Dhcp(msg), .. }),
            ..
        }) = &frame.payload
        {
            self.serve_dhcp(msg, &mut actions);
            return actions;
        }
        let Some(own) = ifc.addr else { return actions };
        match frame.payload {
            FramePayload::Arp(arp) => self.handle_arp(own, arp, &mut actions),
            FramePayload::Ipv4(pkt) if pkt.dst == own.ip => self.handle_ipv4(pkt, now, &mut actions),
            _ => {}
        }
        actions
    }

    fn handle_arp(&mut self, own: IfaceAddr, arp: ArpPacket, actions: &mut Vec<Action>) {
        let for_us = arp.target_ip == own.ip;
        if for_us || self.rt.arp.contains_key(&arp.sender_ip) {
            self.rt.arp.insert(arp.sender_ip, arp.sender_mac);
        }
        if !for_us {
            return;
        }
        let mac = self.interfaces[0].mac;
        if arp.op == ArpOp::Request {
            actions.push(Action::Send {
                iface: 0,
                frame: Frame::new(
                    mac,
                    arp.sender_mac,
                    FramePayload::Arp(ArpPacket {
                        op: ArpOp::Reply,
                        sender_mac: mac,
                        sender_ip: own.ip,
                        target_mac: arp.sender_mac,
                        target_ip: arp.sender_ip,
                    }),
                ),
            });
        }
        // Send what was waiting for this neighbour.
        let (ready, waiting): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.rt.pending).into_iter().partition(|(hop, _)| *hop == arp.sender_ip);
        self.rt.pending = waiting;
        for (_, pkt) in ready {
            actions.push(Action::Send {
                iface: 0,
                frame: Frame::new(mac, arp.sender_mac, FramePayload::Ipv4(pkt)),
            });
        }
    }

    fn handle_ipv4(&mut self, pkt: Ipv4Packet, now: u64, actions: &mut Vec<Action>) {
        let msg = match pkt.payload {
            IpPayload::Icmp(msg) => msg,
            IpPayload::Udp(udp) => return self.handle_udp(pkt.src, udp, now, actions),
            IpPayload::Tcp(seg) => return self.handle_tcp(pkt.src, pkt.dst, seg, actions),
            IpPayload::Ospf(_) | IpPayload::Gre(_) | IpPayload::Esp(_) => return,
        };
        match msg.kind {
            IcmpType::EchoRequest => {
                let reply = Ipv4Packet {
                    src: pkt.dst,
                    dst: pkt.src,
                    ttl: HOST_TTL,
                    payload: IpPayload::Icmp(IcmpMessage { kind: IcmpType::EchoReply, id: msg.id, seq: msg.seq }),
                };
                self.send_ip(reply, actions);
            }
            _ => self.icmp_response(pkt.src, msg, pkt.ttl, now, actions),
        }
    }

    /// Sends a packet to its destination (same network) or the default
    /// gateway. Returns false when there is no way to send it.
    pub(crate) fn send_ip(&mut self, pkt: Ipv4Packet, actions: &mut Vec<Action>) -> bool {
        let Some(own) = self.addr() else { return false };
        let next_hop = if own.contains(pkt.dst) {
            pkt.dst
        } else {
            match self.gateway {
                Some(gw) => gw,
                None => return false,
            }
        };
        let mac = self.interfaces[0].mac;
        if let Some(&dst) = self.rt.arp.get(&next_hop) {
            actions.push(Action::Send { iface: 0, frame: Frame::new(mac, dst, FramePayload::Ipv4(pkt)) });
            return true;
        }

        // Like Windows, every unanswered packet asks again; an older packet
        // still waiting for the same neighbor is given up.
        self.rt.pending.retain(|(hop, _)| *hop != next_hop);
        if self.rt.pending.len() >= PENDING_LIMIT {
            self.rt.pending.remove(0);
        }
        self.rt.pending.push((next_hop, pkt));
        actions.push(Action::Send {
            iface: 0,
            frame: Frame::new(
                mac,
                MacAddr::BROADCAST,
                FramePayload::Arp(ArpPacket {
                    op: ArpOp::Request,
                    sender_mac: mac,
                    sender_ip: own.ip,
                    target_mac: MacAddr::ZERO,
                    target_ip: next_hop,
                }),
            ),
        });
        true
    }
}

impl Pc {
    // ----- DHCP client ---------------------------------------------------

    /// Switches to DHCP and asks for an address. `announce` prints the
    /// outcome in the command prompt.
    pub fn use_dhcp(&mut self, announce: bool) -> Vec<Action> {
        let mut actions = Vec::new();
        self.dhcp = true;
        self.release_address();
        self.rt.dhcp_announce = announce;
        self.start_discover(&mut actions);
        actions.push(Action::ConfigChanged);
        actions
    }

    fn release_address(&mut self) {
        self.interfaces[0].addr = None;
        self.gateway = None;
        self.dns_server = None;
        self.forget_neighbors();
    }

    /// After link changes: a DHCP PC that has no address yet asks for one
    /// as soon as its cable comes up.
    pub fn links_updated(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        let up = self.interfaces[0].oper_up;
        let came_up = up && !self.rt.link_was_up;
        self.rt.link_was_up = up;
        // Released stays released until `ipconfig /renew`.
        let waiting = !matches!(self.rt.dhcp, DhcpState::Bound | DhcpState::Released);
        if self.dhcp && waiting && came_up && self.addr().is_none() {
            self.start_discover(&mut actions);
        }
        actions
    }

    fn start_discover(&mut self, actions: &mut Vec<Action>) {
        // Any unique-looking number will do as a transaction id.
        let mac = self.interfaces[0].mac.0;
        let xid = u32::from_be_bytes([mac[3], mac[4], mac[5], 0]) ^ (self.rt.dhcp_generation as u32).wrapping_mul(2654435761);
        self.rt.dhcp = DhcpState::Selecting { xid, tries: 1 };
        self.send_dhcp(DhcpOp::Discover, xid, None, None, actions);
    }

    fn dhcp_retry(&mut self, actions: &mut Vec<Action>) {
        match self.rt.dhcp.clone() {
            DhcpState::Selecting { xid, tries } if tries < DHCP_ATTEMPTS => {
                self.rt.dhcp = DhcpState::Selecting { xid, tries: tries + 1 };
                self.send_dhcp(DhcpOp::Discover, xid, None, None, actions);
            }
            DhcpState::Requesting { xid, tries, offer } if tries < DHCP_ATTEMPTS => {
                let (requested, server) = (Some(offer.your_ip), offer.server);
                self.rt.dhcp = DhcpState::Requesting { xid, tries: tries + 1, offer };
                self.send_dhcp(DhcpOp::Request, xid, requested, server, actions);
            }
            DhcpState::Selecting { .. } | DhcpState::Requesting { .. } => {
                self.rt.dhcp = DhcpState::Failed;
                actions.push(Action::ConfigChanged);
                if std::mem::take(&mut self.rt.dhcp_announce) {
                    say(actions, "DHCP request failed. \n\n");
                }
            }
            _ => {}
        }
    }

    /// Broadcasts a client message (we have no address yet) and arms the
    /// retry timer.
    fn send_dhcp(
        &mut self,
        op: DhcpOp,
        xid: u32,
        requested: Option<Ipv4Addr>,
        server: Option<Ipv4Addr>,
        actions: &mut Vec<Action>,
    ) {
        let mac = self.interfaces[0].mac;
        let msg = DhcpMessage {
            op,
            xid,
            client_mac: mac,
            your_ip: Ipv4Addr::UNSPECIFIED,
            server,
            requested,
            mask: None,
            router: None,
            dns: None,
        };
        let packet = Ipv4Packet {
            src: Ipv4Addr::UNSPECIFIED,
            dst: Ipv4Addr::BROADCAST,
            ttl: HOST_TTL,
            payload: IpPayload::Udp(UdpDatagram {
                src_port: DHCP_CLIENT_PORT,
                dst_port: DHCP_SERVER_PORT,
                data: UdpData::Dhcp(msg),
            }),
        };
        actions.push(Action::Send { iface: 0, frame: Frame::new(mac, MacAddr::BROADCAST, FramePayload::Ipv4(packet)) });
        self.rt.dhcp_generation += 1;
        let generation = self.rt.dhcp_generation;
        let tries = match self.rt.dhcp {
            DhcpState::Selecting { tries, .. } | DhcpState::Requesting { tries, .. } => tries,
            _ => 1,
        };
        let delay_ms = DHCP_RETRY_MS << tries.saturating_sub(1).min(4);
        actions.push(Action::Schedule { delay_ms, timer: Timer::DhcpRetry { generation } });
    }

    fn dhcp_reply(&mut self, msg: &DhcpMessage, actions: &mut Vec<Action>) {
        if msg.client_mac != self.interfaces[0].mac {
            return;
        }
        match (&self.rt.dhcp, msg.op) {
            // Take the first offer.
            (DhcpState::Selecting { xid, .. }, DhcpOp::Offer) if *xid == msg.xid => {
                let xid = *xid;
                self.rt.dhcp = DhcpState::Requesting { xid, tries: 1, offer: Box::new(msg.clone()) };
                self.send_dhcp(DhcpOp::Request, xid, Some(msg.your_ip), msg.server, actions);
            }
            (DhcpState::Requesting { xid, .. }, DhcpOp::Ack) if *xid == msg.xid => {
                let mask = msg.mask.unwrap_or(Ipv4Addr::new(255, 255, 255, 0));
                self.interfaces[0].addr = Some(IfaceAddr { ip: msg.your_ip, mask });
                self.gateway = msg.router;
                self.dns_server = msg.dns;
                self.forget_neighbors();
                self.rt.dhcp = DhcpState::Bound;
                self.rt.dhcp_generation += 1; // cancel the retry
                actions.push(Action::ConfigChanged);
                if std::mem::take(&mut self.rt.dhcp_announce) {
                    say(actions, &self.ipconfig_text(false));
                }
            }
            (DhcpState::Requesting { xid, .. }, DhcpOp::Nak) if *xid == msg.xid => self.start_discover(actions),
            _ => {}
        }
    }
}

fn say(actions: &mut Vec<Action>, text: &str) {
    actions.push(Action::Console(text.to_string()));
}

fn ping_statistics(job: &PingJob, sent: u32) -> String {
    let lost = sent.saturating_sub(job.received);
    let percent = (lost * 100).checked_div(sent).unwrap_or(0);
    let mut out = format!(
        "\nPing statistics for {}:\n    Packets: Sent = {sent}, Received = {}, Lost = {lost} ({percent}% loss),\n",
        job.target, job.received
    );
    if !job.rtts.is_empty() {
        let min = job.rtts.iter().min().copied().unwrap_or(0);
        let max = job.rtts.iter().max().copied().unwrap_or(0);
        let avg = job.rtts.iter().sum::<u64>() / job.rtts.len() as u64;
        let _ = write!(
            out,
            "Approximate round trip times in milli-seconds:\n    Minimum = {min}ms, Maximum = {max}ms, Average = {avg}ms\n"
        );
    }
    out.push('\n');
    out
}

fn trace_line(job: &TraceJob) -> String {
    let cols: String = job
        .probes
        .iter()
        .map(|p| match p {
            Some(ms) => format!("{:<10}", format!("{ms} ms")),
            None => format!("{:<10}", "*"),
        })
        .collect();
    let who = match (job.responder, job.unreachable) {
        (Some(ip), true) => format!("{ip} reports: Destination host unreachable."),
        (Some(ip), false) => ip.to_string(),
        (None, _) => "Request timed out.".to_string(),
    };
    format!("{:>3}   {cols}{who}\n", job.hop)
}

const HELP: &str = "\nAvailable Commands:\n\
  ?          Display the list of available commands\n\
  arp        Display the arp table (arp -a) or clear it (arp -d)\n\
  cls        Clear the screen\n\
  help       Display the list of available commands\n\
  ipconfig   Display or set the IP configuration (/all, /renew, /release)\n\
  nslookup   Look up a name on the DNS server (nslookup NAME [SERVER])\n\
  ssh        Open an SSH session (ssh -l USERNAME IP-ADDRESS)\n\
  telnet     Open a Telnet session (telnet IP-ADDRESS)\n\
  ping       Send echo messages (to an address or a name)\n\
  tracert    Trace route to destination\n\n\
Press Ctrl+C to stop a running ping or tracert.\n\n";

pub fn boot_banner(server: bool) -> String {
    let what = if server { "Server" } else { "PC" };
    format!("Topolio {what} Command Line 1.0\nType help to list the available commands.\n\n")
}
