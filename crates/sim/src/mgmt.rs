//! Management plane of routers, switches and the firewall: passwords,
//! local users, console and VTY lines, and the Telnet / SSH server.
//!
//! * The configuration ([`MgmtConfig`]) is part of the command line state
//!   ([`IosShell`]) and shows in `show running-config`: `enable secret`,
//!   `username ... secret`, `ip domain-name`, `crypto key generate rsa`,
//!   `ip ssh version 2`, `line con 0` and `line vty 0 4` with `password`,
//!   `login` / `login local`, `transport input`, `access-class` and
//!   `exec-timeout`.
//! * A Telnet or SSH client (a PC's `telnet` / `ssh -l` command) connects
//!   to TCP 23 / 22 of any of the device's addresses. A switch needs a
//!   management address (`interface vlan 1` + `ip address`). The device
//!   refuses the connection (TCP reset) when the line does not allow the
//!   protocol (`transport input`), `access-class` denies the client, SSH
//!   has no RSA key yet, the firewall has no `telnet|ssh HOST MASK IF`
//!   entry for the client, or all five VTY lines are busy.
//! * Each session is a VTY line with its own mode and login state. Its
//!   lines run through the same command line as the console: the device
//!   swaps the session's state in, runs the line, and sends the output and
//!   the next prompt back.
//!
//! See `remote.rs` for what travels on the wire.

use crate::addr;
use crate::cli::{CliMode, IosShell};
use crate::device::{Action, Node};
use crate::packet::*;
use crate::remote::{SshMsg, TcpApp, TermMsg, SSH_SERVER_VERSION};
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::net::Ipv4Addr;

/// `line vty 0 4`: five remote sessions at most.
pub const VTY_LINES: usize = 5;
/// Wrong passwords before a session gives up.
const LOGIN_TRIES: u8 = 3;
/// Default `exec-timeout` (10 minutes).
const DEFAULT_EXEC_TIMEOUT_MS: u64 = 600_000;

// ----- configuration -------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    /// `no login`: no password asked.
    None,
    /// `login`: the line's `password`.
    #[default]
    Line,
    /// `login local`: a `username` and its password.
    Local,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    #[default]
    All,
    Telnet,
    Ssh,
    None,
}

impl Transport {
    pub fn keyword(self) -> &'static str {
        match self {
            Transport::All => "all",
            Transport::Telnet => "telnet",
            Transport::Ssh => "ssh",
            Transport::None => "none",
        }
    }

    fn allows(self, ssh: bool) -> bool {
        match self {
            Transport::All => true,
            Transport::Telnet => !ssh,
            Transport::Ssh => ssh,
            Transport::None => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub login: Login,
    #[serde(default)]
    pub transport: Transport,
    /// `access-class ACL in` (VTY lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_class: Option<String>,
    /// `exec-timeout MIN SEC`; `None` = default 10 minutes, `Some(0)` = never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_timeout_s: Option<u32>,
}

impl LineConfig {
    fn console_default() -> Self {
        LineConfig { login: Login::None, ..Default::default() }
    }

    fn timeout_ms(&self) -> Option<u64> {
        match self.exec_timeout_s {
            None => Some(DEFAULT_EXEC_TIMEOUT_MS),
            Some(0) => None,
            Some(s) => Some(s as u64 * 1000),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUser {
    pub name: String,
    #[serde(default = "one")]
    pub privilege: u8,
    pub password: String,
    /// `secret` (hashed in the config) rather than `password`.
    #[serde(default)]
    pub secret: bool,
}

fn one() -> u8 {
    1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Community {
    pub name: String,
    /// `RW` rather than `RO`.
    pub rw: bool,
    /// Standard access list of allowed managers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpConfig {
    #[serde(default)]
    pub communities: Vec<Community>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
}

/// Syslog severities, 0 (emergencies) to 7 (debugging).
pub const SEVERITIES: [&str; 8] =
    ["emergencies", "alerts", "critical", "errors", "warnings", "notifications", "informational", "debugging"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default)]
    pub hosts: Vec<Ipv4Addr>,
    /// `logging trap LEVEL`: messages up to this severity go to the hosts.
    #[serde(default = "informational")]
    pub trap: u8,
    /// `logging console`: messages are printed on the console.
    #[serde(default = "yes")]
    pub console: bool,
    /// `service timestamps log datetime msec`.
    #[serde(default = "yes")]
    pub timestamps: bool,
    /// Firewall: `logging enable` (off by default on the appliance).
    #[serde(default)]
    pub enabled: bool,
}

fn informational() -> u8 {
    6
}
fn yes() -> bool {
    true
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig { hosts: Vec::new(), trap: 6, console: true, timestamps: true, enabled: false }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MgmtConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<LocalUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    /// `crypto key generate rsa`: modulus size of the key (enables SSH).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_modulus: Option<u16>,
    /// `ip ssh version 2`; `None` = 1.99 (both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_version: Option<u8>,
    #[serde(default = "LineConfig::console_default")]
    pub con: LineConfig,
    #[serde(default)]
    pub vty: LineConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner_motd: Option<String>,
    #[serde(default)]
    pub password_encryption: bool,
    #[serde(default)]
    pub snmp: SnmpConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
}

impl Default for MgmtConfig {
    fn default() -> Self {
        MgmtConfig {
            enable_secret: None,
            enable_password: None,
            users: Vec::new(),
            domain_name: None,
            rsa_modulus: None,
            ssh_version: None,
            con: LineConfig::console_default(),
            vty: LineConfig::default(),
            banner_motd: None,
            password_encryption: false,
            snmp: SnmpConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl MgmtConfig {
    pub fn is_default(&self) -> bool {
        *self == MgmtConfig::default()
    }

    /// The password `enable` asks for (`enable secret` wins).
    pub fn enable_pass(&self) -> Option<&str> {
        self.enable_secret.as_deref().or(self.enable_password.as_deref())
    }

    pub fn user(&self, name: &str) -> Option<&LocalUser> {
        self.users.iter().find(|u| u.name == name)
    }

    /// `password 7 ...` text of a password in the running config.
    pub fn shown_password(&self, password: &str) -> String {
        if self.password_encryption {
            format!("7 {}", type7(password))
        } else {
            password.to_string()
        }
    }
}

/// IOS type 7 "encryption" (a reversible XOR with a fixed key: it only
/// hides passwords from someone looking over your shoulder).
pub fn type7(password: &str) -> String {
    const KEY: &[u8] = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87";
    let seed = (password.len() % 16) as usize;
    let mut out = format!("{seed:02}");
    for (i, b) in password.bytes().enumerate() {
        let _ = write!(out, "{:02X}", b ^ KEY[(seed + i) % KEY.len()]);
    }
    out
}

/// A one-way "hash" for `secret` lines (type 5 style). Not real MD5: it
/// only has to look like one and differ per password.
pub fn type5(password: &str) -> String {
    const CHARS: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut h: u64 = 0xcbf29ce484222325;
    let mut out = String::from("$1$");
    for round in 0..26u64 {
        for b in password.bytes().chain(round.to_le_bytes()) {
            h = (h ^ b as u64).wrapping_mul(0x100000001b3);
        }
        out.push(CHARS[(h % 64) as usize] as char);
        if round == 3 {
            out.push('$');
        }
    }
    out
}

// ----- command line session state ----------------------------------------------

/// What the command line is waiting for instead of a command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Pending {
    #[default]
    None,
    /// `login local`: user name first.
    Username { tries: u8 },
    /// Login password (line password, or the password of `user`).
    Password { user: Option<String>, tries: u8 },
    /// `enable` asked for the enable password.
    Enable { tries: u8 },
}

impl Pending {
    pub fn is_none(&self) -> bool {
        *self == Pending::None
    }

    /// The input is a password (not echoed).
    pub fn hidden(&self) -> bool {
        matches!(self, Pending::Password { .. } | Pending::Enable { .. })
    }

    pub fn prompt(&self) -> Option<&'static str> {
        match self {
            Pending::None => None,
            Pending::Username { .. } => Some("Username: "),
            _ => Some("Password: "),
        }
    }
}

/// Where the command being run was typed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Origin {
    #[default]
    Console,
    Vty { line: u8, peer: Ipv4Addr, user: Option<String>, ssh: bool },
}

impl Origin {
    pub fn is_vty(&self) -> bool {
        matches!(self, Origin::Vty { .. })
    }

    /// `console`, `vty0 (10.0.0.10)`.
    pub fn label(&self) -> String {
        match self {
            Origin::Console => "console".into(),
            Origin::Vty { line, peer, user, .. } => match user {
                Some(u) => format!("{u} on vty{line} ({peer})"),
                None => format!("vty{line} ({peer})"),
            },
        }
    }
}

/// The per-session part of the command line, swapped into the
/// [`IosShell`] while one of the session's lines runs.
#[derive(Clone, Debug, Default)]
pub struct CliState {
    pub mode: CliMode,
    pub pending: Pending,
    pub origin: Origin,
    /// The session ends after this line (`exit`, failed login).
    pub close: bool,
    pub range: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshStage {
    Version,
    KexInit,
    KexDh,
    NewKeys,
    Auth { tries: u8 },
    Open,
}

/// A Telnet or SSH session on one VTY line.
#[derive(Clone, Debug)]
pub struct VtySession {
    pub line: u8,
    pub peer: (Ipv4Addr, u16),
    pub local: (Ipv4Addr, u16),
    /// Interface the client came in on (engine interface index).
    pub iface: usize,
    pub ssh: Option<SshStage>,
    /// Handshake done (the client's ACK arrived).
    pub established: bool,
    /// Our next sequence number and what we expect from the client.
    pub seq: u32,
    pub ack: u32,
    pub cli: CliState,
    pub last_activity: u64,
    pub since: u64,
}

impl VtySession {
    fn user(&self) -> Option<&str> {
        match &self.cli.origin {
            Origin::Vty { user, .. } => user.as_deref(),
            Origin::Console => None,
        }
    }
}

/// Runtime management state of a device (never saved).
#[derive(Debug, Default)]
pub struct MgmtRuntime {
    pub sessions: Vec<VtySession>,
    /// A session whose command (ping) is still running: what the device
    /// prints goes there instead of the console.
    pub output_owner: Option<(Ipv4Addr, u16)>,
    /// `show logging` buffer.
    pub log: std::collections::VecDeque<String>,
    pub log_seq: u32,
    /// Console login passed since the last logout (`line con 0` + `login`).
    pub snmp_in: u64,
    pub snmp_out: u64,
    pub snmp_bad_community: u64,
}

// ----- the device side -------------------------------------------------------

impl Node {
    pub fn ios_shell(&self) -> Option<&IosShell> {
        match self {
            Node::Router(r) => Some(&r.shell),
            Node::Switch(s) => Some(&s.shell),
            Node::Pc(_) => None,
        }
    }

    pub fn ios_shell_mut(&mut self) -> Option<&mut IosShell> {
        match self {
            Node::Router(r) => Some(&mut r.shell),
            Node::Switch(s) => Some(&mut s.shell),
            Node::Pc(_) => None,
        }
    }

    /// The IP stack: the router itself or a switch's engine (SVIs).
    pub fn engine(&self) -> Option<&Router> {
        match self {
            Node::Router(r) => Some(r),
            Node::Switch(s) => s.l3.as_deref(),
            Node::Pc(_) => None,
        }
    }

    pub fn engine_mut(&mut self) -> Option<&mut Router> {
        match self {
            Node::Router(r) => Some(r),
            Node::Switch(s) => s.l3.as_deref_mut(),
            Node::Pc(_) => None,
        }
    }

    /// Routes and sends a packet the device itself originates.
    pub fn engine_send(&mut self, pkt: Ipv4Packet, now: u64) -> Vec<Action> {
        let mut actions = Vec::new();
        match self {
            Node::Router(r) => {
                r.send_ip(pkt, &mut actions);
                r.finish_actions(actions)
            }
            Node::Switch(s) => {
                let Some(engine) = s.l3.as_mut() else { return actions };
                engine.send_ip(pkt, &mut actions);
                s.engine_out(actions, now)
            }
            Node::Pc(_) => actions,
        }
    }

    /// Our address on the interface towards `dst`.
    pub fn source_ip_for(&self, dst: Ipv4Addr) -> Option<Ipv4Addr> {
        let engine = self.engine()?;
        let (iface, _) = engine.resolve_next_hop(dst)?;
        engine.interfaces[iface].addr.map(|a| a.ip)
    }

    fn mgmt_config(&self) -> Option<&MgmtConfig> {
        self.ios_shell().map(|s| &s.mgmt)
    }

    /// Handles the [`Action::Mgmt`] events among `actions` (packets for the
    /// Telnet/SSH server and the SNMP agent) and sends output of a running
    /// remote command to its session.
    pub fn process_mgmt(&mut self, actions: Vec<Action>, now: u64) -> Vec<Action> {
        if matches!(self, Node::Pc(_)) {
            return actions;
        }
        let mut out = Vec::new();
        let mut owned_output = String::new();
        let owner = self.ios_shell().and_then(|s| s.mgmt_rt.output_owner);
        for action in actions {
            match action {
                Action::Mgmt { iface, pkt } => {
                    let more = match &pkt.payload {
                        IpPayload::Udp(_) => self.snmp_request(iface, pkt, now),
                        _ => self.vty_segment(iface, pkt, now),
                    };
                    out.extend(more);
                }
                Action::Console(text) if owner.is_some() => owned_output.push_str(&text),
                other => out.push(other),
            }
        }
        if let Some(peer) = owner {
            let busy = self.is_busy();
            if !owned_output.is_empty() || !busy {
                if !busy {
                    if let Some(shell) = self.ios_shell_mut() {
                        shell.mgmt_rt.output_owner = None;
                    }
                }
                out.extend(self.vty_output_to(peer, owned_output, !busy, now));
            }
        }
        out
    }

    /// Exec timeouts of VTY sessions (called every few seconds).
    pub fn mgmt_tick(&mut self, now: u64) -> Vec<Action> {
        let Some(shell) = self.ios_shell() else { return Vec::new() };
        let Some(limit) = shell.mgmt.vty.timeout_ms() else { return Vec::new() };
        let idle: Vec<(Ipv4Addr, u16)> = shell
            .mgmt_rt
            .sessions
            .iter()
            .filter(|s| s.established && now.saturating_sub(s.last_activity) >= limit)
            .map(|s| s.peer)
            .collect();
        let mut actions = Vec::new();
        for peer in idle {
            actions.extend(self.vty_close(peer, "\n\n% Session timed out (exec-timeout)\n".into(), now));
        }
        actions
    }

    // ----- TCP ----------------------------------------------------------------

    fn session_index(&self, peer: (Ipv4Addr, u16)) -> Option<usize> {
        self.ios_shell()?.mgmt_rt.sessions.iter().position(|s| s.peer == peer)
    }

    fn tcp_reply(&mut self, from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), seg: TcpSegment, now: u64) -> Vec<Action> {
        let pkt = Ipv4Packet { src: from.0, dst: to.0, ttl: DEFAULT_TTL, payload: IpPayload::Tcp(seg) };
        let _ = from.1;
        self.engine_send(pkt, now)
    }

    fn refuse(&mut self, pkt: &Ipv4Packet, seg: &TcpSegment, now: u64) -> Vec<Action> {
        let rst = TcpSegment {
            src_port: seg.dst_port,
            dst_port: seg.src_port,
            seq: 0,
            ack: seg.seq + 1,
            flags: TcpFlags::RST_ACK,
            http: None,
            app: None,
        };
        self.tcp_reply((pkt.dst, seg.dst_port), (pkt.src, seg.src_port), rst, now)
    }

    /// Why a new session from `src` must be refused, if it must.
    fn vty_refusal(&self, iface: usize, src: Ipv4Addr, ssh: bool) -> Option<String> {
        let shell = self.ios_shell()?;
        let m = &shell.mgmt;
        let engine = self.engine()?;
        if engine.is_firewall() {
            if !engine.mgmt_host_allowed(iface, if ssh { SSH_PORT } else { TELNET_PORT }, src) {
                return Some("not in the telnet/ssh host list".into());
            }
        } else if !m.vty.transport.allows(ssh) {
            return Some(format!("transport input {}", m.vty.transport.keyword()));
        }
        if ssh && m.rsa_modulus.is_none() {
            return Some("no RSA key (SSH disabled)".into());
        }
        if let Some(acl) = &m.vty.access_class {
            if engine.acl_lines(acl).is_some_and(|lines| !crate::acl::acl_permits(lines, src)) {
                return Some(format!("access-class {acl}"));
            }
        }
        if shell.mgmt_rt.sessions.len() >= VTY_LINES {
            return Some("all VTY lines busy".into());
        }
        None
    }

    /// A TCP segment for port 23 or 22.
    fn vty_segment(&mut self, iface: usize, pkt: Ipv4Packet, now: u64) -> Vec<Action> {
        let IpPayload::Tcp(seg) = &pkt.payload else { return Vec::new() };
        let seg = seg.clone();
        let peer = (pkt.src, seg.src_port);
        let local = (pkt.dst, seg.dst_port);
        let ssh = seg.dst_port == SSH_PORT;
        let index = self.session_index(peer);

        if seg.flags.rst {
            if let (Some(i), Some(shell)) = (index, self.ios_shell_mut()) {
                shell.mgmt_rt.sessions.remove(i);
            }
            return Vec::new();
        }
        if seg.flags.syn && !seg.flags.ack {
            if index.is_some() {
                return Vec::new();
            }
            if let Some(why) = self.vty_refusal(iface, pkt.src, ssh) {
                let mut actions = self.refuse(&pkt, &seg, now);
                let proto = if ssh { "SSH" } else { "Telnet" };
                actions.push(Action::Log(format!("%SEC_LOGIN-4-REFUSED: {proto} connection from {} refused ({why})", pkt.src)));
                return actions;
            }
            let Some(shell) = self.ios_shell_mut() else { return Vec::new() };
            let used: Vec<u8> = shell.mgmt_rt.sessions.iter().map(|s| s.line).collect();
            let line = (0..VTY_LINES as u8).find(|l| !used.contains(l)).unwrap_or(0);
            shell.mgmt_rt.sessions.push(VtySession {
                line,
                peer,
                local,
                iface,
                ssh: ssh.then_some(SshStage::Version),
                established: false,
                seq: 1,
                ack: seg.seq + 1,
                cli: CliState {
                    origin: Origin::Vty { line, peer: pkt.src, user: None, ssh },
                    ..Default::default()
                },
                last_activity: now,
                since: now,
            });
            let syn_ack = TcpSegment {
                src_port: local.1,
                dst_port: peer.1,
                seq: 0,
                ack: seg.seq + 1,
                flags: TcpFlags::SYN_ACK,
                http: None,
                app: None,
            };
            return self.tcp_reply(local, peer, syn_ack, now);
        }
        let Some(i) = index else {
            // Not ours (a stale session): reset it.
            return if seg.flags.fin || seg.app.is_some() { self.refuse(&pkt, &seg, now) } else { Vec::new() };
        };
        if seg.flags.fin {
            if let Some(shell) = self.ios_shell_mut() {
                shell.mgmt_rt.sessions.remove(i);
                if shell.mgmt_rt.output_owner == Some(peer) {
                    shell.mgmt_rt.output_owner = None;
                }
            }
            let ack = TcpSegment {
                src_port: local.1,
                dst_port: peer.1,
                seq: 0,
                ack: seg.seq + 1,
                flags: TcpFlags::ACK,
                http: None,
                app: None,
            };
            return self.tcp_reply(local, peer, ack, now);
        }
        let len = seg.app.as_ref().map(|a| a.len() as u32).unwrap_or(0);
        let first_ack;
        {
            let Some(shell) = self.ios_shell_mut() else { return Vec::new() };
            let s = &mut shell.mgmt_rt.sessions[i];
            s.ack = seg.seq + len;
            s.last_activity = now;
            first_ack = !s.established;
            s.established = true;
        }
        match seg.app {
            None if first_ack && !ssh => self.telnet_greeting(peer, now),
            None => Vec::new(),
            Some(TcpApp::Telnet(msg)) => self.session_input(peer, msg, now),
            Some(TcpApp::Ssh(msg)) => self.ssh_input(peer, msg, now),
        }
    }

    /// Sends one message on a session (and advances its sequence number).
    fn session_send(&mut self, peer: (Ipv4Addr, u16), app: TcpApp, fin: bool, now: u64) -> Vec<Action> {
        let Some(i) = self.session_index(peer) else { return Vec::new() };
        let Some(shell) = self.ios_shell_mut() else { return Vec::new() };
        let s = &mut shell.mgmt_rt.sessions[i];
        let seg = TcpSegment {
            src_port: s.local.1,
            dst_port: s.peer.1,
            seq: s.seq,
            ack: s.ack,
            flags: if fin { TcpFlags::FIN_PSH_ACK } else { TcpFlags::PSH_ACK },
            http: None,
            app: Some(app),
        };
        s.seq += seg.app.as_ref().map(|a| a.len() as u32).unwrap_or(0);
        let local = s.local;
        if fin {
            shell.mgmt_rt.sessions.remove(i);
            if shell.mgmt_rt.output_owner == Some(peer) {
                shell.mgmt_rt.output_owner = None;
            }
        }
        self.tcp_reply(local, peer, seg, now)
    }

    /// Terminal output, wrapped for Telnet or SSH.
    fn session_output(&mut self, peer: (Ipv4Addr, u16), text: String, prompt: String, hidden: bool, fin: bool, now: u64) -> Vec<Action> {
        let Some(i) = self.session_index(peer) else { return Vec::new() };
        let ssh = self.ios_shell().is_some_and(|s| s.mgmt_rt.sessions[i].ssh.is_some());
        let msg = TermMsg::Output { text, prompt, hidden };
        let app = if ssh { TcpApp::Ssh(SshMsg::Data(msg)) } else { TcpApp::Telnet(msg) };
        self.session_send(peer, app, fin, now)
    }

    fn vty_close(&mut self, peer: (Ipv4Addr, u16), text: String, now: u64) -> Vec<Action> {
        self.session_output(peer, text, String::new(), false, true, now)
    }

    fn banner(&self) -> String {
        match self.mgmt_config().and_then(|m| m.banner_motd.clone()) {
            Some(b) => format!("{b}\n"),
            None => String::new(),
        }
    }

    /// First output of a Telnet session: banner and login prompt.
    fn telnet_greeting(&mut self, peer: (Ipv4Addr, u16), now: u64) -> Vec<Action> {
        let Some(m) = self.mgmt_config().cloned() else { return Vec::new() };
        let mut text = self.banner();
        let pending = match (m.vty.login, &m.vty.password) {
            (Login::None, _) => Pending::None,
            (Login::Local, _) => Pending::Username { tries: 0 },
            (Login::Line, Some(_)) => Pending::Password { user: None, tries: 0 },
            (Login::Line, None) => {
                text.push_str("\nPassword required, but none set\n");
                return self.vty_close(peer, text, now);
            }
        };
        if !pending.is_none() {
            text.push_str("\nUser Access Verification\n\n");
        }
        self.with_session(peer, |node| {
            if let Some(shell) = node.ios_shell_mut() {
                shell.cli.pending = pending;
            }
        });
        let (prompt, hidden) = self.session_prompt(peer);
        self.session_output(peer, text, prompt, hidden, false, now)
    }

    /// Runs `f` with the session's command line state swapped in.
    fn with_session<T>(&mut self, peer: (Ipv4Addr, u16), f: impl FnOnce(&mut Node) -> T) -> Option<T> {
        let i = self.session_index(peer)?;
        let shell = self.ios_shell_mut()?;
        let mut state = std::mem::take(&mut shell.mgmt_rt.sessions[i].cli);
        shell.swap_cli(&mut state);
        let result = f(self);
        let shell = self.ios_shell_mut()?;
        shell.swap_cli(&mut state);
        if let Some(i) = shell.mgmt_rt.sessions.iter().position(|s| s.peer == peer) {
            shell.mgmt_rt.sessions[i].cli = state;
        }
        Some(result)
    }

    fn session_prompt(&mut self, peer: (Ipv4Addr, u16)) -> (String, bool) {
        self.with_session(peer, |node| {
            let hidden = node.ios_shell().is_some_and(|s| s.cli.pending.hidden());
            (node.prompt(), hidden)
        })
        .unwrap_or_default()
    }

    /// A line (or Ctrl+C) from a session's terminal.
    fn session_input(&mut self, peer: (Ipv4Addr, u16), msg: TermMsg, now: u64) -> Vec<Action> {
        let line = match msg {
            TermMsg::Line(l) => l,
            TermMsg::Break => {
                let actions = self.with_session(peer, |node| node.interrupt()).unwrap_or_default();
                return self.capture_session_output(peer, actions, now);
            }
            TermMsg::Output { .. } => return Vec::new(),
        };
        let outcome = self.with_session(peer, |node| node.cli_line(&line, now));
        let Some(outcome) = outcome else { return Vec::new() };
        self.capture_session_output(peer, outcome, now)
    }

    /// Splits the actions of a session's command into terminal output
    /// (sent to the client with the next prompt) and everything else.
    fn capture_session_output(&mut self, peer: (Ipv4Addr, u16), actions: Vec<Action>, now: u64) -> Vec<Action> {
        let mut text = String::new();
        let mut rest = Vec::new();
        for a in actions {
            match a {
                Action::Console(t) => text.push_str(&t),
                Action::ConsoleStateChanged | Action::ClearConsole => {}
                other => rest.push(other),
            }
        }
        let close = self
            .with_session(peer, |node| node.ios_shell_mut().map(|s| std::mem::take(&mut s.cli.close)).unwrap_or(false))
            .unwrap_or(false);
        if close {
            rest.extend(self.vty_close(peer, text, now));
            return rest;
        }
        // A command that keeps running (ping) sends its output later.
        if self.is_busy() {
            if let Some(shell) = self.ios_shell_mut() {
                shell.mgmt_rt.output_owner = Some(peer);
            }
            rest.extend(self.session_output(peer, text, String::new(), false, false, now));
            return rest;
        }
        let (prompt, hidden) = self.session_prompt(peer);
        rest.extend(self.session_output(peer, text, prompt, hidden, false, now));
        rest
    }

    /// Output of a running remote command; `done` adds the prompt.
    fn vty_output_to(&mut self, peer: (Ipv4Addr, u16), text: String, done: bool, now: u64) -> Vec<Action> {
        if self.session_index(peer).is_none() {
            return Vec::new();
        }
        let (prompt, hidden) = if done { self.session_prompt(peer) } else { (String::new(), false) };
        self.session_output(peer, text, prompt, hidden, false, now)
    }

    fn ssh_input(&mut self, peer: (Ipv4Addr, u16), msg: SshMsg, now: u64) -> Vec<Action> {
        let Some(i) = self.session_index(peer) else { return Vec::new() };
        let stage = self.ios_shell().and_then(|s| s.mgmt_rt.sessions[i].ssh);
        let set = |node: &mut Node, stage: SshStage| {
            if let Some(shell) = node.ios_shell_mut() {
                if let Some(s) = shell.mgmt_rt.sessions.iter_mut().find(|s| s.peer == peer) {
                    s.ssh = Some(stage);
                }
            }
        };
        match (stage, msg) {
            (Some(SshStage::Version), SshMsg::Version(v)) => {
                if self.mgmt_config().and_then(|m| m.ssh_version) == Some(2) && !v.starts_with("SSH-2.0") {
                    return self.vty_close(peer, "Protocol major versions differ.\n".into(), now);
                }
                set(self, SshStage::KexInit);
                self.session_send(peer, TcpApp::Ssh(SshMsg::Version(SSH_SERVER_VERSION.into())), false, now)
            }
            (Some(SshStage::KexInit), SshMsg::KexInit) => {
                set(self, SshStage::KexDh);
                self.session_send(peer, TcpApp::Ssh(SshMsg::KexInit), false, now)
            }
            (Some(SshStage::KexDh), SshMsg::KexDhInit) => {
                set(self, SshStage::NewKeys);
                self.session_send(peer, TcpApp::Ssh(SshMsg::KexDhReply), false, now)
            }
            (Some(SshStage::NewKeys), SshMsg::NewKeys) => {
                set(self, SshStage::Auth { tries: 0 });
                self.session_send(peer, TcpApp::Ssh(SshMsg::NewKeys), false, now)
            }
            (Some(SshStage::Auth { tries }), SshMsg::UserAuth { user, password }) => {
                let m = self.mgmt_config().cloned().unwrap_or_default();
                let engine_is_fw = self.engine().is_some_and(|e| e.is_firewall());
                // SSH needs local users (`login local`; the firewall always uses them).
                let ok = (m.vty.login == Login::Local || engine_is_fw)
                    && m.user(&user).is_some_and(|u| u.password == password);
                if !ok {
                    let tries = tries + 1;
                    let mut actions = vec![Action::Log(format!(
                        "%SEC_LOGIN-4-LOGIN_FAILED: Login Failed [user: {user}] [Source: {}] [localport: 22] [Reason: Login Authentication Failed]",
                        peer.0
                    ))];
                    if tries >= LOGIN_TRIES {
                        actions.extend(self.vty_close(peer, "% Authentication failed.\n".into(), now));
                        return actions;
                    }
                    set(self, SshStage::Auth { tries });
                    actions.extend(self.session_send(peer, TcpApp::Ssh(SshMsg::AuthResult(false)), false, now));
                    return actions;
                }
                set(self, SshStage::Open);
                let privilege = m.user(&user).map(|u| u.privilege).unwrap_or(1);
                self.with_session(peer, |node| {
                    if let Some(shell) = node.ios_shell_mut() {
                        if let Origin::Vty { user: u, .. } = &mut shell.cli.origin {
                            *u = Some(user.clone());
                        }
                        shell.mode = if privilege >= 15 { CliMode::PrivExec } else { CliMode::UserExec };
                    }
                });
                let mut actions = vec![Action::Log(format!(
                    "%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: {user}] [Source: {}] [localport: 22]",
                    peer.0
                ))];
                actions.extend(self.session_send(peer, TcpApp::Ssh(SshMsg::AuthResult(true)), false, now));
                let banner = self.banner();
                let (prompt, hidden) = self.session_prompt(peer);
                actions.extend(self.session_output(peer, banner, prompt, hidden, false, now));
                actions
            }
            (Some(SshStage::Open), SshMsg::Data(t)) => self.session_input(peer, t, now),
            _ => Vec::new(),
        }
    }

    /// Runs one line through the device's command line (console or the
    /// session swapped in), returning everything it did.
    pub fn cli_line(&mut self, line: &str, now: u64) -> Vec<Action> {
        match self {
            Node::Router(r) => {
                r.rt.now_ms = now;
                let outcome = crate::cli::console_input(r, line, now);
                r.finish_actions(outcome.actions)
            }
            Node::Switch(s) => {
                let outcome = crate::cli::console_input(s, line, now);
                outcome.actions
            }
            Node::Pc(_) => Vec::new(),
        }
    }

}

/// `show users`.
pub fn show_users(shell: &IosShell, now: u64) -> String {
    {
        let mut out = String::from("    Line       User       Host(s)              Idle       Location\n");
        let here = match &shell.cli.origin {
            Origin::Console => None,
            Origin::Vty { line, .. } => Some(*line),
        };
        let star = |me: bool| if me { "*" } else { " " };
        let _ = writeln!(out, "{}  0 con 0                idle                 00:00:00", star(here.is_none()));
        for s in &shell.mgmt_rt.sessions {
            // The session running this command has its state swapped in.
            let user = match &shell.cli.origin {
                Origin::Vty { line, user, .. } if *line == s.line => user.as_deref().unwrap_or(""),
                _ => s.user().unwrap_or(""),
            };
            let idle = crate::router::hms(now.saturating_sub(s.last_activity));
            let proto = if s.ssh.is_some() { "ssh" } else { "telnet" };
            let _ = writeln!(
                out,
                "{}{:>3} vty {}     {:<11}idle ({proto})        {idle}   {}",
                star(here == Some(s.line)),
                s.line + 2,
                s.line,
                user,
                s.peer.0
            );
        }
        out
    }
}

/// `show ip ssh` / `show ssh`.
pub fn show_ssh(shell: &IosShell, sessions_only: bool) -> String {
    {
        let m = &shell.mgmt;
        let mut out = String::new();
        if !sessions_only {
            match m.rsa_modulus {
                Some(bits) => {
                    let version = match m.ssh_version {
                        Some(2) => "2.0",
                        Some(1) => "1.5",
                        _ => "1.99",
                    };
                    let _ = writeln!(out, "SSH Enabled - version {version}");
                    let _ = writeln!(out, "Authentication timeout: 120 secs; Authentication retries: 3");
                    let _ = writeln!(out, "Minimum expected Diffie Hellman key size : 1024 bits");
                    let _ = writeln!(out, "IOS Keys in SECSH format(ssh-rsa, base64 encoded): {bits} bits");
                }
                None => out.push_str("SSH Disabled - version 1.99\n%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).\n"),
            }
            return out;
        }
        out.push_str("Connection Version Mode Encryption  Hmac         State                 Username\n");
        let mut n = 0;
        for s in shell.mgmt_rt.sessions.iter().filter(|s| s.ssh.is_some()) {
            let state = if s.ssh == Some(SshStage::Open) { "Session started" } else { "Negotiating" };
            for mode in ["IN ", "OUT"] {
                let user = match &shell.cli.origin {
                    Origin::Vty { line, user, .. } if *line == s.line => user.as_deref().unwrap_or(""),
                    _ => s.user().unwrap_or(""),
                };
                let _ = writeln!(out, "{:<11}2.0     {mode}  aes128-ctr  hmac-sha2-256 {state:<22}{user}", s.line);
            }
            n += 1;
        }
        if n == 0 {
            out = "%No SSHv2 server connections running.\n".into();
        }
        out
    }
}

/// Whether `ip` is in the network of `addr`/`mask` (helper for host lists).
pub fn in_network(ip: Ipv4Addr, network: Ipv4Addr, mask: Ipv4Addr) -> bool {
    addr::network(ip, mask) == addr::network(network, mask)
}
