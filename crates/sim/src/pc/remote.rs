//! The PC's Telnet and SSH clients (`telnet HOST`, `ssh -l USER HOST`).
//!
//! While a session is open the command prompt belongs to the remote
//! device: each line typed is sent to it and its output and prompt come
//! back (see `remote.rs` for what travels on the wire). The session ends
//! when the device closes it (`exit`, failed login, exec-timeout).

use super::Pc;
use crate::device::{Action, Timer};
use crate::packet::*;
use crate::remote::{SshMsg, TcpApp, TermMsg, SSH_CLIENT_VERSION};
use std::net::Ipv4Addr;

/// Wait for the server's SYN-ACK before trying again.
const CONNECT_RETRY_MS: u64 = 4000;
const CONNECT_TRIES: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteStage {
    /// SYN sent.
    Connecting,
    /// SSH: version and key exchange.
    KeyExchange,
    /// SSH: keys agreed, the user types the password.
    Password,
    /// SSH: password sent.
    Authenticating,
    Open,
}

#[derive(Clone, Debug)]
pub struct RemoteSession {
    pub server: Ipv4Addr,
    pub port: u16,
    pub src_port: u16,
    pub ssh: bool,
    pub user: String,
    pub stage: RemoteStage,
    pub tries: u8,
    /// Next sequence number we send, and what we acknowledge.
    pub seq: u32,
    pub ack: u32,
    /// Prompt sent by the device (or `Password: ` while logging in).
    pub prompt: String,
    /// The next line is a password: not echoed.
    pub hidden: bool,
    /// Waiting for the device's answer: input is ignored meanwhile.
    pub waiting: bool,
    pub generation: u64,
}

impl Pc {
    /// `telnet HOST [PORT]`.
    pub(super) fn telnet_command(&mut self, args: &[&str], actions: &mut Vec<Action>) {
        let Some(server) = args.first().and_then(|a| a.parse::<Ipv4Addr>().ok()) else {
            say(actions, "Usage: telnet IP-ADDRESS [PORT]\n\n");
            return;
        };
        let port = match args.get(1) {
            Some(p) => match p.parse() {
                Ok(p) => p,
                Err(_) => return say(actions, "Invalid port number.\n\n"),
            },
            None => TELNET_PORT,
        };
        self.remote_connect(server, port, false, String::new(), actions);
    }

    /// `ssh -l USER HOST`.
    pub(super) fn ssh_command(&mut self, args: &[&str], actions: &mut Vec<Action>) {
        let (user, host) = match args {
            ["-l", user, host] => (user.to_string(), *host),
            [user_at_host] if user_at_host.contains('@') => {
                let (u, h) = user_at_host.split_once('@').unwrap_or_default();
                (u.to_string(), h)
            }
            _ => return say(actions, "Usage: ssh -l USERNAME IP-ADDRESS\n\n"),
        };
        let Ok(server) = host.parse::<Ipv4Addr>() else {
            return say(actions, "Usage: ssh -l USERNAME IP-ADDRESS\n\n");
        };
        if user.is_empty() {
            return say(actions, "Usage: ssh -l USERNAME IP-ADDRESS\n\n");
        }
        self.remote_connect(server, SSH_PORT, true, user, actions);
    }

    fn remote_connect(&mut self, server: Ipv4Addr, port: u16, ssh: bool, user: String, actions: &mut Vec<Action>) {
        if self.addr().is_none() {
            return say(actions, "% No IP address configured on this PC.\n\n");
        }
        say(actions, &format!("Trying {server} ..."));
        let src_port = self.next_port();
        self.rt.remote_generation += 1;
        self.rt.remote = Some(RemoteSession {
            server,
            port,
            src_port,
            ssh,
            user,
            stage: RemoteStage::Connecting,
            tries: 0,
            seq: 0,
            ack: 0,
            prompt: String::new(),
            hidden: false,
            waiting: true,
            generation: self.rt.remote_generation,
        });
        self.remote_syn(actions);
    }

    fn remote_syn(&mut self, actions: &mut Vec<Action>) {
        let Some(s) = self.rt.remote.as_mut() else { return };
        s.tries += 1;
        let (server, seg, generation) = (
            s.server,
            TcpSegment { src_port: s.src_port, dst_port: s.port, seq: 0, ack: 0, flags: TcpFlags::SYN, http: None, app: None },
            s.generation,
        );
        self.send_tcp(server, seg, actions);
        actions.push(Action::Schedule { delay_ms: CONNECT_RETRY_MS, timer: Timer::RemoteStep { generation } });
    }

    /// The connection attempt timed out.
    pub(super) fn remote_step(&mut self, generation: u64, actions: &mut Vec<Action>) {
        let Some(s) = &self.rt.remote else { return };
        if s.generation != generation || s.stage != RemoteStage::Connecting {
            return;
        }
        if s.tries < CONNECT_TRIES {
            return self.remote_syn(actions);
        }
        self.rt.remote = None;
        say(actions, "\n% Connection timed out; remote host not responding\n\n");
        actions.push(Action::ConsoleStateChanged);
    }

    /// Sends a message on the open connection.
    fn remote_send(&mut self, app: Option<TcpApp>, flags: TcpFlags, actions: &mut Vec<Action>) {
        let Some(s) = self.rt.remote.as_mut() else { return };
        let len = app.as_ref().map(|a| a.len() as u32).unwrap_or(0);
        let seg = TcpSegment { src_port: s.src_port, dst_port: s.port, seq: s.seq, ack: s.ack, flags, http: None, app };
        s.seq += len;
        let server = s.server;
        self.send_tcp(server, seg, actions);
    }

    fn remote_ssh(&mut self, msg: SshMsg, actions: &mut Vec<Action>) {
        self.remote_send(Some(TcpApp::Ssh(msg)), TcpFlags::PSH_ACK, actions);
    }

    /// A TCP segment from the server of the open session. False when it
    /// is not for the session.
    pub(super) fn remote_segment(&mut self, from: Ipv4Addr, seg: &TcpSegment, actions: &mut Vec<Action>) -> bool {
        let Some(s) = self.rt.remote.clone() else { return false };
        if from != s.server || seg.src_port != s.port || seg.dst_port != s.src_port {
            return false;
        }
        if seg.flags.rst {
            self.rt.remote = None;
            if s.stage == RemoteStage::Connecting {
                say(actions, "\n% Connection refused by remote host\n\n");
            } else {
                say(actions, &format!("\n[Connection to {} closed by foreign host]\n\n", s.server));
            }
            actions.push(Action::ConsoleStateChanged);
            return true;
        }
        let len = seg.app.as_ref().map(|a| a.len() as u32).unwrap_or(0);
        if let Some(r) = self.rt.remote.as_mut() {
            r.ack = seg.seq + len + u32::from(seg.flags.syn || seg.flags.fin);
        }
        if s.stage == RemoteStage::Connecting {
            if seg.flags.syn && seg.flags.ack {
                if let Some(r) = self.rt.remote.as_mut() {
                    r.seq = 1;
                    r.stage = if s.ssh { RemoteStage::KeyExchange } else { RemoteStage::Open };
                }
                self.remote_send(None, TcpFlags::ACK, actions);
                say(actions, "Open\n");
                if s.ssh {
                    self.remote_ssh(SshMsg::Version(SSH_CLIENT_VERSION.into()), actions);
                }
            }
            return true;
        }
        match &seg.app {
            Some(TcpApp::Telnet(TermMsg::Output { text, prompt, hidden }))
            | Some(TcpApp::Ssh(SshMsg::Data(TermMsg::Output { text, prompt, hidden }))) => {
                say(actions, text);
                if let Some(r) = self.rt.remote.as_mut() {
                    r.prompt = prompt.clone();
                    r.hidden = *hidden;
                    // An output without a prompt: a command (ping) is still running.
                    r.waiting = prompt.is_empty() && !seg.flags.fin;
                    r.stage = RemoteStage::Open;
                }
            }
            Some(TcpApp::Ssh(msg)) => match msg {
                SshMsg::Version(_) => self.remote_ssh(SshMsg::KexInit, actions),
                SshMsg::KexInit => self.remote_ssh(SshMsg::KexDhInit, actions),
                SshMsg::KexDhReply => self.remote_ssh(SshMsg::NewKeys, actions),
                SshMsg::NewKeys => {
                    if let Some(r) = self.rt.remote.as_mut() {
                        r.stage = RemoteStage::Password;
                        r.prompt = "Password: ".into();
                        r.hidden = true;
                        r.waiting = false;
                    }
                }
                SshMsg::AuthResult(false) => {
                    say(actions, "% Authentication failed. Try again.\n");
                    if let Some(r) = self.rt.remote.as_mut() {
                        r.stage = RemoteStage::Password;
                        r.waiting = false;
                    }
                }
                SshMsg::AuthResult(true) => {
                    if let Some(r) = self.rt.remote.as_mut() {
                        r.stage = RemoteStage::Open;
                        r.hidden = false;
                        r.prompt.clear();
                    }
                }
                _ => {}
            },
            _ => {}
        }
        if seg.flags.fin {
            self.remote_send(None, TcpFlags::ACK, actions);
            self.rt.remote = None;
            say(actions, &format!("\n[Connection to {} closed by foreign host]\n\n", s.server));
        } else if seg.app.is_some() {
            self.remote_send(None, TcpFlags::ACK, actions);
        }
        actions.push(Action::ConsoleStateChanged);
        true
    }

    /// A line typed while a session is open.
    pub(super) fn remote_input(&mut self, line: &str, actions: &mut Vec<Action>) {
        let Some(s) = self.rt.remote.clone() else { return };
        if s.waiting {
            return;
        }
        // The device echoes what it receives; only the client's own
        // password prompt (SSH) is printed here.
        if s.stage == RemoteStage::Password {
            say(actions, &format!("{}\n", s.prompt));
        }
        if let Some(r) = self.rt.remote.as_mut() {
            r.waiting = true;
        }
        let msg = TermMsg::Line(line.to_string());
        match s.stage {
            RemoteStage::Password => {
                if let Some(r) = self.rt.remote.as_mut() {
                    r.stage = RemoteStage::Authenticating;
                }
                self.remote_ssh(SshMsg::UserAuth { user: s.user.clone(), password: line.to_string() }, actions);
            }
            RemoteStage::Open if s.ssh => self.remote_ssh(SshMsg::Data(msg), actions),
            RemoteStage::Open => self.remote_send(Some(TcpApp::Telnet(msg)), TcpFlags::PSH_ACK, actions),
            _ => {}
        }
        actions.push(Action::ConsoleStateChanged);
    }

    /// Ctrl+C: interrupts the remote command, or gives up connecting.
    pub(super) fn remote_interrupt(&mut self, actions: &mut Vec<Action>) {
        let Some(s) = self.rt.remote.clone() else { return };
        match s.stage {
            RemoteStage::Open => {
                let msg = TermMsg::Break;
                if s.ssh {
                    self.remote_ssh(SshMsg::Data(msg), actions);
                } else {
                    self.remote_send(Some(TcpApp::Telnet(msg)), TcpFlags::PSH_ACK, actions);
                }
            }
            _ => {
                self.remote_send(None, TcpFlags::RST_ACK, actions);
                self.rt.remote = None;
                say(actions, "^C\n\n");
            }
        }
        actions.push(Action::ConsoleStateChanged);
    }

    /// Prompt while a session is open.
    pub(super) fn remote_prompt(&self) -> Option<String> {
        self.rt.remote.as_ref().map(|s| s.prompt.clone())
    }

    /// The prompt asks for a password (the client does not echo it).
    pub fn console_hidden(&self) -> bool {
        self.rt.remote.as_ref().is_some_and(|s| s.hidden)
    }
}

fn say(actions: &mut Vec<Action>, text: &str) {
    actions.push(Action::Console(text.to_string()));
}

