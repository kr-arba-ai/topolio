//! What Telnet and SSH sessions carry over TCP (ports 23 and 22).
//!
//! The simulation does not send bytes: a client sends whole lines (what
//! the user typed before Enter) and the server answers with the output of
//! the command and the prompt to show next. That is enough to drive a
//! remote command line and to show in the packet list what a session
//! exposes on the wire:
//!
//! * Telnet sends everything in clear text, passwords included, so the
//!   packet details show them.
//! * SSH first agrees on keys (version strings, key exchange, new keys)
//!   and from then on every packet is encrypted: the details only show
//!   "Encrypted packet" and a length.
//!
//! The server side lives in `mgmt.rs`, the client (a PC's `telnet` and
//! `ssh` commands) in `pc/remote.rs`.

use crate::events::{Layer, PacketKind};

/// SSH identification string both sides send first.
pub const SSH_SERVER_VERSION: &str = "SSH-2.0-Topolio_SSH_1.0";
pub const SSH_CLIENT_VERSION: &str = "SSH-2.0-Topolio_PC_SSH_1.0";

/// Terminal traffic inside a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TermMsg {
    /// Client → server: a line the user typed (sent on Enter).
    Line(String),
    /// Client → server: Ctrl+C.
    Break,
    /// Server → client: output, then the prompt to show. `hidden`: the
    /// next line is a password (not echoed).
    Output { text: String, prompt: String, hidden: bool },
}

impl TermMsg {
    fn len(&self) -> u64 {
        match self {
            TermMsg::Line(l) => l.len() as u64 + 2,
            TermMsg::Break => 2,
            TermMsg::Output { text, prompt, .. } => (text.len() + prompt.len()) as u64,
        }
    }

    /// What a packet analyzer shows of a Telnet segment.
    fn wire_text(&self) -> String {
        match self {
            TermMsg::Line(l) => format!("{l}\\r\\n"),
            TermMsg::Break => "^C".into(),
            TermMsg::Output { text, prompt, .. } => format!("{text}{prompt}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshMsg {
    /// Protocol version exchange (clear text).
    Version(String),
    /// Algorithm negotiation (clear text).
    KexInit,
    /// Diffie-Hellman key exchange (clear text public values).
    KexDhInit,
    KexDhReply,
    /// From here on everything is encrypted.
    NewKeys,
    /// Encrypted: user name and password.
    UserAuth { user: String, password: String },
    /// Encrypted: whether the password was accepted.
    AuthResult(bool),
    /// Encrypted terminal traffic.
    Data(TermMsg),
}

impl SshMsg {
    fn encrypted(&self) -> bool {
        matches!(self, SshMsg::UserAuth { .. } | SshMsg::AuthResult(_) | SshMsg::Data(_))
    }

    fn len(&self) -> u64 {
        match self {
            SshMsg::Version(v) => v.len() as u64 + 2,
            SshMsg::KexInit => 1024,
            SshMsg::KexDhInit => 144,
            SshMsg::KexDhReply => 720,
            SshMsg::NewKeys => 16,
            SshMsg::UserAuth { user, password } => 64 + (user.len() + password.len()) as u64,
            SshMsg::AuthResult(_) => 32,
            // Padded to the cipher block size.
            SshMsg::Data(t) => (t.len() + 36).div_ceil(16) * 16,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpApp {
    Telnet(TermMsg),
    Ssh(SshMsg),
}

impl TcpApp {
    pub fn kind(&self) -> PacketKind {
        match self {
            TcpApp::Telnet(_) => PacketKind::Telnet,
            TcpApp::Ssh(_) => PacketKind::Ssh,
        }
    }

    /// Bytes on the wire (for sequence numbers and byte counters).
    pub fn len(&self) -> u64 {
        match self {
            TcpApp::Telnet(t) => t.len(),
            TcpApp::Ssh(s) => s.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn summary(&self, from_server: bool) -> String {
        let side = if from_server { "Server" } else { "Client" };
        match self {
            TcpApp::Telnet(t) => {
                let text = t.wire_text().replace('\n', "\\n");
                let short: String = text.chars().take(60).collect();
                let more = if text.chars().count() > 60 { "…" } else { "" };
                format!("Telnet Data: \"{short}{more}\"")
            }
            TcpApp::Ssh(s) if s.encrypted() => format!("{side}: Encrypted packet (len={})", s.len()),
            TcpApp::Ssh(SshMsg::Version(v)) => format!("{side}: Protocol ({v})"),
            TcpApp::Ssh(SshMsg::KexInit) => format!("{side}: Key Exchange Init"),
            TcpApp::Ssh(SshMsg::KexDhInit) => "Client: Diffie-Hellman Key Exchange Init".into(),
            TcpApp::Ssh(SshMsg::KexDhReply) => "Server: Diffie-Hellman Key Exchange Reply".into(),
            TcpApp::Ssh(_) => format!("{side}: New Keys"),
        }
    }

    pub fn layer(&self) -> Layer {
        match self {
            TcpApp::Telnet(t) => {
                let mut layer = Layer::new("Telnet").field("Data", t.wire_text());
                if let TermMsg::Line(_) = t {
                    layer = layer.field("Note", "평문 전송: 비밀번호도 그대로 보입니다");
                }
                layer
            }
            TcpApp::Ssh(s) if s.encrypted() => Layer::new("SSH Protocol")
                .field("Packet", "Encrypted packet")
                .field("Length", s.len())
                .field("MAC", "hmac-sha2-256 (내용은 암호화되어 보이지 않습니다)"),
            TcpApp::Ssh(SshMsg::Version(v)) => Layer::new("SSH Protocol").field("Protocol", v),
            TcpApp::Ssh(SshMsg::KexInit) => Layer::new("SSH Protocol")
                .field("Message code", "Key Exchange Init (20)")
                .field("kex_algorithms", "diffie-hellman-group14-sha256")
                .field("server_host_key_algorithms", "ssh-rsa")
                .field("encryption_algorithms", "aes128-ctr,aes256-ctr")
                .field("mac_algorithms", "hmac-sha2-256"),
            TcpApp::Ssh(SshMsg::KexDhInit) => {
                Layer::new("SSH Protocol").field("Message code", "Diffie-Hellman Key Exchange Init (30)").field("e", "(client public value)")
            }
            TcpApp::Ssh(SshMsg::KexDhReply) => Layer::new("SSH Protocol")
                .field("Message code", "Diffie-Hellman Key Exchange Reply (31)")
                .field("Host key", "ssh-rsa (server RSA key)")
                .field("f", "(server public value)"),
            TcpApp::Ssh(_) => Layer::new("SSH Protocol").field("Message code", "New Keys (21)"),
        }
    }
}
