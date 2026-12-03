//! Frames and packets that travel over cables.

use crate::addr::MacAddr;
use crate::events::{Layer, PacketKind};
use std::net::Ipv4Addr;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_DOT1Q: u16 = 0x8100;
/// IEEE slow protocols (LACP).
pub const ETHERTYPE_SLOW: u16 = 0x8809;
pub const HSRP_PORT: u16 = 1985;
/// HSRP hellos go to "all routers" with TTL 1.
pub const ALL_ROUTERS_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
pub const DEFAULT_TTL: u8 = 255;
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DNS_PORT: u16 = 53;
pub const HTTP_PORT: u16 = 80;
pub const SSH_PORT: u16 = 22;
pub const TELNET_PORT: u16 = 23;
pub const SNMP_PORT: u16 = 161;
pub const SYSLOG_PORT: u16 = 514;
pub const NTP_PORT: u16 = 123;
pub const RIP_PORT: u16 = 520;
/// IKE / ISAKMP (IPsec key exchange).
pub const ISAKMP_PORT: u16 = 500;
/// IP protocol number of OSPF (it does not ride on UDP or TCP).
pub const OSPF_PROTOCOL: u8 = 89;
/// OSPF hellos and flooding on broadcast networks ("all SPF routers").
pub const ALL_SPF_ROUTERS_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
/// RIP version 2 updates ("all RIP routers").
pub const ALL_RIP_ROUTERS_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);
/// First port a host picks for its own side of a conversation.
pub const EPHEMERAL_PORT_BASE: u16 = 1025;

#[derive(Clone, Debug)]
pub struct Frame {
    pub src: MacAddr,
    pub dst: MacAddr,
    /// 802.1Q VLAN tag. Only set on trunk links.
    pub vlan: Option<u16>,
    pub payload: FramePayload,
}

impl Frame {
    /// An untagged frame.
    pub fn new(src: MacAddr, dst: MacAddr, payload: FramePayload) -> Self {
        Frame { src, dst, vlan: None, payload }
    }
}

#[derive(Clone, Debug)]
pub enum FramePayload {
    Arp(ArpPacket),
    Ipv4(Ipv4Packet),
    /// Spanning tree bridge protocol data unit (802.3 + LLC, not EtherType).
    Bpdu(Bpdu),
    /// Link aggregation control (EtherChannel negotiation).
    Lacp(LacpPdu),
}

/// One side of an LACP conversation: who is talking about which port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LacpActor {
    /// System id: the switch's base MAC.
    pub system: MacAddr,
    /// Key: the channel group number (ports with the same key may bundle).
    pub key: u16,
    pub port: u16,
    /// `mode active` (sends on its own) rather than `passive`.
    pub active: bool,
    /// The port is in the bundle and passing traffic.
    pub in_sync: bool,
}

/// A LACP data unit: the sender's view of itself and of its partner.
#[derive(Clone, Debug)]
pub struct LacpPdu {
    pub actor: LacpActor,
    /// What the sender last heard from us; `None` before it heard anything.
    pub partner: Option<LacpActor>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HsrpState {
    Init,
    Listen,
    Speak,
    Standby,
    Active,
}

impl HsrpState {
    pub fn label(self) -> &'static str {
        match self {
            HsrpState::Init => "Init",
            HsrpState::Listen => "Listen",
            HsrpState::Speak => "Speak",
            HsrpState::Standby => "Standby",
            HsrpState::Active => "Active",
        }
    }

    fn number(self) -> u8 {
        match self {
            HsrpState::Init => 0,
            HsrpState::Listen => 2,
            HsrpState::Speak => 4,
            HsrpState::Standby => 8,
            HsrpState::Active => 16,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HsrpOp {
    Hello,
    /// "I have higher priority and preempt: I am taking over."
    Coup,
    /// "I am no longer active."
    Resign,
}

/// HSRP version 1 message (UDP 1985 to 224.0.0.2).
#[derive(Clone, Debug)]
pub struct HsrpMessage {
    pub op: HsrpOp,
    pub state: HsrpState,
    pub hello_secs: u8,
    pub hold_secs: u8,
    pub priority: u8,
    pub group: u8,
    pub virtual_ip: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpduRole {
    Root,
    Designated,
    Alternate,
}

/// A spanning tree hello. `rstp` selects the RSTP format (version 2,
/// with port role and state flags) over classic 802.1D (version 0).
#[derive(Clone, Debug)]
pub struct Bpdu {
    pub rstp: bool,
    pub root_priority: u16,
    pub root: MacAddr,
    pub root_cost: u32,
    pub bridge_priority: u16,
    pub bridge: MacAddr,
    /// Port number on the sending bridge (priority 128).
    pub port: u16,
    pub role: BpduRole,
    pub forwarding: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArpOp {
    Request,
    Reply,
}

#[derive(Clone, Debug)]
pub struct ArpPacket {
    pub op: ArpOp,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

#[derive(Clone, Debug)]
pub struct Ipv4Packet {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub ttl: u8,
    pub payload: IpPayload,
}

#[derive(Clone, Debug)]
pub enum IpPayload {
    Icmp(IcmpMessage),
    Udp(UdpDatagram),
    Tcp(TcpSegment),
    /// OSPF rides directly on IP (protocol 89). See `ospf.rs`.
    Ospf(crate::ospf::OspfPacket),
    /// GRE (protocol 47): a whole IPv4 packet carried through a tunnel
    /// interface. See `tunnel.rs`.
    Gre(Box<Ipv4Packet>),
    /// IPsec ESP (protocol 50): an encrypted packet. See `crypto.rs`.
    Esp(crate::crypto::EspPacket),
}

/// A TCP segment. Sequence numbers are relative (start at 0), as packet
/// analyzers show them. Only HTTP rides on TCP in the simulation.
#[derive(Clone, Debug)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub http: Option<HttpMessage>,
    /// Terminal traffic of a Telnet or SSH session (see `remote.rs`).
    pub app: Option<crate::remote::TcpApp>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub psh: bool,
    pub fin: bool,
    pub rst: bool,
}

impl TcpFlags {
    pub const SYN: TcpFlags = TcpFlags { syn: true, ack: false, psh: false, fin: false, rst: false };
    pub const SYN_ACK: TcpFlags = TcpFlags { syn: true, ack: true, psh: false, fin: false, rst: false };
    pub const ACK: TcpFlags = TcpFlags { syn: false, ack: true, psh: false, fin: false, rst: false };
    pub const PSH_ACK: TcpFlags = TcpFlags { syn: false, ack: true, psh: true, fin: false, rst: false };
    pub const FIN_PSH_ACK: TcpFlags = TcpFlags { syn: false, ack: true, psh: true, fin: true, rst: false };
    pub const RST_ACK: TcpFlags = TcpFlags { syn: false, ack: true, psh: false, fin: false, rst: true };

    /// `SYN, ACK` style list, like packet analyzers print it.
    pub fn label(self) -> String {
        let names = [(self.fin, "FIN"), (self.syn, "SYN"), (self.rst, "RST"), (self.psh, "PSH"), (self.ack, "ACK")];
        names.iter().filter(|(on, _)| *on).map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
    }
}

/// An HTTP/1.0 message (one request, one response, then the connection closes).
#[derive(Clone, Debug)]
pub enum HttpMessage {
    Request { method: String, host: String, path: String },
    Response { status: u16, reason: String, body: String },
}

impl HttpMessage {
    /// Size on the wire, used for sequence/acknowledgement numbers.
    pub fn len(&self) -> u32 {
        let n = match self {
            HttpMessage::Request { method, host, path } => method.len() + path.len() + host.len() + 30,
            HttpMessage::Response { reason, body, .. } => reason.len() + body.len() + 60,
        };
        n as u32
    }
}

/// A DNS query or response (one question, at most one A record).
#[derive(Clone, Debug)]
pub struct DnsMessage {
    pub id: u16,
    pub response: bool,
    pub name: String,
    /// Responses: the address found, `None` with `NxDomain`.
    pub answer: Option<Ipv4Addr>,
    pub rcode: DnsRcode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsRcode {
    NoError,
    /// The name does not exist.
    NxDomain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtpMode {
    /// A client asking for the time (mode 3).
    Client,
    /// The server's answer (mode 4).
    Server,
}

/// An NTP message. Times are milliseconds since 1970-01-01 UTC (real NTP
/// counts seconds since 1900 with fractions; the idea is the same).
#[derive(Clone, Debug)]
pub struct NtpMessage {
    pub mode: NtpMode,
    /// 1 = the server has its own reference clock; 16 = not synchronized.
    pub stratum: u8,
    /// Client: when it sent the request (its own clock). Server: copied back.
    pub originate_ms: u64,
    /// Server: its clock when it sent the answer.
    pub transmit_ms: u64,
}

#[derive(Clone, Debug)]
pub struct UdpDatagram {
    pub src_port: u16,
    pub dst_port: u16,
    pub data: UdpData,
}

#[derive(Clone, Debug)]
pub enum UdpData {
    Dhcp(DhcpMessage),
    Hsrp(HsrpMessage),
    Dns(DnsMessage),
    Ntp(NtpMessage),
    /// RIP updates and requests (UDP 520). See `rip.rs`.
    Rip(crate::rip::RipMessage),
    /// IKE (ISAKMP) key exchange for IPsec (UDP 500). See `crypto.rs`.
    Isakmp(crate::crypto::IsakmpMessage),
    /// SNMP requests and responses (UDP 161). See `snmp.rs`.
    Snmp(crate::snmp::SnmpMessage),
    /// Log messages for a syslog server (UDP 514). See `syslog.rs`.
    Syslog(crate::syslog::SyslogMessage),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpOp {
    Discover,
    Offer,
    Request,
    Ack,
    Nak,
}

impl DhcpOp {
    pub fn label(self) -> &'static str {
        match self {
            DhcpOp::Discover => "DHCPDISCOVER",
            DhcpOp::Offer => "DHCPOFFER",
            DhcpOp::Request => "DHCPREQUEST",
            DhcpOp::Ack => "DHCPACK",
            DhcpOp::Nak => "DHCPNAK",
        }
    }

    fn number(self) -> u8 {
        match self {
            DhcpOp::Discover => 1,
            DhcpOp::Offer => 2,
            DhcpOp::Request => 3,
            DhcpOp::Ack => 5,
            DhcpOp::Nak => 6,
        }
    }
}

/// The DHCP fields the simulation uses (a real message has many more).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpMessage {
    pub op: DhcpOp,
    /// Transaction id chosen by the client.
    pub xid: u32,
    pub client_mac: MacAddr,
    /// Address offered / assigned to the client ("yiaddr").
    pub your_ip: Ipv4Addr,
    /// Option 54: the server that made the offer.
    pub server: Option<Ipv4Addr>,
    /// Option 50: the address the client asks for.
    pub requested: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IcmpType {
    EchoReply,
    DestinationUnreachable,
    EchoRequest,
    TimeExceeded,
}

impl IcmpType {
    pub fn number(self) -> u8 {
        match self {
            IcmpType::EchoReply => 0,
            IcmpType::DestinationUnreachable => 3,
            IcmpType::EchoRequest => 8,
            IcmpType::TimeExceeded => 11,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            IcmpType::EchoReply => "Echo Reply",
            IcmpType::DestinationUnreachable => "Destination Unreachable",
            IcmpType::EchoRequest => "Echo Request",
            IcmpType::TimeExceeded => "Time Exceeded",
        }
    }
}

/// For error messages (unreachable / time exceeded) `id` and `seq` carry the
/// values of the echo request that caused them. A real ICMP error quotes the
/// original datagram instead; this is the part of it ping needs.
#[derive(Clone, Debug)]
pub struct IcmpMessage {
    pub kind: IcmpType,
    pub id: u16,
    pub seq: u16,
}

impl Frame {
    pub fn kind(&self) -> PacketKind {
        match &self.payload {
            FramePayload::Arp(_) => PacketKind::Arp,
            FramePayload::Bpdu(_) => PacketKind::Stp,
            FramePayload::Lacp(_) => PacketKind::Lacp,
            FramePayload::Ipv4(p) => match &p.payload {
                IpPayload::Icmp(_) => PacketKind::Icmp,
                IpPayload::Udp(UdpDatagram { data: UdpData::Dhcp(_), .. }) => PacketKind::Dhcp,
                IpPayload::Udp(UdpDatagram { data: UdpData::Hsrp(_), .. }) => PacketKind::Hsrp,
                IpPayload::Udp(UdpDatagram { data: UdpData::Dns(_), .. }) => PacketKind::Dns,
                IpPayload::Udp(UdpDatagram { data: UdpData::Ntp(_), .. }) => PacketKind::Ntp,
                IpPayload::Udp(UdpDatagram { data: UdpData::Rip(_), .. }) => PacketKind::Rip,
                IpPayload::Ospf(_) => PacketKind::Ospf,
                IpPayload::Gre(_) => PacketKind::Gre,
                IpPayload::Esp(_) => PacketKind::Esp,
                IpPayload::Udp(UdpDatagram { data: UdpData::Isakmp(_), .. }) => PacketKind::Isakmp,
                IpPayload::Udp(UdpDatagram { data: UdpData::Snmp(_), .. }) => PacketKind::Snmp,
                IpPayload::Udp(UdpDatagram { data: UdpData::Syslog(_), .. }) => PacketKind::Syslog,
                IpPayload::Tcp(TcpSegment { http: Some(_), .. }) => PacketKind::Http,
                IpPayload::Tcp(TcpSegment { app: Some(app), .. }) => app.kind(),
                IpPayload::Tcp(TcpSegment { src_port: TELNET_PORT, .. } | TcpSegment { dst_port: TELNET_PORT, .. }) => PacketKind::Telnet,
                IpPayload::Tcp(TcpSegment { src_port: SSH_PORT, .. } | TcpSegment { dst_port: SSH_PORT, .. }) => PacketKind::Ssh,
                IpPayload::Tcp(_) => PacketKind::Tcp,
            },
        }
    }

    /// EtherType of the payload (BPDUs have none: they use 802.3 + LLC).
    pub fn ethertype(&self) -> Option<u16> {
        match self.payload {
            FramePayload::Arp(_) => Some(ETHERTYPE_ARP),
            FramePayload::Ipv4(_) => Some(ETHERTYPE_IPV4),
            FramePayload::Bpdu(_) => None,
            FramePayload::Lacp(_) => Some(ETHERTYPE_SLOW),
        }
    }

    /// One-line description for the event list.
    pub fn summary(&self) -> String {
        let text = match &self.payload {
            FramePayload::Arp(a) => match a.op {
                ArpOp::Request => format!("Who has {}? Tell {}", a.target_ip, a.sender_ip),
                ArpOp::Reply => format!("{} is at {}", a.sender_ip, a.sender_mac),
            },
            FramePayload::Ipv4(p) => p.summary(),
            FramePayload::Lacp(l) => format!(
                "LACPDU {} key {} port {} {}{}",
                l.actor.system,
                l.actor.key,
                l.actor.port,
                if l.actor.active { "active" } else { "passive" },
                if l.actor.in_sync { ", in sync" } else { "" }
            ),
            FramePayload::Bpdu(b) => format!(
                "{} root {} cost {}, {} port 128.{}",
                if b.rstp { "RSTP" } else { "STP" },
                b.root,
                b.root_cost,
                match b.role {
                    BpduRole::Root => "root",
                    BpduRole::Designated => "designated",
                    BpduRole::Alternate => "alternate",
                },
                b.port
            ),
        };
        match self.vlan {
            Some(v) => format!("[VLAN {v}] {text}"),
            None => text,
        }
    }

    /// Layer-by-layer breakdown for the detail pane.
    pub fn layers(&self) -> Vec<Layer> {
        let ethernet = Layer::new(if self.ethertype().is_some() { "Ethernet II" } else { "Ethernet 802.3" })
            .field("Destination MAC", self.dst)
            .field("Source MAC", self.src);
        let hex = |t: u16| format!("0x{t:04X}");
        let mut layers = vec![match (self.vlan, self.ethertype()) {
            (Some(_), _) => ethernet.field("EtherType", format!("{} (802.1Q)", hex(ETHERTYPE_DOT1Q))),
            (None, Some(t)) => ethernet.field("EtherType", hex(t)),
            (None, None) => ethernet,
        }];
        if let Some(vlan) = self.vlan {
            let inner = self.ethertype().map(hex).unwrap_or_default();
            layers.push(Layer::new("802.1Q").field("Priority", 0).field("VLAN ID", vlan).field("EtherType", inner));
        }

        match &self.payload {
            FramePayload::Arp(a) => layers.push(
                Layer::new("ARP")
                    .field(
                        "Operation",
                        match a.op {
                            ArpOp::Request => "Request (1)",
                            ArpOp::Reply => "Reply (2)",
                        },
                    )
                    .field("Sender MAC", a.sender_mac)
                    .field("Sender IP", a.sender_ip)
                    .field("Target MAC", a.target_mac)
                    .field("Target IP", a.target_ip),
            ),
            FramePayload::Ipv4(p) => layers.extend(p.layers()),
            FramePayload::Bpdu(b) => {
                layers.push(
                    Layer::new("LLC")
                        .field("DSAP", "0x42 (Spanning Tree)")
                        .field("SSAP", "0x42 (Spanning Tree)")
                        .field("Control", "0x03"),
                );
                let id = |prio: u16, mac: MacAddr| format!("{prio} / {mac}");
                let mut stp = Layer::new(if b.rstp { "RSTP" } else { "STP" })
                    .field("Protocol version", if b.rstp { "2 (Rapid Spanning Tree)" } else { "0 (Spanning Tree)" })
                    .field("BPDU type", if b.rstp { "0x02 (RST)" } else { "0x00 (Configuration)" });
                if b.rstp {
                    let role = match b.role {
                        BpduRole::Root => "Root",
                        BpduRole::Designated => "Designated",
                        BpduRole::Alternate => "Alternate/Backup",
                    };
                    let state = if b.forwarding { "Learning, Forwarding" } else { "Discarding" };
                    stp = stp.field("Flags", format!("Port role: {role}, {state}"));
                }
                layers.push(
                    stp.field("Root identifier", id(b.root_priority, b.root))
                        .field("Root path cost", b.root_cost)
                        .field("Bridge identifier", id(b.bridge_priority, b.bridge))
                        .field("Port identifier", format!("128.{}", b.port))
                        .field("Message age", 0)
                        .field("Max age", 20)
                        .field("Hello time", 2)
                        .field("Forward delay", 15),
                );
            }
            FramePayload::Lacp(l) => {
                layers.push(Layer::new("Slow Protocols").field("Subtype", "0x01 (LACP)").field("Version", 1));
                let describe = |a: &LacpActor| {
                    format!(
                        "system {} key {} port {} ({}, {})",
                        a.system,
                        a.key,
                        a.port,
                        if a.active { "active" } else { "passive" },
                        if a.in_sync { "in sync" } else { "not in sync" }
                    )
                };
                layers.push(
                    Layer::new("LACP")
                        .field("Actor", describe(&l.actor))
                        .field("Partner", l.partner.as_ref().map(describe).unwrap_or_else(|| "(none yet)".into()))
                        .field("Timeout", "long (90 s)"),
                );
            }
        }
        layers
    }
}


impl Ipv4Packet {
    /// One-line description for the event list. Also used for the packet
    /// carried inside a GRE tunnel.
    pub fn summary(&self) -> String {
        let p = self;
        match &p.payload {
            IpPayload::Gre(inner) => format!("GRE {} → {} [{}]", p.src, p.dst, inner.summary()),
            IpPayload::Esp(e) => e.summary(p.src, p.dst),
            IpPayload::Udp(UdpDatagram { data: UdpData::Isakmp(m), .. }) => m.summary(p.src, p.dst),
            IpPayload::Udp(UdpDatagram { data: UdpData::Snmp(m), .. }) => format!("{} → {} {}", p.src, p.dst, m.summary()),
            IpPayload::Udp(UdpDatagram { data: UdpData::Syslog(m), .. }) => m.summary(),
            IpPayload::Icmp(m) => {
                format!("{} {} → {} (seq {})", m.kind.label(), p.src, p.dst, m.seq)
            }
            IpPayload::Udp(UdpDatagram { data: UdpData::Dhcp(d), .. }) => match d.op {
                DhcpOp::Discover | DhcpOp::Request => {
                    format!("{} from {} (xid 0x{:08X})", d.op.label(), d.client_mac, d.xid)
                }
                _ => format!("{} {} for {}", d.op.label(), d.your_ip, d.client_mac),
            },
            IpPayload::Udp(UdpDatagram { data: UdpData::Hsrp(h), .. }) => format!(
                "{} grp {} {} prio {} vip {} from {}",
                match h.op {
                    HsrpOp::Hello => "Hello",
                    HsrpOp::Coup => "Coup",
                    HsrpOp::Resign => "Resign",
                },
                h.group,
                h.state.label(),
                h.priority,
                h.virtual_ip,
                p.src
            ),
            IpPayload::Udp(UdpDatagram { data: UdpData::Dns(d), .. }) => match (d.response, d.answer) {
                (false, _) => format!("Standard query 0x{:04X} A {} ({} → {})", d.id, d.name, p.src, p.dst),
                (true, Some(ip)) => format!("Standard query response 0x{:04X} A {} → {ip}", d.id, d.name),
                (true, None) => format!("Standard query response 0x{:04X} No such name {}", d.id, d.name),
            },
            IpPayload::Udp(UdpDatagram { data: UdpData::Ntp(n), .. }) => match n.mode {
                NtpMode::Client => format!("NTP client request {} → {}", p.src, p.dst),
                NtpMode::Server => format!(
                    "NTP server reply {} → {}, stratum {}, time {}",
                    p.src,
                    p.dst,
                    n.stratum,
                    crate::ntp::format_utc(n.transmit_ms)
                ),
            },
            IpPayload::Udp(UdpDatagram { data: UdpData::Rip(r), .. }) => r.summary(p.src, p.dst),
            IpPayload::Ospf(o) => o.summary(p.src, p.dst),
            IpPayload::Tcp(TcpSegment { app: Some(app), src_port, .. }) => {
                app.summary(*src_port == TELNET_PORT || *src_port == SSH_PORT)
            }
            IpPayload::Tcp(t) => match &t.http {
                Some(HttpMessage::Request { method, host, path }) => format!("{method} http://{host}{path} HTTP/1.0"),
                Some(HttpMessage::Response { status, reason, body }) => {
                    format!("HTTP/1.0 {status} {reason} ({} bytes, {} → {})", body.len(), p.src, p.dst)
                }
                None => format!("{} → {} [{}] seq={} ack={}", t.src_port, t.dst_port, t.flags.label(), t.seq, t.ack),
            },
        }
    }

    /// The IPv4 layer and everything above it, for the detail pane.
    pub fn layers(&self) -> Vec<Layer> {
        let p = self;
        let mut layers = Vec::new();
        let protocol = match p.payload {
            IpPayload::Icmp(_) => "ICMP (1)",
            IpPayload::Udp(_) => "UDP (17)",
            IpPayload::Tcp(_) => "TCP (6)",
            IpPayload::Ospf(_) => "OSPF (89)",
            IpPayload::Gre(_) => "GRE (47)",
            IpPayload::Esp(_) => "ESP (50)",
        };
        layers.push(
            Layer::new("IPv4")
                .field("Source", p.src)
                .field("Destination", p.dst)
                .field("TTL", p.ttl)
                .field("Protocol", protocol),
        );
        match &p.payload {
            IpPayload::Icmp(m) => layers.push(
                Layer::new("ICMP")
                    .field("Type", format!("{} ({})", m.kind.number(), m.kind.label()))
                    .field("Identifier", m.id)
                    .field("Sequence", m.seq),
            ),
            IpPayload::Udp(UdpDatagram { src_port, dst_port, data: UdpData::Hsrp(h) }) => {
                layers.push(Layer::new("UDP").field("Source port", src_port).field("Destination port", dst_port));
                let op = match h.op {
                    HsrpOp::Hello => "Hello (0)",
                    HsrpOp::Coup => "Coup (1)",
                    HsrpOp::Resign => "Resign (2)",
                };
                layers.push(
                    Layer::new("HSRP")
                        .field("Version", 0)
                        .field("Op code", op)
                        .field("State", format!("{} ({})", h.state.label(), h.state.number()))
                        .field("Hello time", format!("{} s", h.hello_secs))
                        .field("Hold time", format!("{} s", h.hold_secs))
                        .field("Priority", h.priority)
                        .field("Group", h.group)
                        .field("Virtual IP", h.virtual_ip),
                );
            }
            IpPayload::Udp(UdpDatagram { src_port, dst_port, data: UdpData::Dns(d) }) => {
                layers.push(Layer::new("UDP").field("Source port", src_port).field("Destination port", dst_port));
                let mut dns = Layer::new("DNS")
                    .field("Transaction ID", format!("0x{:04X}", d.id))
                    .field("Flags", if d.response { "Response" } else { "Standard query" })
                    .field("Question", format!("{} type A, class IN", d.name));
                if d.response {
                    dns = dns.field(
                        "Reply code",
                        match d.rcode {
                            DnsRcode::NoError => "No error (0)",
                            DnsRcode::NxDomain => "No such name (3)",
                        },
                    );
                    dns = dns.field(
                        "Answer",
                        d.answer.map(|ip| format!("{} type A, addr {ip}", d.name)).unwrap_or_else(|| "-".into()),
                    );
                }
                layers.push(dns);
            }
            IpPayload::Udp(UdpDatagram { src_port, dst_port, data: UdpData::Ntp(n) }) => {
                layers.push(Layer::new("UDP").field("Source port", src_port).field("Destination port", dst_port));
                let time = |ms: u64| if ms == 0 { "-".to_string() } else { crate::ntp::format_utc(ms) };
                layers.push(
                    Layer::new("NTP")
                        .field("Version", 4)
                        .field(
                            "Mode",
                            match n.mode {
                                NtpMode::Client => "client (3)",
                                NtpMode::Server => "server (4)",
                            },
                        )
                        .field("Stratum", n.stratum)
                        .field("Originate timestamp", time(n.originate_ms))
                        .field("Transmit timestamp", time(n.transmit_ms)),
                );
            }
            IpPayload::Ospf(o) => layers.extend(o.layers()),
            IpPayload::Udp(UdpDatagram { src_port, dst_port, data: UdpData::Rip(r) }) => {
                layers.push(Layer::new("UDP").field("Source port", src_port).field("Destination port", dst_port));
                layers.push(r.layer());
            }
            IpPayload::Tcp(t) => {
                layers.push(
                    Layer::new("TCP")
                        .field("Source port", t.src_port)
                        .field("Destination port", t.dst_port)
                        .field("Sequence number", format!("{} (relative)", t.seq))
                        .field("Acknowledgment number", format!("{} (relative)", t.ack))
                        .field("Flags", t.flags.label()),
                );
                if let Some(app) = &t.app {
                    layers.push(app.layer());
                }
                match &t.http {
                    Some(HttpMessage::Request { method, host, path }) => layers.push(
                        Layer::new("HTTP")
                            .field("Request", format!("{method} {path} HTTP/1.0"))
                            .field("Host", host)
                            .field("User-Agent", "Topolio Browser")
                            .field("Connection", "close"),
                    ),
                    Some(HttpMessage::Response { status, reason, body }) => layers.push(
                        Layer::new("HTTP")
                            .field("Status", format!("HTTP/1.0 {status} {reason}"))
                            .field("Content-Type", "text/html; charset=utf-8")
                            .field("Content-Length", body.len())
                            .field("Connection", "close"),
                    ),
                    None => {}
                }
            }
            IpPayload::Gre(inner) => {
                layers.push(
                    Layer::new("GRE")
                        .field("Flags and version", "0x0000 (no checksum, no key, version 0)")
                        .field("Protocol type", "IP (0x0800)"),
                );
                // The carried packet, prefixed so the two IPv4 headers can be told apart.
                for mut layer in inner.layers() {
                    layer.name = format!("Inner {}", layer.name);
                    layers.push(layer);
                }
            }
            IpPayload::Esp(e) => layers.push(e.layer()),
            IpPayload::Udp(UdpDatagram { src_port, dst_port, data: UdpData::Isakmp(m) }) => {
                layers.push(Layer::new("UDP").field("Source port", src_port).field("Destination port", dst_port));
                layers.push(m.layer());
            }
            IpPayload::Udp(UdpDatagram { src_port, dst_port, data: UdpData::Snmp(m) }) => {
                layers.push(Layer::new("UDP").field("Source port", src_port).field("Destination port", dst_port));
                layers.push(m.layer());
            }
            IpPayload::Udp(UdpDatagram { src_port, dst_port, data: UdpData::Syslog(m) }) => {
                layers.push(Layer::new("UDP").field("Source port", src_port).field("Destination port", dst_port));
                layers.push(m.layer());
            }
            IpPayload::Udp(u) => {
                layers.push(Layer::new("UDP").field("Source port", u.src_port).field("Destination port", u.dst_port));
                let UdpData::Dhcp(d) = &u.data else { return layers };
                let opt = |ip: Option<Ipv4Addr>| ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into());
                layers.push(
                    Layer::new("DHCP")
                        .field("Message type", format!("{} ({})", d.op.label(), d.op.number()))
                        .field("Transaction ID", format!("0x{:08X}", d.xid))
                        .field("Client MAC", d.client_mac)
                        .field("Your IP", d.your_ip)
                        .field("Server identifier", opt(d.server))
                        .field("Requested IP", opt(d.requested))
                        .field("Subnet mask", opt(d.mask))
                        .field("Router", opt(d.router))
                        .field("DNS server", opt(d.dns)),
                );
            }
        }
        layers
    }
}