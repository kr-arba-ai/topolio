//! Frames and packets that travel over cables.

use crate::addr::MacAddr;
use crate::events::{Layer, PacketKind};
use std::net::Ipv4Addr;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const DEFAULT_TTL: u8 = 255;

#[derive(Clone, Debug)]
pub struct Frame {
    pub src: MacAddr,
    pub dst: MacAddr,
    pub payload: FramePayload,
}

#[derive(Clone, Debug)]
pub enum FramePayload {
    Arp(ArpPacket),
    Ipv4(Ipv4Packet),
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
            FramePayload::Ipv4(p) => match p.payload {
                IpPayload::Icmp(_) => PacketKind::Icmp,
            },
        }
    }

    pub fn ethertype(&self) -> u16 {
        match self.payload {
            FramePayload::Arp(_) => ETHERTYPE_ARP,
            FramePayload::Ipv4(_) => ETHERTYPE_IPV4,
        }
    }

    /// One-line description for the event list.
    pub fn summary(&self) -> String {
        match &self.payload {
            FramePayload::Arp(a) => match a.op {
                ArpOp::Request => format!("Who has {}? Tell {}", a.target_ip, a.sender_ip),
                ArpOp::Reply => format!("{} is at {}", a.sender_ip, a.sender_mac),
            },
            FramePayload::Ipv4(p) => match &p.payload {
                IpPayload::Icmp(m) => {
                    format!("{} {} → {} (seq {})", m.kind.label(), p.src, p.dst, m.seq)
                }
            },
        }
    }

    /// Layer-by-layer breakdown for the detail pane.
    pub fn layers(&self) -> Vec<Layer> {
        let mut layers = vec![Layer::new("Ethernet II")
            .field("Destination MAC", self.dst)
            .field("Source MAC", self.src)
            .field("EtherType", format!("0x{:04X}", self.ethertype()))];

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
            FramePayload::Ipv4(p) => {
                layers.push(
                    Layer::new("IPv4")
                        .field("Source", p.src)
                        .field("Destination", p.dst)
                        .field("TTL", p.ttl)
                        .field("Protocol", "ICMP (1)"),
                );
                match &p.payload {
                    IpPayload::Icmp(m) => layers.push(
                        Layer::new("ICMP")
                            .field("Type", format!("{} ({})", m.kind.number(), m.kind.label()))
                            .field("Identifier", m.id)
                            .field("Sequence", m.seq),
                    ),
                }
            }
        }
        layers
    }
}
