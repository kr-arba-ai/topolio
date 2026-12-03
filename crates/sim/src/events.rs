//! What the engine reports to the outside world.

use crate::{DeviceId, LinkId};
use serde::Serialize;

/// Protocol family of a packet, used by the client to filter and colour the
/// event list. New protocols (OSPF, HTTP, ...) are added here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PacketKind {
    Arp,
    Icmp,
    Dhcp,
    /// Spanning tree BPDUs (classic STP and RSTP).
    Stp,
    /// Link aggregation (EtherChannel) negotiation.
    Lacp,
    /// Hot Standby Router Protocol hellos.
    Hsrp,
    /// Name lookups (UDP 53).
    Dns,
    /// TCP segments without data (handshake, acknowledgements, resets).
    Tcp,
    /// Web requests and pages (TCP 80).
    Http,
    /// Time synchronization (UDP 123).
    Ntp,
    /// OSPF hellos, database exchange and link state updates.
    Ospf,
    /// RIP routing updates (UDP 520).
    Rip,
    /// GRE tunnel packets (IP protocol 47), shown with the packet inside.
    Gre,
    /// IPsec ESP (IP protocol 50): encrypted VPN traffic.
    Esp,
    /// IKE / ISAKMP key exchange that builds IPsec VPNs (UDP 500).
    Isakmp,
    /// Remote terminal in clear text (TCP 23).
    Telnet,
    /// Encrypted remote terminal (TCP 22).
    Ssh,
    /// Network management queries (UDP 161).
    Snmp,
    /// Log messages sent to a syslog server (UDP 514).
    Syslog,
    /// A packet the zone-based firewall dropped.
    Firewall,
    /// A packet a device threw away on purpose: denied by an access list
    /// or by port security. Shown where it was dropped.
    Drop,
}

/// One protocol layer of a packet, shown in the client's detail pane.
#[derive(Clone, Debug, Serialize)]
pub struct Layer {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

impl Layer {
    pub fn new(name: impl Into<String>) -> Self {
        Layer { name: name.into(), fields: Vec::new() }
    }

    pub fn field(mut self, key: &str, value: impl ToString) -> Self {
        self.fields.push((key.to_string(), value.to_string()));
        self
    }
}

/// A frame leaving one device towards another over a cable.
#[derive(Clone, Debug, Serialize)]
pub struct PacketEvent {
    pub id: u64,
    pub time_ms: u64,
    pub kind: PacketKind,
    pub link: LinkId,
    pub from_device: DeviceId,
    pub from_iface: String,
    pub to_device: DeviceId,
    pub to_iface: String,
    /// How long the frame takes to cross the cable (for the animation).
    pub duration_ms: u64,
    pub summary: String,
    pub layers: Vec<Layer>,
}

#[derive(Clone, Debug)]
pub enum SimEvent {
    /// Text printed on a device console.
    Console { device: DeviceId, text: String },
    /// The console was cleared (`cls`).
    ConsoleClear { device: DeviceId },
    /// The console prompt changed or the console became (un)busy.
    /// `hidden`: the next line is a password (not shown while typed).
    ConsoleState { device: DeviceId, prompt: String, busy: bool, hidden: bool },
    Packet(PacketEvent),
    /// A PC's web browser finished loading (or failed to load) a page.
    Browser { device: DeviceId, page: crate::pc::BrowserPage },
    /// A PC's MIB browser got an SNMP answer.
    Snmp { device: DeviceId, result: crate::pc::SnmpResult },
}
