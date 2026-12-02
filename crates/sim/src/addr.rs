//! MAC and IPv4 address helpers.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: MacAddr = MacAddr([0xff; 6]);
    pub const ZERO: MacAddr = MacAddr([0; 6]);
    /// Destination of spanning tree BPDUs (never forwarded by switches).
    pub const STP_MULTICAST: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0, 0, 0]);
    /// Destination of LACP (IEEE "slow protocols"); never forwarded either.
    pub const SLOW_PROTOCOLS: MacAddr = MacAddr([0x01, 0x80, 0xc2, 0, 0, 0x02]);
    /// IPv4 multicast 224.0.0.2 ("all routers"), where HSRP hellos go.
    pub const ALL_ROUTERS: MacAddr = MacAddr([0x01, 0x00, 0x5e, 0, 0, 0x02]);

    /// Ethernet group address of an IPv4 multicast address
    /// (`01:00:5e` + the low 23 bits, e.g. 224.0.0.5 -> `0100.5e00.0005`).
    pub fn ipv4_multicast(ip: std::net::Ipv4Addr) -> Self {
        let o = ip.octets();
        MacAddr([0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]])
    }

    /// HSRP version 1 virtual MAC of a group: `0000.0c07.acXX`.
    pub fn hsrp_virtual(group: u8) -> Self {
        MacAddr([0x00, 0x00, 0x0c, 0x07, 0xac, group])
    }

    /// Builds a unique, locally administered address (`02:4e:53` = "NS").
    pub fn from_counter(n: u64) -> Self {
        let b = n.to_be_bytes();
        MacAddr([0x02, 0x4e, 0x53, b[5], b[6], b[7]])
    }

    /// Reads `0001.6364.1c7d` (IOS), `00:01:63:64:1c:7d` or `00-01-63-64-1c-7d`.
    pub fn parse(text: &str) -> Option<MacAddr> {
        let digits: String = if text.contains('.') && text.split('.').count() == 3 && text.split('.').all(|g| g.len() == 4) {
            text.replace('.', "")
        } else if text.contains(':') || text.contains('-') {
            let parts: Vec<&str> = text.split([':', '-']).collect();
            if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
                return None;
            }
            parts.concat()
        } else {
            return None;
        };
        if digits.len() != 12 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let mut bytes = [0u8; 6];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(MacAddr(bytes))
    }

    pub fn is_broadcast(&self) -> bool {
        *self == Self::BROADCAST
    }

    /// Group address (broadcast included): the lowest bit of the first byte.
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 == 1
    }
}

/// Dotted form used by IOS, e.g. `024e.5300.0001`.
impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        let text = format!(
            "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        );
        // `pad` honours width/alignment, so tables can use `{:<16}`.
        f.pad(&text)
    }
}

/// Returns the prefix length of a contiguous netmask, or `None` if the mask
/// has holes (e.g. 255.0.255.0).
pub fn mask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let m = u32::from(mask);
    let ones = m.leading_ones();
    let rest = m.checked_shl(ones).unwrap_or(0);
    (rest == 0).then_some(ones as u8)
}

pub fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        Ipv4Addr::new(0, 0, 0, 0)
    } else {
        Ipv4Addr::from(u32::MAX << (32 - prefix as u32))
    }
}

pub fn network(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) & u32::from(mask))
}

pub fn broadcast(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) | !u32::from(mask))
}

/// Prefix length of the classful network an address belongs to (A/B/C).
pub fn classful_prefix(ip: Ipv4Addr) -> u8 {
    match ip.octets()[0] {
        0..=127 => 8,
        128..=191 => 16,
        192..=223 => 24,
        _ => 32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 255)), Some(32));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(0, 0, 0, 0)), Some(0));
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(prefix_to_mask(30), Ipv4Addr::new(255, 255, 255, 252));
    }

    #[test]
    fn mac_parse() {
        let mac = MacAddr::from_counter(1);
        assert_eq!(MacAddr::parse("024e.5300.0001"), Some(mac));
        assert_eq!(MacAddr::parse("02:4E:53:00:00:01"), Some(mac));
        assert_eq!(MacAddr::parse("024e.5300"), None);
        assert_eq!(MacAddr::parse("zz4e.5300.0001"), None);
    }

    #[test]
    fn mac_display() {
        assert_eq!(MacAddr::from_counter(1).to_string(), "024e.5300.0001");
        assert_eq!(format!("{:<16}|", MacAddr::from_counter(1)), "024e.5300.0001  |");
    }
}
