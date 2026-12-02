//! Zone-based policy firewall (ZBF) on routers, the IOS way.
//!
//! * `zone security INSIDE` creates a zone; `zone-member security INSIDE`
//!   puts an interface in it.
//! * `class-map type inspect match-any|match-all NAME` + `match protocol
//!   icmp|tcp|udp|http|dns|ntp` / `match access-group ACL` picks traffic.
//! * `policy-map type inspect NAME` + `class type inspect CLASS` +
//!   `inspect` | `pass` | `drop` says what to do with it; anything no class
//!   matches falls into `class class-default`, which drops.
//! * `zone-pair security NAME source A destination B` +
//!   `service-policy type inspect POLICY` applies a policy to traffic going
//!   from zone A to zone B (one direction only).
//!
//! Rules, as on IOS:
//! * Between two interfaces of the same zone, and between two interfaces
//!   that are in no zone, traffic flows as before.
//! * Between a zoned and an unzoned interface traffic is dropped.
//! * Between two zones traffic needs a zone pair; without one it is
//!   dropped.
//! * `inspect` is stateful: it remembers the session, and the answers
//!   coming back from B to A are let through without any B -> A policy.
//!   `pass` lets one direction through and keeps no state, so the replies
//!   need their own rule.
//! * Traffic to or from the router itself (the `self` zone) is allowed
//!   unless a zone pair with `self` exists.
//!
//! Matching reuses the access lists of `acl.rs`. Drops are silent (no ICMP
//! error) and show up as `FIREWALL` events in the packet list.

use crate::packet::*;
use crate::router::Router;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// Reasons of firewall drops start with this (the packet list shows them
/// as their own kind).
pub const DROP_PREFIX: &str = "Firewall";

/// The router's own zone in `zone-pair ... source self` / `destination self`.
pub const SELF_ZONE: &str = "self";

/// Idle timeouts of inspected sessions.
const ICMP_IDLE_MS: u64 = 10_000;
const UDP_IDLE_MS: u64 = 30_000;
const TCP_IDLE_MS: u64 = 3_600_000;

/// `match protocol ...` keywords.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectProto {
    Icmp,
    Tcp,
    Udp,
    Http,
    Dns,
    Ntp,
}

impl InspectProto {
    pub fn parse(word: &str) -> Option<InspectProto> {
        Some(match word.to_ascii_lowercase().as_str() {
            "icmp" => InspectProto::Icmp,
            "tcp" => InspectProto::Tcp,
            "udp" => InspectProto::Udp,
            "http" => InspectProto::Http,
            "dns" => InspectProto::Dns,
            "ntp" => InspectProto::Ntp,
            _ => return None,
        })
    }

    pub fn keyword(self) -> &'static str {
        match self {
            InspectProto::Icmp => "icmp",
            InspectProto::Tcp => "tcp",
            InspectProto::Udp => "udp",
            InspectProto::Http => "http",
            InspectProto::Dns => "dns",
            InspectProto::Ntp => "ntp",
        }
    }

    fn matches(self, pkt: &Ipv4Packet) -> bool {
        match (self, &pkt.payload) {
            (InspectProto::Icmp, IpPayload::Icmp(_)) => true,
            (InspectProto::Tcp, IpPayload::Tcp(_)) => true,
            (InspectProto::Udp, IpPayload::Udp(_)) => true,
            (InspectProto::Http, IpPayload::Tcp(t)) => t.dst_port == HTTP_PORT,
            (InspectProto::Dns, IpPayload::Udp(u)) => u.dst_port == DNS_PORT,
            (InspectProto::Ntp, IpPayload::Udp(u)) => u.dst_port == NTP_PORT,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassMatch {
    Protocol(InspectProto),
    /// An access list by name or number.
    AccessGroup(String),
}

/// `class-map type inspect match-any|match-all NAME`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassMap {
    pub name: String,
    /// `match-all` (every line must match) instead of `match-any`.
    #[serde(default)]
    pub match_all: bool,
    #[serde(default)]
    pub matches: Vec<ClassMatch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FwAction {
    Inspect,
    Pass,
    Drop,
}

impl FwAction {
    pub fn keyword(self) -> &'static str {
        match self {
            FwAction::Inspect => "inspect",
            FwAction::Pass => "pass",
            FwAction::Drop => "drop",
        }
    }

    fn title(self) -> &'static str {
        match self {
            FwAction::Inspect => "Inspect",
            FwAction::Pass => "Pass",
            FwAction::Drop => "Drop",
        }
    }
}

/// `class type inspect CLASS` inside a policy map.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyClass {
    pub class: String,
    /// `None` until `inspect`, `pass` or `drop` is typed (IOS then drops).
    #[serde(default)]
    pub action: Option<FwAction>,
}

/// `class class-default`'s action unless changed (IOS: drop).
fn default_drop() -> FwAction {
    FwAction::Drop
}

/// `policy-map type inspect NAME`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMap {
    pub name: String,
    #[serde(default)]
    pub classes: Vec<PolicyClass>,
    #[serde(default = "default_drop")]
    pub default_action: FwAction,
}

/// `zone-pair security NAME source A destination B`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZonePair {
    pub name: String,
    pub source: String,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<Zone>,
    /// `zone-member security`: interface name -> zone.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub members: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_maps: Vec<ClassMap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_maps: Vec<PolicyMap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zone_pairs: Vec<ZonePair>,
}

impl FirewallConfig {
    pub fn is_empty(&self) -> bool {
        *self == FirewallConfig::default()
    }

    pub fn zone_mut(&mut self, name: &str) -> usize {
        if let Some(i) = self.zones.iter().position(|z| z.name == name) {
            return i;
        }
        self.zones.push(Zone { name: name.to_string(), description: None });
        self.zones.len() - 1
    }

    pub fn class_map_mut(&mut self, name: &str, match_all: bool) -> usize {
        if let Some(i) = self.class_maps.iter().position(|c| c.name == name) {
            self.class_maps[i].match_all = match_all;
            return i;
        }
        self.class_maps.push(ClassMap { name: name.to_string(), match_all, matches: Vec::new() });
        self.class_maps.len() - 1
    }

    pub fn policy_map_mut(&mut self, name: &str) -> usize {
        if let Some(i) = self.policy_maps.iter().position(|p| p.name == name) {
            return i;
        }
        self.policy_maps.push(PolicyMap { name: name.to_string(), classes: Vec::new(), default_action: FwAction::Drop });
        self.policy_maps.len() - 1
    }

    fn zone_exists(&self, name: &str) -> bool {
        name == SELF_ZONE || self.zones.iter().any(|z| z.name == name)
    }
}

/// One inspected conversation.
#[derive(Clone, Debug)]
pub struct Session {
    pub zone_pair: String,
    pub class: String,
    /// "icmp", "tcp", "udp".
    pub proto: &'static str,
    pub initiator: (Ipv4Addr, u16),
    pub responder: (Ipv4Addr, u16),
    pub created: u64,
    pub last: u64,
    pub packets_out: u64,
    pub packets_back: u64,
}

#[derive(Debug, Default)]
pub struct FirewallRuntime {
    pub sessions: Vec<Session>,
    /// Packets per (zone pair, class) for `show policy-map ... sessions`.
    pub class_packets: BTreeMap<(String, String), u64>,
}

/// (protocol, source port or ICMP id, destination port or ICMP id).
fn flow(pkt: &Ipv4Packet) -> Option<(&'static str, u16, u16)> {
    match &pkt.payload {
        IpPayload::Icmp(m) => Some(("icmp", m.id, m.id)),
        IpPayload::Tcp(t) => Some(("tcp", t.src_port, t.dst_port)),
        IpPayload::Udp(u) => Some(("udp", u.src_port, u.dst_port)),
        _ => None,
    }
}

fn idle_limit(proto: &str) -> u64 {
    match proto {
        "icmp" => ICMP_IDLE_MS,
        "udp" => UDP_IDLE_MS,
        _ => TCP_IDLE_MS,
    }
}

impl Router {
    fn zone_of(&self, iface: usize) -> Option<&String> {
        self.firewall.members.get(&self.interfaces.get(iface)?.name)
    }

    fn class_matches(&self, class: &ClassMap, pkt: &Ipv4Packet) -> bool {
        let one = |m: &ClassMatch| match m {
            ClassMatch::Protocol(p) => p.matches(pkt),
            // An access-list match needs a permit line that matches.
            ClassMatch::AccessGroup(acl) => {
                self.acl_lines(acl).and_then(|lines| lines.iter().find(|e| e.matches_packet(pkt))).is_some_and(|e| e.permit)
            }
        };
        if class.matches.is_empty() {
            return false;
        }
        if class.match_all {
            class.matches.iter().all(one)
        } else {
            class.matches.iter().any(one)
        }
    }

    /// Decides whether a packet that came in on `in_iface` may go out of
    /// `out` (`None`: it is for the router itself). `Err` holds the reason
    /// of a drop.
    pub(crate) fn firewall_check(&mut self, in_iface: usize, out: Option<usize>, pkt: &Ipv4Packet, now: u64) -> Result<(), String> {
        if self.firewall.members.is_empty() {
            return Ok(());
        }
        let from = self.zone_of(in_iface).cloned();
        let to = match out {
            Some(o) => self.zone_of(o).cloned(),
            None => Some(SELF_ZONE.to_string()),
        };

        // Answers of an inspected session go through, whatever the zones.
        if let Some((proto, sport, dport)) = flow(pkt) {
            let back = self.rt.firewall.sessions.iter_mut().find(|s| {
                s.proto == proto && s.responder == (pkt.src, sport) && s.initiator == (pkt.dst, dport)
            });
            if let Some(s) = back {
                s.last = now;
                s.packets_back += 1;
                return Ok(());
            }
            let fwd = self.rt.firewall.sessions.iter_mut().find(|s| {
                s.proto == proto && s.initiator == (pkt.src, sport) && s.responder == (pkt.dst, dport)
            });
            if let Some(s) = fwd {
                s.last = now;
                s.packets_out += 1;
                return Ok(());
            }
        }
        // ICMP errors about an inspected flow (unreachable, time exceeded).
        if let IpPayload::Icmp(m) = &pkt.payload {
            if m.kind != IcmpType::EchoRequest
                && self.rt.firewall.sessions.iter().any(|s| s.proto == "icmp" && s.responder.1 == m.id && s.initiator.0 == pkt.dst)
            {
                return Ok(());
            }
        }

        let (from, to) = match (from, to) {
            (None, None) => return Ok(()),
            // To the router from an unzoned interface: always allowed.
            (None, Some(t)) if t == SELF_ZONE => return Ok(()),
            (Some(f), Some(t)) if f == t => return Ok(()),
            (Some(f), None) => {
                let out_name = out.map(|o| self.interfaces[o].name.clone()).unwrap_or_default();
                return Err(format!("{DROP_PREFIX}: {out_name} is in no zone, traffic from zone {f} is dropped"));
            }
            (None, Some(t)) => {
                let in_name = self.interfaces[in_iface].name.clone();
                return Err(format!("{DROP_PREFIX}: {in_name} is in no zone, traffic to zone {t} is dropped"));
            }
            (Some(f), Some(t)) => (f, t),
        };

        let Some(pair) = self.firewall.zone_pairs.iter().find(|p| p.source == from && p.destination == to).cloned() else {
            // The router's own traffic is free until a pair with `self` exists.
            if to == SELF_ZONE {
                return Ok(());
            }
            return Err(format!("{DROP_PREFIX}: no zone-pair from {from} to {to}"));
        };
        let policy = pair.policy.as_ref().and_then(|p| self.firewall.policy_maps.iter().find(|m| &m.name == p)).cloned();
        let Some(policy) = policy else {
            return Err(format!("{DROP_PREFIX}: zone-pair {} has no service-policy", pair.name));
        };
        let mut decision = (String::from("class-default"), policy.default_action);
        for pc in &policy.classes {
            let Some(class) = self.firewall.class_maps.iter().find(|c| c.name == pc.class) else { continue };
            if self.class_matches(class, pkt) {
                decision = (pc.class.clone(), pc.action.unwrap_or(FwAction::Drop));
                break;
            }
        }
        let (class, action) = decision;
        *self.rt.firewall.class_packets.entry((pair.name.clone(), class.clone())).or_default() += 1;
        match action {
            FwAction::Drop => Err(format!("{DROP_PREFIX}: zone-pair {} policy {} class {class} drop", pair.name, policy.name)),
            FwAction::Pass => Ok(()),
            FwAction::Inspect => {
                if let Some((proto, sport, dport)) = flow(pkt) {
                    self.rt.firewall.sessions.push(Session {
                        zone_pair: pair.name.clone(),
                        class,
                        proto,
                        initiator: (pkt.src, sport),
                        responder: (pkt.dst, dport),
                        created: now,
                        last: now,
                        packets_out: 1,
                        packets_back: 0,
                    });
                }
                Ok(())
            }
        }
    }

    /// Forgets idle sessions.
    pub fn firewall_tick(&mut self, now: u64) {
        self.rt.firewall.sessions.retain(|s| now.saturating_sub(s.last) < idle_limit(s.proto));
    }

    // ----- show ------------------------------------------------------------------

    pub fn show_zone_security(&self) -> String {
        let mut out = String::new();
        let mut zones: Vec<&str> = vec![SELF_ZONE];
        zones.extend(self.firewall.zones.iter().map(|z| z.name.as_str()));
        for z in zones {
            let _ = writeln!(out, "zone {z}");
            if let Some(d) = self.firewall.zones.iter().find(|x| x.name == z).and_then(|x| x.description.as_ref()) {
                let _ = writeln!(out, "  Description: {d}");
            }
            let members: Vec<&String> = self.firewall.members.iter().filter(|(_, zone)| *zone == z).map(|(i, _)| i).collect();
            if z == SELF_ZONE {
                out.push_str("  Description: System defined zone\n\n");
            } else if members.is_empty() {
                out.push_str("  Member Interfaces: (none)\n\n");
            } else {
                out.push_str("  Member Interfaces:\n");
                for m in members {
                    let _ = writeln!(out, "    {m}");
                }
                out.push('\n');
            }
        }
        out
    }

    pub fn show_zone_pair_security(&self) -> String {
        let mut out = String::new();
        for p in &self.firewall.zone_pairs {
            let _ = writeln!(out, "Zone-pair name {}", p.name);
            let _ = writeln!(out, "    Source-Zone {}  Destination-Zone {}", p.source, p.destination);
            let _ = writeln!(out, "    service-policy {}\n", p.policy.as_deref().unwrap_or("not configured"));
        }
        if out.is_empty() {
            out.push_str("No zone-pairs configured\n");
        }
        out
    }

    pub fn show_class_map_inspect(&self) -> String {
        let mut out = String::new();
        for c in &self.firewall.class_maps {
            let _ = writeln!(out, " Class Map type inspect {} {} (id 1)", if c.match_all { "match-all" } else { "match-any" }, c.name);
            for m in &c.matches {
                let _ = writeln!(out, "   {}", match_text(m));
            }
            out.push('\n');
        }
        out
    }

    pub fn show_policy_map_inspect(&self) -> String {
        let mut out = String::new();
        for p in &self.firewall.policy_maps {
            let _ = writeln!(out, "  Policy Map type inspect {}", p.name);
            for c in &p.classes {
                let _ = writeln!(out, "    Class {}", c.class);
                let _ = writeln!(out, "      {}", c.action.unwrap_or(FwAction::Drop).title());
            }
            let _ = writeln!(out, "    Class class-default\n      {}\n", p.default_action.title());
        }
        out
    }

    /// `show policy-map type inspect zone-pair sessions`.
    pub fn show_zone_pair_sessions(&self, now: u64) -> String {
        let mut out = String::new();
        for pair in &self.firewall.zone_pairs {
            let _ = writeln!(out, "\npolicy exists on zp {}", pair.name);
            let _ = writeln!(out, "  Zone-pair: {}", pair.name);
            let Some(policy) = pair.policy.as_ref().and_then(|p| self.firewall.policy_maps.iter().find(|m| &m.name == p)) else {
                out.push_str("  (no service-policy)\n");
                continue;
            };
            let _ = writeln!(out, "\n  Service-policy inspect : {}\n", policy.name);
            let mut rows: Vec<(String, FwAction)> = policy.classes.iter().map(|c| (c.class.clone(), c.action.unwrap_or(FwAction::Drop))).collect();
            rows.push(("class-default".into(), policy.default_action));
            for (class, action) in rows {
                let kind = self.firewall.class_maps.iter().find(|c| c.name == class).map(|c| if c.match_all { "match-all" } else { "match-any" });
                let _ = writeln!(out, "    Class-map: {class} ({})", kind.unwrap_or("match-any"));
                if let Some(c) = self.firewall.class_maps.iter().find(|c| c.name == class) {
                    for m in &c.matches {
                        let _ = writeln!(out, "      Match: {}", match_text(m));
                    }
                } else {
                    out.push_str("      Match: any\n");
                }
                let count = self.rt.firewall.class_packets.get(&(pair.name.clone(), class.clone())).copied().unwrap_or(0);
                let _ = writeln!(out, "      {}", action.title());
                if action == FwAction::Inspect {
                    let sessions: Vec<&Session> = self.rt.firewall.sessions.iter().filter(|s| s.zone_pair == pair.name && s.class == class).collect();
                    if sessions.is_empty() {
                        out.push_str("        Established Sessions: none\n");
                    } else {
                        out.push_str("        Established Sessions\n");
                    }
                    for (n, s) in sessions.iter().enumerate() {
                        let _ = writeln!(
                            out,
                            "         Session {} ({}:{})=>({}:{}) {} SIS_OPEN",
                            n + 1,
                            s.initiator.0,
                            s.initiator.1,
                            s.responder.0,
                            s.responder.1,
                            s.proto
                        );
                        let _ = writeln!(
                            out,
                            "          Created {}, Last heard {} ago",
                            crate::router::hms(now.saturating_sub(s.created)),
                            crate::router::hms(now.saturating_sub(s.last))
                        );
                        let _ = writeln!(out, "          Packets (initiator:responder) [{}:{}]", s.packets_out, s.packets_back);
                    }
                }
                let _ = writeln!(out, "        {count} packets matched\n");
            }
        }
        if out.is_empty() {
            out.push_str("No zone-pairs configured\n");
        }
        out
    }

    /// Global lines of `show running-config`.
    pub(crate) fn firewall_config_lines(&self, out: &mut String) {
        let f = &self.firewall;
        if f.is_empty() {
            return;
        }
        for c in &f.class_maps {
            let _ = writeln!(out, "class-map type inspect {} {}", if c.match_all { "match-all" } else { "match-any" }, c.name);
            for m in &c.matches {
                let _ = writeln!(out, " {}", match_text(m));
            }
            out.push_str("!\n");
        }
        for p in &f.policy_maps {
            let _ = writeln!(out, "policy-map type inspect {}", p.name);
            for c in &p.classes {
                let _ = writeln!(out, " class type inspect {}", c.class);
                if let Some(a) = c.action {
                    let _ = writeln!(out, "  {}", a.keyword());
                }
            }
            let _ = writeln!(out, " class class-default\n  {}", p.default_action.keyword());
            out.push_str("!\n");
        }
        for z in &f.zones {
            let _ = writeln!(out, "zone security {}", z.name);
            if let Some(d) = &z.description {
                let _ = writeln!(out, " description {d}");
            }
        }
        for p in &f.zone_pairs {
            let _ = writeln!(out, "zone-pair security {} source {} destination {}", p.name, p.source, p.destination);
            if let Some(pol) = &p.policy {
                let _ = writeln!(out, " service-policy type inspect {pol}");
            }
        }
        out.push_str("!\n");
    }

    pub(crate) fn firewall_iface_config_lines(&self, iface: &str, out: &mut String) {
        if let Some(z) = self.firewall.members.get(iface) {
            let _ = writeln!(out, " zone-member security {z}");
        }
    }

    /// `zone-pair security ...`: checks the zones exist.
    pub fn firewall_add_zone_pair(&mut self, name: &str, source: &str, destination: &str) -> Result<usize, String> {
        for z in [source, destination] {
            if !self.firewall.zone_exists(z) {
                return Err(format!("% Zone {z} does not exist (create it with: zone security {z})"));
            }
        }
        if source == destination && source != SELF_ZONE {
            return Err("% Source and destination zones must be different".into());
        }
        let pairs = &mut self.firewall.zone_pairs;
        if let Some(i) = pairs.iter().position(|p| p.name == name) {
            pairs[i].source = source.to_string();
            pairs[i].destination = destination.to_string();
            return Ok(i);
        }
        pairs.push(ZonePair { name: name.to_string(), source: source.to_string(), destination: destination.to_string(), policy: None });
        Ok(pairs.len() - 1)
    }

    /// `clear zone-pair inspect sessions`.
    pub fn firewall_clear_sessions(&mut self) {
        self.rt.firewall.sessions.clear();
        self.rt.firewall.class_packets.clear();
    }
}

fn match_text(m: &ClassMatch) -> String {
    match m {
        ClassMatch::Protocol(p) => format!("match protocol {}", p.keyword()),
        ClassMatch::AccessGroup(a) => match a.parse::<u16>() {
            Ok(_) => format!("match access-group {a}"),
            Err(_) => format!("match access-group name {a}"),
        },
    }
}
