//! Router commands for GRE tunnels, IPsec (crypto) and the zone-based
//! firewall. The engines live in `tunnel.rs`, `crypto.rs` and
//! `firewall.rs`; this file only reads and checks the commands.

use super::commands::{ip_arg, line_arg, num_arg, word_arg};
use super::parser::{Arg, Cmd};
use super::CliMode;
use crate::crypto::{EspTransform, IkeAuth, IkeCipher, IkeHash, IsakmpKey, SaOrigin, TransformSet};
use crate::device::Action;
use crate::firewall::{ClassMatch, FwAction, InspectProto, PolicyClass, SELF_ZONE};
use crate::router::Router;
use crate::tunnel::TunnelSource;
use std::net::Ipv4Addr;

impl Router {
    /// Tunnel, crypto and firewall commands. False if `cmd` is not one.
    pub(super) fn run_security(&mut self, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) -> bool {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        let mode = self.shell.mode;
        match cmd {
            // ----- show / clear (no configuration change) ------------------
            Cmd::ShowCryptoIsakmpSa => say(actions, self.show_crypto_isakmp_sa()),
            Cmd::ShowCryptoIsakmpPolicy => say(actions, self.show_crypto_isakmp_policy()),
            Cmd::ShowCryptoIpsecSa => say(actions, self.show_crypto_ipsec_sa(now)),
            Cmd::ShowCryptoTransformSet => say(actions, self.show_crypto_transform_sets()),
            Cmd::ShowCryptoMap => say(actions, self.show_crypto_map()),
            Cmd::ShowCryptoSession => say(actions, self.show_crypto_session()),
            Cmd::ClearCryptoSa => self.crypto_clear_sa(),
            Cmd::ClearCryptoIsakmp => self.crypto_clear_isakmp(),
            Cmd::ShowZoneSecurity => say(actions, self.show_zone_security()),
            Cmd::ShowZonePairSecurity => say(actions, self.show_zone_pair_security()),
            Cmd::ShowPolicyMapInspect => say(actions, self.show_policy_map_inspect()),
            Cmd::ShowPolicyMapSessions => say(actions, self.show_zone_pair_sessions(now)),
            Cmd::ShowClassMapInspect => say(actions, self.show_class_map_inspect()),
            Cmd::ClearZonePairSessions => self.firewall_clear_sessions(),
            _ => {
                let result = match cmd {
                    Cmd::InterfaceTunnel | Cmd::NoInterfaceTunnel => self.cmd_tunnel_interface(cmd, args),
                    Cmd::TunnelSource
                    | Cmd::NoTunnelSource
                    | Cmd::TunnelDestination
                    | Cmd::NoTunnelDestination
                    | Cmd::TunnelModeGre
                    | Cmd::TunnelProtection
                    | Cmd::NoTunnelProtection => self.cmd_tunnel(cmd, args, mode),
                    Cmd::CryptoIsakmpPolicy
                    | Cmd::NoCryptoIsakmpPolicy
                    | Cmd::IsakmpEncryption
                    | Cmd::IsakmpHash
                    | Cmd::IsakmpAuthentication
                    | Cmd::IsakmpGroup
                    | Cmd::IsakmpLifetime
                    | Cmd::CryptoIsakmpKey
                    | Cmd::NoCryptoIsakmpKey => self.cmd_isakmp(cmd, args, mode),
                    Cmd::CryptoTransformSet
                    | Cmd::NoCryptoTransformSet
                    | Cmd::TransformModeTunnel
                    | Cmd::TransformModeTransport
                    | Cmd::CryptoIpsecProfile
                    | Cmd::NoCryptoIpsecProfile
                    | Cmd::CryptoMap
                    | Cmd::NoCryptoMap
                    | Cmd::SetPeer
                    | Cmd::NoSetPeer
                    | Cmd::SetTransformSet
                    | Cmd::NoSetTransformSet
                    | Cmd::MatchAddress
                    | Cmd::NoMatchAddress
                    | Cmd::CryptoMapIface
                    | Cmd::NoCryptoMapIface => self.cmd_ipsec(cmd, args, mode, actions),
                    Cmd::ZoneSecurity
                    | Cmd::NoZoneSecurity
                    | Cmd::ZoneDescription
                    | Cmd::ZoneMember
                    | Cmd::NoZoneMember
                    | Cmd::ClassMapInspect
                    | Cmd::ClassMapInspectAll
                    | Cmd::NoClassMapInspect
                    | Cmd::MatchProtocol
                    | Cmd::NoMatchProtocol
                    | Cmd::MatchAccessGroup
                    | Cmd::NoMatchAccessGroup
                    | Cmd::PolicyMapInspect
                    | Cmd::NoPolicyMapInspect
                    | Cmd::PolicyClass
                    | Cmd::NoPolicyClass
                    | Cmd::PolicyClassDefault
                    | Cmd::FwInspect
                    | Cmd::FwPass
                    | Cmd::FwDrop
                    | Cmd::ZonePair
                    | Cmd::NoZonePair
                    | Cmd::ServicePolicyInspect
                    | Cmd::NoServicePolicyInspect => self.cmd_firewall(cmd, args, mode),
                    _ => return false,
                };
                match result {
                    Ok(note) => {
                        if let Some(note) = note {
                            say(actions, note);
                        }
                        actions.push(Action::ConfigChanged);
                    }
                    Err(message) => say(actions, format!("{message}\n")),
                }
            }
        }
        true
    }

    // ----- tunnels -----------------------------------------------------------

    fn cmd_tunnel_interface(&mut self, cmd: Cmd, args: &[Arg]) -> Result<Option<String>, String> {
        let number = num_arg(args, 0);
        if cmd == Cmd::InterfaceTunnel {
            let i = self.tunnel_interface(number);
            self.shell.mode = CliMode::InterfaceConfig(i);
            return Ok(None);
        }
        let name = format!("Tunnel{number}");
        let i = self.interfaces.iter().position(|i| i.name == name).ok_or(format!("% Interface {name} does not exist"))?;
        self.remove_tunnel(i);
        Ok(None)
    }

    fn cmd_tunnel(&mut self, cmd: Cmd, args: &[Arg], mode: CliMode) -> Result<Option<String>, String> {
        let CliMode::InterfaceConfig(i) = mode else { return Err("% Use this inside interface Tunnel<n>".into()) };
        if !self.is_tunnel(i) {
            return Err("% Tunnel commands only apply to Tunnel interfaces (interface tunnel 0)".into());
        }
        let source = match args.first() {
            Some(Arg::Iface(s)) if self.is_tunnel(*s) => return Err("% A tunnel cannot use another tunnel as its source".into()),
            Some(Arg::Iface(s)) => Some(TunnelSource::Interface(self.interfaces[*s].name.clone())),
            Some(Arg::Ip(ip)) => Some(TunnelSource::Address(*ip)),
            _ => None,
        };
        let profile_exists = |name: &str| self.crypto.profiles.iter().any(|p| p.name == name);
        if cmd == Cmd::TunnelProtection && !profile_exists(&word_arg(args, 0)) {
            return Err(format!("% IPSEC profile {} not found (crypto ipsec profile {})", word_arg(args, 0), word_arg(args, 0)));
        }
        let Some(cfg) = self.tunnel_config_mut(i) else { return Ok(None) };
        match cmd {
            Cmd::TunnelSource => cfg.source = source,
            Cmd::NoTunnelSource => cfg.source = None,
            Cmd::TunnelDestination => cfg.destination = Some(ip_arg(args, 0)),
            Cmd::NoTunnelDestination => cfg.destination = None,
            Cmd::TunnelProtection => cfg.protection = Some(word_arg(args, 0)),
            Cmd::NoTunnelProtection => cfg.protection = None,
            _ => {} // `tunnel mode gre ip` is the only mode
        }
        Ok(None)
    }

    // ----- IKE phase 1 ---------------------------------------------------------

    fn cmd_isakmp(&mut self, cmd: Cmd, args: &[Arg], mode: CliMode) -> Result<Option<String>, String> {
        let invalid = |w: &str| format!("% Invalid input detected at '{w}'");
        match cmd {
            Cmd::CryptoIsakmpPolicy => {
                let priority = num_arg(args, 0) as u16;
                self.crypto.policy_mut(priority);
                self.shell.mode = CliMode::IsakmpPolicy(priority);
            }
            Cmd::NoCryptoIsakmpPolicy => {
                let priority = num_arg(args, 0) as u16;
                self.crypto.policies.retain(|p| p.priority != priority);
            }
            Cmd::CryptoIsakmpKey | Cmd::NoCryptoIsakmpKey => {
                let (key, address) = (word_arg(args, 0), ip_arg(args, 1));
                let mask = match args.get(2) {
                    Some(Arg::Ip(m)) => *m,
                    _ => Ipv4Addr::BROADCAST,
                };
                self.crypto.keys.retain(|k| !(k.address == address && k.mask == mask));
                if cmd == Cmd::CryptoIsakmpKey {
                    self.crypto.keys.push(IsakmpKey { key, address, mask });
                }
            }
            _ => {
                let CliMode::IsakmpPolicy(priority) = mode else { return Ok(None) };
                let i = self.crypto.policy_mut(priority);
                let policy = &mut self.crypto.policies[i];
                let word = word_arg(args, 0).to_ascii_lowercase();
                match cmd {
                    Cmd::IsakmpEncryption => {
                        let bits = args.get(1).map(|_| num_arg(args, 1));
                        policy.encryption = IkeCipher::parse(&word, bits).ok_or(invalid(&word))?;
                    }
                    Cmd::IsakmpHash => {
                        policy.hash = match word.as_str() {
                            "md5" => IkeHash::Md5,
                            "sha" => IkeHash::Sha,
                            "sha256" => IkeHash::Sha256,
                            _ => return Err(invalid(&word)),
                        }
                    }
                    Cmd::IsakmpAuthentication => {
                        policy.authentication = match word.as_str() {
                            "pre-share" => IkeAuth::PreShare,
                            "rsa-sig" => IkeAuth::RsaSig,
                            _ => return Err(invalid(&word)),
                        }
                    }
                    Cmd::IsakmpGroup => {
                        let group = num_arg(args, 0) as u8;
                        if ![1, 2, 5, 14].contains(&group) {
                            return Err(format!("% Diffie-Hellman group {group} is not supported (use 1, 2, 5 or 14)"));
                        }
                        policy.group = group;
                    }
                    Cmd::IsakmpLifetime => policy.lifetime = num_arg(args, 0),
                    _ => {}
                }
            }
        }
        Ok(None)
    }

    // ----- IPsec ---------------------------------------------------------------------

    fn cmd_ipsec(&mut self, cmd: Cmd, args: &[Arg], mode: CliMode, actions: &mut Vec<Action>) -> Result<Option<String>, String> {
        let c = &mut self.crypto;
        match cmd {
            Cmd::CryptoTransformSet => {
                let name = word_arg(args, 0);
                let line = line_arg(args, 1);
                let words: Vec<&str> = line.split_whitespace().collect();
                let mut transform = EspTransform::parse(&words)?;
                let i = match c.transform_sets.iter().position(|t| t.name == name) {
                    Some(i) => {
                        transform.transport = c.transform_sets[i].transform.transport;
                        c.transform_sets[i].transform = transform;
                        i
                    }
                    None => {
                        c.transform_sets.push(TransformSet { name, transform });
                        c.transform_sets.len() - 1
                    }
                };
                self.shell.mode = CliMode::TransformSet(i);
            }
            Cmd::NoCryptoTransformSet => {
                let name = word_arg(args, 0);
                c.transform_sets.retain(|t| t.name != name);
            }
            Cmd::TransformModeTunnel | Cmd::TransformModeTransport => {
                let CliMode::TransformSet(i) = mode else { return Ok(None) };
                if let Some(t) = c.transform_sets.get_mut(i) {
                    t.transform.transport = cmd == Cmd::TransformModeTransport;
                }
            }
            Cmd::CryptoIpsecProfile => {
                let i = c.profile_mut(&word_arg(args, 0));
                self.shell.mode = CliMode::IpsecProfile(i);
            }
            Cmd::NoCryptoIpsecProfile => {
                let name = word_arg(args, 0);
                if self.interfaces.iter().any(|i| i.tunnel.as_ref().is_some_and(|t| t.protection.as_deref() == Some(name.as_str()))) {
                    return Err(format!("% Profile {name} is used by a tunnel (no tunnel protection ipsec profile {name} first)"));
                }
                self.crypto.profiles.retain(|p| p.name != name);
            }
            Cmd::CryptoMap => {
                let (name, seq) = (word_arg(args, 0), num_arg(args, 1));
                let (i, new) = c.map_entry_mut(&name, seq);
                self.shell.mode = CliMode::CryptoMap(i);
                if new {
                    return Ok(Some(
                        "% NOTE: This new crypto map will remain disabled until a peer\n        and a valid access list have been configured.\n".into(),
                    ));
                }
            }
            Cmd::NoCryptoMap => {
                let name = word_arg(args, 0);
                let seq = args.get(1).map(|_| num_arg(args, 1));
                c.maps.retain(|m| !(m.name == name && seq.is_none_or(|s| s == m.seq)));
                if !c.maps.iter().any(|m| m.name == name) {
                    c.bindings.retain(|_, m| *m != name);
                }
                self.rt.crypto.sas.retain(|s| !matches!(&s.origin, SaOrigin::Map(n, q) if *n == name && seq.is_none_or(|x| x == *q)));
            }
            Cmd::SetPeer | Cmd::NoSetPeer => {
                let CliMode::CryptoMap(i) = mode else { return Err("% set peer belongs inside crypto map NAME SEQ".into()) };
                if let Some(m) = c.maps.get_mut(i) {
                    m.peer = (cmd == Cmd::SetPeer).then(|| ip_arg(args, 0));
                }
            }
            Cmd::SetTransformSet => {
                let name = word_arg(args, 0);
                if c.transform_set(&name).is_none() {
                    return Err(format!("ERROR: transform set with tag \"{name}\" does not exist."));
                }
                match mode {
                    CliMode::CryptoMap(i) => {
                        if let Some(m) = c.maps.get_mut(i) {
                            m.transform_set = Some(name);
                        }
                    }
                    CliMode::IpsecProfile(i) => {
                        if let Some(p) = c.profiles.get_mut(i) {
                            p.transform_set = Some(name);
                        }
                    }
                    _ => {}
                }
            }
            Cmd::NoSetTransformSet => match mode {
                CliMode::CryptoMap(i) => {
                    if let Some(m) = c.maps.get_mut(i) {
                        m.transform_set = None;
                    }
                }
                CliMode::IpsecProfile(i) => {
                    if let Some(p) = c.profiles.get_mut(i) {
                        p.transform_set = None;
                    }
                }
                _ => {}
            },
            Cmd::MatchAddress | Cmd::NoMatchAddress => {
                let CliMode::CryptoMap(i) = mode else { return Ok(None) };
                let acl = (cmd == Cmd::MatchAddress).then(|| word_arg(args, 0));
                if let Some(m) = c.maps.get_mut(i) {
                    m.acl = acl;
                }
            }
            Cmd::CryptoMapIface | Cmd::NoCryptoMapIface => {
                let CliMode::InterfaceConfig(i) = mode else { return Ok(None) };
                let name = self.interfaces[i].name.clone();
                if cmd == Cmd::NoCryptoMapIface {
                    self.crypto.bindings.remove(&name);
                    self.rt.crypto.sas.retain(|s| s.iface != name);
                    return Ok(None);
                }
                let map = word_arg(args, 0);
                if !self.crypto.maps.iter().any(|m| m.name == map) {
                    return Err(format!("% Crypto map {map} does not exist (crypto map {map} 10 ipsec-isakmp)"));
                }
                self.crypto.bindings.insert(name, map);
                self.crypto_map_applied(actions);
            }
            _ => {}
        }
        Ok(None)
    }

    // ----- zone-based firewall --------------------------------------------------------

    fn cmd_firewall(&mut self, cmd: Cmd, args: &[Arg], mode: CliMode) -> Result<Option<String>, String> {
        let f = &mut self.firewall;
        let name = word_arg(args, 0);
        match cmd {
            Cmd::ZoneSecurity => {
                if name.eq_ignore_ascii_case(SELF_ZONE) {
                    return Err("% \"self\" is the router's own zone and always exists".into());
                }
                let i = f.zone_mut(&name);
                self.shell.mode = CliMode::ZoneConfig(i);
            }
            Cmd::NoZoneSecurity => {
                if let Some((iface, _)) = f.members.iter().find(|(_, z)| **z == name) {
                    return Err(format!("% Zone {name} has member {iface}; remove zone-member security there first"));
                }
                if let Some(p) = f.zone_pairs.iter().find(|p| p.source == name || p.destination == name) {
                    return Err(format!("% Zone {name} is used by zone-pair {}", p.name));
                }
                f.zones.retain(|z| z.name != name);
            }
            Cmd::ZoneDescription => {
                let CliMode::ZoneConfig(i) = mode else { return Ok(None) };
                if let Some(z) = f.zones.get_mut(i) {
                    z.description = Some(line_arg(args, 0));
                }
            }
            Cmd::ZoneMember => {
                let CliMode::InterfaceConfig(i) = mode else { return Ok(None) };
                if !f.zones.iter().any(|z| z.name == name) {
                    return Err(format!("% Zone {name} does not exist (zone security {name})"));
                }
                f.members.insert(self.interfaces[i].name.clone(), name);
            }
            Cmd::NoZoneMember => {
                let CliMode::InterfaceConfig(i) = mode else { return Ok(None) };
                f.members.remove(&self.interfaces[i].name);
            }
            Cmd::ClassMapInspect | Cmd::ClassMapInspectAll => {
                let i = f.class_map_mut(&name, cmd == Cmd::ClassMapInspectAll);
                self.shell.mode = CliMode::ClassMapConfig(i);
            }
            Cmd::NoClassMapInspect => {
                if let Some(p) = f.policy_maps.iter().find(|p| p.classes.iter().any(|c| c.class == name)) {
                    return Err(format!("% Class-map {name} is being used by policy-map {}", p.name));
                }
                f.class_maps.retain(|c| c.name != name);
            }
            Cmd::MatchProtocol | Cmd::NoMatchProtocol | Cmd::MatchAccessGroup | Cmd::NoMatchAccessGroup => {
                let CliMode::ClassMapConfig(i) = mode else { return Ok(None) };
                let m = match cmd {
                    Cmd::MatchProtocol | Cmd::NoMatchProtocol => {
                        let p = InspectProto::parse(&name).ok_or(format!("% Unknown protocol {name} (use icmp, tcp, udp, http, dns or ntp)"))?;
                        ClassMatch::Protocol(p)
                    }
                    _ => ClassMatch::AccessGroup(match args.first() {
                        Some(Arg::Num(n)) => n.to_string(),
                        _ => name,
                    }),
                };
                let Some(class) = f.class_maps.get_mut(i) else { return Ok(None) };
                class.matches.retain(|x| *x != m);
                if matches!(cmd, Cmd::MatchProtocol | Cmd::MatchAccessGroup) {
                    class.matches.push(m);
                }
            }
            Cmd::PolicyMapInspect => {
                let i = f.policy_map_mut(&name);
                self.shell.mode = CliMode::PolicyMapConfig(i);
            }
            Cmd::NoPolicyMapInspect => {
                if let Some(p) = f.zone_pairs.iter().find(|p| p.policy.as_deref() == Some(name.as_str())) {
                    return Err(format!("% Policy-map {name} is used by zone-pair {}", p.name));
                }
                f.policy_maps.retain(|p| p.name != name);
            }
            Cmd::PolicyClass | Cmd::NoPolicyClass | Cmd::PolicyClassDefault => {
                let CliMode::PolicyMapConfig(pm) = mode else { return Ok(None) };
                if cmd == Cmd::PolicyClassDefault {
                    self.shell.mode = CliMode::PolicyClassConfig(pm, usize::MAX);
                    return Ok(None);
                }
                if cmd == Cmd::PolicyClass && !f.class_maps.iter().any(|c| c.name == name) {
                    return Err(format!("% class-map {name} not configured (class-map type inspect match-any {name})"));
                }
                let Some(policy) = f.policy_maps.get_mut(pm) else { return Ok(None) };
                if cmd == Cmd::NoPolicyClass {
                    policy.classes.retain(|c| c.class != name);
                    return Ok(None);
                }
                let ci = match policy.classes.iter().position(|c| c.class == name) {
                    Some(ci) => ci,
                    None => {
                        policy.classes.push(PolicyClass { class: name, action: None });
                        policy.classes.len() - 1
                    }
                };
                self.shell.mode = CliMode::PolicyClassConfig(pm, ci);
            }
            Cmd::FwInspect | Cmd::FwPass | Cmd::FwDrop => {
                let CliMode::PolicyClassConfig(pm, ci) = mode else { return Ok(None) };
                let action = match cmd {
                    Cmd::FwInspect => FwAction::Inspect,
                    Cmd::FwPass => FwAction::Pass,
                    _ => FwAction::Drop,
                };
                let Some(policy) = f.policy_maps.get_mut(pm) else { return Ok(None) };
                if ci == usize::MAX {
                    if action == FwAction::Inspect {
                        return Err("% class-default only takes drop or pass".into());
                    }
                    policy.default_action = action;
                } else if let Some(c) = policy.classes.get_mut(ci) {
                    c.action = Some(action);
                }
            }
            Cmd::ZonePair => {
                let (source, destination) = (word_arg(args, 1), word_arg(args, 2));
                let i = self.firewall_add_zone_pair(&name, &source, &destination)?;
                self.shell.mode = CliMode::ZonePairConfig(i);
            }
            Cmd::NoZonePair => {
                f.zone_pairs.retain(|p| p.name != name);
                self.rt.firewall.sessions.retain(|s| s.zone_pair != name);
            }
            Cmd::ServicePolicyInspect | Cmd::NoServicePolicyInspect => {
                let CliMode::ZonePairConfig(i) = mode else { return Ok(None) };
                if cmd == Cmd::ServicePolicyInspect && !f.policy_maps.iter().any(|p| p.name == name) {
                    return Err(format!("% policy-map {name} not configured (policy-map type inspect {name})"));
                }
                if let Some(p) = f.zone_pairs.get_mut(i) {
                    p.policy = (cmd == Cmd::ServicePolicyInspect).then_some(name);
                }
            }
            _ => {}
        }
        Ok(None)
    }
}
