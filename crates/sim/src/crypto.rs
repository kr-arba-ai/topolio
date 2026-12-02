//! Site-to-site IPsec VPNs, configured the IOS "crypto map" way.
//!
//! Configuration (all on routers):
//! * `crypto isakmp policy N` + `encryption/hash/authentication/group/lifetime`:
//!   the IKE phase 1 suites this router accepts, lowest number first.
//! * `crypto isakmp key KEY address PEER`: the pre-shared key per peer.
//! * `crypto ipsec transform-set NAME esp-aes 256 esp-sha-hmac` (+ `mode
//!   transport|tunnel`): how the data itself is protected.
//! * `crypto map NAME SEQ ipsec-isakmp` + `set peer`, `set transform-set`,
//!   `match address ACL`, applied with `crypto map NAME` on the outside
//!   interface. The access list picks the "interesting traffic".
//! * `crypto ipsec profile NAME` + `set transform-set`, used by
//!   `tunnel protection ipsec profile NAME` (GRE over IPsec, `tunnel.rs`).
//!
//! What happens:
//! 1. A packet leaving an interface with a crypto map matches a `permit`
//!    line of the map's list. With no IPsec security association (SA) yet,
//!    the packet is dropped (shown as a DROP event, the reason why the first
//!    ping prints `.`) and IKE starts.
//! 2. IKE phase 1, Main Mode, six ISAKMP messages over UDP 500: MM1/MM2
//!    agree on a policy, MM3/MM4 are the Diffie-Hellman exchange, MM5/MM6
//!    prove both sides know the pre-shared key. The IKE SA is then QM_IDLE.
//! 3. IKE phase 2, Quick Mode, three messages: the proxy identities (the
//!    two networks from the access list, mirrored on the peer), the
//!    transform set and the SPIs of the two IPsec SAs.
//! 4. From then on matching packets are wrapped in ESP (protocol 50) to
//!    the peer, and the peer unwraps them. `show crypto ipsec sa` counts
//!    `#pkts encaps` / `#pkts decaps`.
//!
//! The simulation keeps the message flow, states, counters and error
//! cases (no matching policy, wrong key, mismatched access lists or
//! transform sets) but does no real cryptography: an ESP packet carries
//! the original packet, which the packet detail pane labels as encrypted.

use crate::acl::{wildcard_matches, AclEntry};
use crate::addr;
use crate::device::Action;
use crate::events::Layer;
use crate::packet::*;
use crate::router::{Router, SendOutcome};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// An unanswered IKE message is sent again after this long.
const RETRANSMIT_MS: u64 = 2000;
/// ... at most this many times, then the negotiation is given up.
const MAX_TRIES: u8 = 5;
/// After a failed negotiation new traffic waits this long before retrying.
const RETRY_AFTER_MS: u64 = 10_000;
/// Lifetime of IPsec SAs (IOS default).
const IPSEC_LIFETIME_S: u64 = 3600;

// ----- configuration --------------------------------------------------------

/// IKE (phase 1) encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IkeCipher {
    Des,
    TripleDes,
    Aes128,
    Aes192,
    Aes256,
}

impl IkeCipher {
    pub fn config_text(self) -> &'static str {
        match self {
            IkeCipher::Des => "des",
            IkeCipher::TripleDes => "3des",
            IkeCipher::Aes128 => "aes",
            IkeCipher::Aes192 => "aes 192",
            IkeCipher::Aes256 => "aes 256",
        }
    }

    fn description(self) -> &'static str {
        match self {
            IkeCipher::Des => "DES - Data Encryption Standard (56 bit keys).",
            IkeCipher::TripleDes => "Three key triple DES",
            IkeCipher::Aes128 => "AES - Advanced Encryption Standard (128 bit keys).",
            IkeCipher::Aes192 => "AES - Advanced Encryption Standard (192 bit keys).",
            IkeCipher::Aes256 => "AES - Advanced Encryption Standard (256 bit keys).",
        }
    }

    /// `aes` with an optional key size (`aes 256`).
    pub fn parse(word: &str, bits: Option<u32>) -> Option<IkeCipher> {
        match (word, bits) {
            ("des", None) => Some(IkeCipher::Des),
            ("3des", None) => Some(IkeCipher::TripleDes),
            ("aes", None | Some(128)) => Some(IkeCipher::Aes128),
            ("aes", Some(192)) => Some(IkeCipher::Aes192),
            ("aes", Some(256)) => Some(IkeCipher::Aes256),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IkeHash {
    Md5,
    Sha,
    Sha256,
}

impl IkeHash {
    pub fn config_text(self) -> &'static str {
        match self {
            IkeHash::Md5 => "md5",
            IkeHash::Sha => "sha",
            IkeHash::Sha256 => "sha256",
        }
    }

    fn description(self) -> &'static str {
        match self {
            IkeHash::Md5 => "Message Digest 5",
            IkeHash::Sha => "Secure Hash Standard",
            IkeHash::Sha256 => "Secure Hash Standard 2 (256 bit)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IkeAuth {
    PreShare,
    /// Certificates; the simulator has none, so it always fails.
    RsaSig,
}

impl IkeAuth {
    pub fn config_text(self) -> &'static str {
        match self {
            IkeAuth::PreShare => "pre-share",
            IkeAuth::RsaSig => "rsa-sig",
        }
    }

    fn description(self) -> &'static str {
        match self {
            IkeAuth::PreShare => "Pre-Shared Key",
            IkeAuth::RsaSig => "Rivest-Shamir-Adleman Signature",
        }
    }
}

fn group_description(group: u8) -> &'static str {
    match group {
        1 => "#1 (768 bit)",
        2 => "#2 (1024 bit)",
        5 => "#5 (1536 bit)",
        14 => "#14 (2048 bit)",
        _ => "#?",
    }
}

/// `crypto isakmp policy N`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsakmpPolicy {
    pub priority: u16,
    pub encryption: IkeCipher,
    pub hash: IkeHash,
    pub authentication: IkeAuth,
    pub group: u8,
    pub lifetime: u32,
}

impl IsakmpPolicy {
    /// IOS defaults: DES, SHA, RSA signatures, group 1, one day.
    pub fn new(priority: u16) -> Self {
        IsakmpPolicy {
            priority,
            encryption: IkeCipher::Des,
            hash: IkeHash::Sha,
            authentication: IkeAuth::RsaSig,
            group: 1,
            lifetime: 86_400,
        }
    }

    fn proposal(&self) -> IkeProposal {
        IkeProposal {
            encryption: self.encryption,
            hash: self.hash,
            authentication: self.authentication,
            group: self.group,
            lifetime: self.lifetime,
        }
    }

    fn describe(&self, out: &mut String) {
        let _ = writeln!(out, "\tencryption algorithm:\t{}", self.encryption.description());
        let _ = writeln!(out, "\thash algorithm:\t\t{}", self.hash.description());
        let _ = writeln!(out, "\tauthentication method:\t{}", self.authentication.description());
        let _ = writeln!(out, "\tDiffie-Hellman group:\t{}", group_description(self.group));
        let _ = writeln!(out, "\tlifetime:\t\t{} seconds, no volume limit", self.lifetime);
    }
}

/// `crypto isakmp key KEY address PEER [MASK]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsakmpKey {
    pub key: String,
    pub address: Ipv4Addr,
    pub mask: Ipv4Addr,
}

/// ESP encryption of a transform set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EspCipher {
    Des,
    TripleDes,
    Aes128,
    Aes192,
    Aes256,
}

impl EspCipher {
    fn text(self) -> &'static str {
        match self {
            EspCipher::Des => "esp-des",
            EspCipher::TripleDes => "esp-3des",
            EspCipher::Aes128 => "esp-aes",
            EspCipher::Aes192 => "esp-aes 192",
            EspCipher::Aes256 => "esp-aes 256",
        }
    }
}

/// ESP integrity check of a transform set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EspAuth {
    Md5,
    Sha,
    Sha256,
}

impl EspAuth {
    fn text(self) -> &'static str {
        match self {
            EspAuth::Md5 => "esp-md5-hmac",
            EspAuth::Sha => "esp-sha-hmac",
            EspAuth::Sha256 => "esp-sha256-hmac",
        }
    }
}

/// What a transform set asks for. Two routers must agree on all of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspTransform {
    pub cipher: EspCipher,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<EspAuth>,
    /// `mode transport` (only the payload is protected; used for GRE over
    /// IPsec). Tunnel mode, the default, wraps the whole packet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub transport: bool,
}

impl EspTransform {
    /// `esp-aes 256 esp-sha-hmac`.
    pub fn text(&self) -> String {
        match self.auth {
            Some(a) => format!("{} {}", self.cipher.text(), a.text()),
            None => self.cipher.text().to_string(),
        }
    }

    fn mode(&self) -> &'static str {
        if self.transport {
            "Transport"
        } else {
            "Tunnel"
        }
    }

    /// Reads `esp-aes 256 esp-sha-hmac` (the words after the set's name).
    pub fn parse(words: &[&str]) -> Result<EspTransform, String> {
        let mut cipher = None;
        let mut auth = None;
        let mut i = 0;
        while i < words.len() {
            let w = words[i].to_ascii_lowercase();
            let bits = words.get(i + 1).and_then(|b| b.parse::<u32>().ok());
            let c = match w.as_str() {
                "esp-des" => Some(EspCipher::Des),
                "esp-3des" => Some(EspCipher::TripleDes),
                "esp-aes" => {
                    if bits.is_some() {
                        i += 1;
                    }
                    match bits {
                        None | Some(128) => Some(EspCipher::Aes128),
                        Some(192) => Some(EspCipher::Aes192),
                        Some(256) => Some(EspCipher::Aes256),
                        Some(_) => return Err(format!("% Invalid key size {}", bits.unwrap_or(0))),
                    }
                }
                _ => None,
            };
            let a = match w.as_str() {
                "esp-md5-hmac" => Some(EspAuth::Md5),
                "esp-sha-hmac" => Some(EspAuth::Sha),
                "esp-sha256-hmac" => Some(EspAuth::Sha256),
                _ => None,
            };
            match (c, a) {
                (Some(c), _) if cipher.is_none() => cipher = Some(c),
                (_, Some(a)) if auth.is_none() => auth = Some(a),
                _ => return Err(format!("% Invalid transform \"{}\" (use esp-des|esp-3des|esp-aes [128|192|256] and esp-md5-hmac|esp-sha-hmac|esp-sha256-hmac)", words[i])),
            }
            i += 1;
        }
        let cipher = cipher.ok_or("% An ESP encryption transform (esp-aes, esp-3des, esp-des) is required")?;
        Ok(EspTransform { cipher, auth, transport: false })
    }
}

/// `crypto ipsec transform-set NAME ...`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformSet {
    pub name: String,
    pub transform: EspTransform,
}

/// One `crypto map NAME SEQ ipsec-isakmp` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoMapEntry {
    pub name: String,
    pub seq: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform_set: Option<String>,
    /// `match address`: the access list naming the interesting traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acl: Option<String>,
}

/// `crypto ipsec profile NAME` (for `tunnel protection`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpsecProfile {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform_set: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<IsakmpPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<IsakmpKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transform_sets: Vec<TransformSet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maps: Vec<CryptoMapEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<IpsecProfile>,
    /// `crypto map NAME` on interfaces: interface name -> map name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bindings: BTreeMap<String, String>,
}

impl CryptoConfig {
    pub fn is_empty(&self) -> bool {
        *self == CryptoConfig::default()
    }

    /// Finds or creates a policy, keeping them sorted by priority.
    pub fn policy_mut(&mut self, priority: u16) -> usize {
        if let Some(i) = self.policies.iter().position(|p| p.priority == priority) {
            return i;
        }
        self.policies.push(IsakmpPolicy::new(priority));
        self.policies.sort_by_key(|p| p.priority);
        self.policies.iter().position(|p| p.priority == priority).unwrap_or(0)
    }

    /// The policies offered and accepted; the default suite when none is set.
    fn effective_policies(&self) -> Vec<IsakmpPolicy> {
        if self.policies.is_empty() {
            vec![IsakmpPolicy::new(65535)]
        } else {
            self.policies.clone()
        }
    }

    fn key_for(&self, peer: Ipv4Addr) -> Option<&str> {
        // The most specific matching key wins.
        self.keys
            .iter()
            .filter(|k| addr::network(peer, k.mask) == addr::network(k.address, k.mask))
            .max_by_key(|k| u32::from(k.mask))
            .map(|k| k.key.as_str())
    }

    pub fn transform_set(&self, name: &str) -> Option<&TransformSet> {
        self.transform_sets.iter().find(|t| t.name == name)
    }

    /// Finds or creates a crypto map entry, keeping entries sorted.
    pub fn map_entry_mut(&mut self, name: &str, seq: u32) -> (usize, bool) {
        if let Some(i) = self.maps.iter().position(|m| m.name == name && m.seq == seq) {
            return (i, false);
        }
        self.maps.push(CryptoMapEntry { name: name.to_string(), seq, peer: None, transform_set: None, acl: None });
        self.maps.sort_by(|a, b| (&a.name, a.seq).cmp(&(&b.name, b.seq)));
        (self.maps.iter().position(|m| m.name == name && m.seq == seq).unwrap_or(0), true)
    }

    pub fn profile_mut(&mut self, name: &str) -> usize {
        if let Some(i) = self.profiles.iter().position(|p| p.name == name) {
            return i;
        }
        self.profiles.push(IpsecProfile { name: name.to_string(), transform_set: None });
        self.profiles.len() - 1
    }
}

// ----- on the wire ------------------------------------------------------------

/// A phase 1 suite as offered in MM1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IkeProposal {
    pub encryption: IkeCipher,
    pub hash: IkeHash,
    pub authentication: IkeAuth,
    pub group: u8,
    pub lifetime: u32,
}

impl IkeProposal {
    fn same_suite(&self, other: &IkeProposal) -> bool {
        (self.encryption, self.hash, self.authentication, self.group)
            == (other.encryption, other.hash, other.authentication, other.group)
    }

    fn text(&self) -> String {
        format!(
            "{}, {}, {}, group {}, lifetime {} s",
            self.encryption.config_text(),
            self.hash.config_text(),
            self.authentication.config_text(),
            self.group,
            self.lifetime
        )
    }
}

/// The traffic an IPsec SA protects, as the sender sees it: its own
/// networks (`local`) and the peer's (`remote`), as address + wildcard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyId {
    /// IP protocol number; 0 = any.
    pub proto: u8,
    pub local: (Ipv4Addr, Ipv4Addr),
    pub remote: (Ipv4Addr, Ipv4Addr),
}

impl ProxyId {
    /// From a `permit` line of an extended access list.
    fn from_acl(e: &AclEntry) -> ProxyId {
        match &e.ext {
            Some(x) => ProxyId { proto: x.proto.number(), local: (e.network, e.wildcard), remote: (x.dst, x.dst_wildcard) },
            None => ProxyId { proto: 0, local: (e.network, e.wildcard), remote: (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST) },
        }
    }

    fn mirrored(&self) -> ProxyId {
        ProxyId { proto: self.proto, local: self.remote, remote: self.local }
    }

    /// Does an outgoing packet fall into this SA?
    fn covers(&self, pkt: &Ipv4Packet) -> bool {
        let proto_ok = match (self.proto, &pkt.payload) {
            (0, _) => true,
            (1, IpPayload::Icmp(_)) | (6, IpPayload::Tcp(_)) | (17, IpPayload::Udp(_)) => true,
            (47, IpPayload::Gre(_)) | (50, IpPayload::Esp(_)) | (89, IpPayload::Ospf(_)) => true,
            _ => false,
        };
        proto_ok && wildcard_matches(self.local.0, self.local.1, pkt.src) && wildcard_matches(self.remote.0, self.remote.1, pkt.dst)
    }

    /// `(192.168.1.0/255.255.255.0/0/0)` as `show crypto ipsec sa` prints it.
    fn ident(&(net, wildcard): &(Ipv4Addr, Ipv4Addr), proto: u8) -> String {
        format!("({net}/{}/{proto}/0)", Ipv4Addr::from(!u32::from(wildcard)))
    }

    fn text(&self) -> String {
        let side = |(net, w): (Ipv4Addr, Ipv4Addr)| match u32::from(w) {
            u32::MAX => "any".to_string(),
            0 => format!("host {net}"),
            _ => format!("{net}/{}", addr::mask_to_prefix(Ipv4Addr::from(!u32::from(w))).unwrap_or(0)),
        };
        let proto = match self.proto {
            0 => "ip".to_string(),
            1 => "icmp".into(),
            6 => "tcp".into(),
            17 => "udp".into(),
            47 => "gre".into(),
            n => n.to_string(),
        };
        format!("{proto} {} → {}", side(self.local), side(self.remote))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IkeExchange {
    /// Phase 1 ("Identity Protection").
    MainMode,
    /// Phase 2.
    QuickMode,
    Informational,
}

impl IkeExchange {
    fn label(self) -> &'static str {
        match self {
            IkeExchange::MainMode => "Identity Protection (Main Mode) (2)",
            IkeExchange::QuickMode => "Quick Mode (32)",
            IkeExchange::Informational => "Informational (5)",
        }
    }
}

#[derive(Clone, Debug)]
pub enum IsakmpBody {
    /// MM1: every phase 1 suite the initiator accepts.
    Proposals(Vec<IkeProposal>),
    /// MM2: the suite the responder picked.
    Chosen(IkeProposal),
    /// MM3 / MM4: Diffie-Hellman public value and nonce.
    KeyExchange { group: u8 },
    /// MM5 / MM6: identity and a hash only someone with the right
    /// pre-shared key can compute.
    Auth { id: Ipv4Addr, hash: u32 },
    /// QM1: what to protect, how, and the initiator's inbound SPI.
    QuickOffer { proxy: ProxyId, transforms: Vec<EspTransform>, spi: u32 },
    /// QM2: accepted, with the responder's inbound SPI.
    QuickAccept { proxy: ProxyId, transform: EspTransform, spi: u32 },
    /// QM3: acknowledgement.
    QuickDone,
    /// Something was refused (NO_PROPOSAL_CHOSEN, AUTHENTICATION_FAILED, ...).
    Notify(&'static str),
}

/// An ISAKMP message (UDP 500).
#[derive(Clone, Debug)]
pub struct IsakmpMessage {
    pub icookie: u64,
    pub rcookie: u64,
    pub exchange: IkeExchange,
    pub msg_id: u32,
    /// MM1-MM6, QM1-QM3; 0 for informational messages.
    pub step: u8,
    pub body: IsakmpBody,
}

impl IsakmpMessage {
    fn step_label(&self) -> String {
        match self.exchange {
            IkeExchange::MainMode => format!("MM{}", self.step),
            IkeExchange::QuickMode => format!("QM{}", self.step),
            IkeExchange::Informational => "INFO".into(),
        }
    }

    fn body_text(&self) -> String {
        match &self.body {
            IsakmpBody::Proposals(p) => format!("SA proposals: {}", p.len()),
            IsakmpBody::Chosen(p) => format!("SA chosen: {}", p.text()),
            IsakmpBody::KeyExchange { group } => format!("Key exchange (DH group {group}) + nonce"),
            IsakmpBody::Auth { id, .. } => format!("ID {id} + hash (pre-shared key)"),
            IsakmpBody::QuickOffer { proxy, .. } => format!("IPsec proposal for {}", proxy.text()),
            IsakmpBody::QuickAccept { transform, .. } => format!("IPsec accepted: {}", transform.text()),
            IsakmpBody::QuickDone => "Quick mode done".into(),
            IsakmpBody::Notify(what) => format!("Notify {what}"),
        }
    }

    pub fn summary(&self, src: Ipv4Addr, dst: Ipv4Addr) -> String {
        format!("ISAKMP {} {} → {}: {}", self.step_label(), src, dst, self.body_text())
    }

    pub fn layer(&self) -> Layer {
        let mut layer = Layer::new("ISAKMP")
            .field("Initiator cookie", format!("0x{:016X}", self.icookie))
            .field("Responder cookie", format!("0x{:016X}", self.rcookie))
            .field("Version", "1.0")
            .field("Exchange type", self.exchange.label())
            .field("Message ID", format!("0x{:08X}", self.msg_id))
            .field("Step", self.step_label());
        let encrypted = matches!(self.exchange, IkeExchange::QuickMode) || (self.exchange == IkeExchange::MainMode && self.step >= 5);
        if encrypted {
            layer = layer.field("Flags", "Encryption (payload shown by the simulator)");
        }
        match &self.body {
            IsakmpBody::Proposals(list) => {
                for (n, p) in list.iter().enumerate() {
                    layer = layer.field(&format!("Proposal {}", n + 1), p.text());
                }
            }
            IsakmpBody::Chosen(p) => layer = layer.field("Chosen proposal", p.text()),
            IsakmpBody::KeyExchange { group } => {
                layer = layer.field("Key exchange", format!("Diffie-Hellman group {group} public value")).field("Nonce", "present")
            }
            IsakmpBody::Auth { id, hash } => {
                layer = layer.field("Identification", format!("IPv4 address {id}")).field("Hash", format!("0x{hash:08X}"))
            }
            IsakmpBody::QuickOffer { proxy, transforms, spi } => {
                layer = layer
                    .field("Proxy (local)", ProxyId::ident(&proxy.local, proxy.proto))
                    .field("Proxy (remote)", ProxyId::ident(&proxy.remote, proxy.proto))
                    .field("SPI", format!("0x{spi:08X}"));
                for (n, t) in transforms.iter().enumerate() {
                    layer = layer.field(&format!("Transform {}", n + 1), format!("{} ({})", t.text(), t.mode()));
                }
            }
            IsakmpBody::QuickAccept { proxy, transform, spi } => {
                layer = layer
                    .field("Proxy (local)", ProxyId::ident(&proxy.local, proxy.proto))
                    .field("Proxy (remote)", ProxyId::ident(&proxy.remote, proxy.proto))
                    .field("SPI", format!("0x{spi:08X}"))
                    .field("Transform", format!("{} ({})", transform.text(), transform.mode()))
            }
            IsakmpBody::QuickDone => layer = layer.field("Hash", "present"),
            IsakmpBody::Notify(what) => layer = layer.field("Notify", *what),
        }
        layer
    }
}

/// An ESP packet (protocol 50). `inner` is the protected packet: in
/// tunnel mode a whole packet with its own header, in transport mode the
/// original packet whose payload was protected.
#[derive(Clone, Debug)]
pub struct EspPacket {
    pub spi: u32,
    pub seq: u32,
    pub transform: EspTransform,
    pub inner: Box<Ipv4Packet>,
}

impl EspPacket {
    pub fn summary(&self, src: Ipv4Addr, dst: Ipv4Addr) -> String {
        format!("ESP (SPI=0x{:08X}, seq={}) {src} → {dst}", self.spi, self.seq)
    }

    pub fn layer(&self) -> Layer {
        Layer::new("ESP")
            .field("SPI", format!("0x{:08X}", self.spi))
            .field("Sequence", self.seq)
            .field("Mode", self.transform.mode())
            .field("Encrypted data", format!("{} ({} bytes, unreadable on the wire)", self.transform.text(), 64 + self.seq % 7 * 8))
            .field("Authentication data", if self.transform.auth.is_some() { "ICV present" } else { "none" })
            .field("Protected packet (simulator only)", self.inner.summary())
    }
}

// ----- runtime state ------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IkeState {
    MmNoState,
    MmSaSetup,
    MmKeyExch,
    QmIdle,
}

impl IkeState {
    fn label(self) -> &'static str {
        match self {
            IkeState::MmNoState => "MM_NO_STATE",
            IkeState::MmSaSetup => "MM_SA_SETUP",
            IkeState::MmKeyExch => "MM_KEY_EXCH",
            IkeState::QmIdle => "QM_IDLE",
        }
    }
}

/// A message waiting for its answer (initiator) or the last answer given
/// (responder, re-sent if the same request comes again).
#[derive(Clone, Debug)]
struct Sent {
    msg: IsakmpMessage,
    at: u64,
    tries: u8,
}

/// IKE phase 1 security association with one peer.
#[derive(Clone, Debug)]
pub struct IkeSa {
    pub peer: Ipv4Addr,
    pub local: Ipv4Addr,
    pub initiator: bool,
    pub icookie: u64,
    pub rcookie: u64,
    pub state: IkeState,
    pub proposal: Option<IkeProposal>,
    pub conn_id: u32,
    pub created: u64,
    last: Option<Sent>,
}

/// Where an SA's settings came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaOrigin {
    /// Crypto map name and entry number.
    Map(String, u32),
    /// IPsec profile of a protected tunnel.
    Profile(String),
}

/// What to protect and how: worked out from a crypto map entry or a
/// tunnel's profile.
#[derive(Clone, Debug)]
struct Target {
    peer: Ipv4Addr,
    local: Ipv4Addr,
    /// The interface whose `show crypto ipsec sa` section lists the SA.
    iface: String,
    proxy: ProxyId,
    transform: EspTransform,
    origin: SaOrigin,
}

/// A phase 2 negotiation started by this router.
#[derive(Clone, Debug)]
struct Phase2 {
    target: Target,
    msg_id: u32,
    spi_in: u32,
    last: Option<Sent>,
}

/// A pair of IPsec SAs (inbound and outbound) with one peer.
#[derive(Clone, Debug)]
pub struct IpsecSa {
    pub peer: Ipv4Addr,
    pub local: Ipv4Addr,
    pub iface: String,
    pub proxy: ProxyId,
    pub transform: EspTransform,
    pub origin: SaOrigin,
    pub spi_in: u32,
    pub spi_out: u32,
    pub encaps: u64,
    pub decaps: u64,
    pub created: u64,
    pub conn_id: u32,
}

#[derive(Debug, Default)]
pub struct CryptoRuntime {
    pub ike: Vec<IkeSa>,
    phase2: Vec<Phase2>,
    pub sas: Vec<IpsecSa>,
    counter: u32,
    /// Peers whose negotiation failed, and when (new tries wait a little).
    failed: BTreeMap<Ipv4Addr, u64>,
    /// Bad SPIs already reported (logged once each).
    bad_spi_logged: Vec<u32>,
    pub isakmp_on: bool,
}

/// What [`Router::crypto_outbound`] decided for a packet.
pub enum Outbound {
    /// Not for IPsec: send as it is.
    Clear(Ipv4Packet),
    /// Wrapped in ESP, addressed to the peer.
    Protected(Ipv4Packet),
    /// Dropped while IKE negotiates.
    Held,
}

/// FNV-1a: stands in for the keyed hash of MM5/MM6.
fn digest(parts: &[&[u8]]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for part in parts {
        for b in *part {
            h ^= *b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
    }
    h
}

fn auth_hash(key: &str, icookie: u64, rcookie: u64, id: Ipv4Addr) -> u32 {
    digest(&[key.as_bytes(), &icookie.to_be_bytes(), &rcookie.to_be_bytes(), &id.octets()])
}

fn log(actions: &mut Vec<Action>, text: String) {
    actions.push(Action::Console(format!("\n{text}\n")));
}

fn sa_matches(sa: &IkeSa, msg: &IsakmpMessage) -> bool {
    sa.icookie == msg.icookie && (sa.rcookie == msg.rcookie || sa.rcookie == 0 || msg.rcookie == 0)
}

impl Router {
    // ----- helpers ---------------------------------------------------------

    /// A fresh 32-bit value for cookies and SPIs (repeatable: the
    /// simulation is deterministic).
    fn crypto_random(&mut self, salt: Ipv4Addr) -> u32 {
        self.rt.crypto.counter = self.rt.crypto.counter.wrapping_add(1);
        let mac = self.interfaces.first().map(|i| i.mac.0).unwrap_or_default();
        let h = digest(&[&mac, &salt.octets(), &self.rt.crypto.counter.to_be_bytes(), &self.rt.now_ms.to_be_bytes()]);
        h | 0x1000_0000
    }

    fn crypto_cookie(&mut self, salt: Ipv4Addr) -> u64 {
        ((self.crypto_random(salt) as u64) << 32) | self.crypto_random(salt) as u64
    }

    fn next_conn_id(&self) -> u32 {
        let used = self.rt.crypto.ike.iter().map(|s| s.conn_id).chain(self.rt.crypto.sas.iter().map(|s| s.conn_id));
        used.max().map_or(1001, |m| m + 1)
    }

    /// Sends an ISAKMP message and remembers it. A message lost while ARP
    /// resolves the next hop is re-sent after a second.
    fn isakmp_send(&mut self, local: Ipv4Addr, peer: Ipv4Addr, msg: IsakmpMessage, tries: u8, actions: &mut Vec<Action>) -> Sent {
        let pkt = Ipv4Packet {
            src: local,
            dst: peer,
            ttl: DEFAULT_TTL,
            payload: IpPayload::Udp(UdpDatagram { src_port: ISAKMP_PORT, dst_port: ISAKMP_PORT, data: UdpData::Isakmp(msg.clone()) }),
        };
        let now = self.rt.now_ms;
        let sent = matches!(self.send_ip(pkt, actions), SendOutcome::Sent);
        let at = if sent { now } else { now.saturating_sub(RETRANSMIT_MS / 2) };
        Sent { msg, at, tries }
    }

    fn ike_index(&self, peer: Ipv4Addr, msg: &IsakmpMessage) -> Option<usize> {
        self.rt.crypto.ike.iter().position(|s| s.peer == peer && sa_matches(s, msg))
    }

    fn give_up(&mut self, peer: Ipv4Addr, actions: &mut Vec<Action>, why: String) {
        self.rt.crypto.ike.retain(|s| !(s.peer == peer && s.state != IkeState::QmIdle));
        self.rt.crypto.phase2.retain(|p| p.target.peer != peer);
        self.rt.crypto.failed.insert(peer, self.rt.now_ms);
        log(actions, why);
    }

    /// The transform set a crypto map entry or profile names.
    fn transform_named(&self, name: Option<&String>) -> Option<EspTransform> {
        name.and_then(|n| self.crypto.transform_set(n)).map(|t| t.transform)
    }

    // ----- what to protect ------------------------------------------------------

    /// Does a packet leaving `iface` need IPsec, and with which settings?
    fn crypto_target(&self, iface: usize, pkt: &Ipv4Packet) -> Option<Target> {
        let ifc = &self.interfaces[iface];
        let local = ifc.addr?.ip;
        // GRE over IPsec: GRE packets of a tunnel with `tunnel protection`.
        if let IpPayload::Gre(_) = pkt.payload {
            for t in self.interfaces.iter() {
                let Some(cfg) = &t.tunnel else { continue };
                let Some(profile) = &cfg.protection else { continue };
                if cfg.source_ip != Some(pkt.src) || cfg.destination != Some(pkt.dst) {
                    continue;
                }
                let p = self.crypto.profiles.iter().find(|p| &p.name == profile)?;
                let transform = self.transform_named(p.transform_set.as_ref())?;
                return Some(Target {
                    peer: pkt.dst,
                    local: pkt.src,
                    iface: t.name.clone(),
                    proxy: ProxyId { proto: 47, local: (pkt.src, Ipv4Addr::UNSPECIFIED), remote: (pkt.dst, Ipv4Addr::UNSPECIFIED) },
                    transform,
                    origin: SaOrigin::Profile(profile.clone()),
                });
            }
        }
        let map = self.crypto.bindings.get(&ifc.name)?;
        for entry in self.crypto.maps.iter().filter(|m| &m.name == map) {
            let (Some(peer), Some(acl)) = (entry.peer, entry.acl.as_ref()) else { continue };
            let Some(transform) = self.transform_named(entry.transform_set.as_ref()) else { continue };
            let Some(lines) = self.acl_lines(acl) else { continue };
            // A `deny` line means "not with this entry"; the next one may still match.
            let Some(line) = lines.iter().find(|e| e.matches_packet(pkt)) else { continue };
            if !line.permit {
                continue;
            }
            return Some(Target {
                peer,
                local,
                iface: ifc.name.clone(),
                proxy: ProxyId::from_acl(line),
                transform,
                origin: SaOrigin::Map(entry.name.clone(), entry.seq),
            });
        }
        None
    }

    /// Called for every packet about to leave `iface` (see `send_ip_via`).
    pub(crate) fn crypto_outbound(&mut self, iface: usize, pkt: Ipv4Packet, actions: &mut Vec<Action>) -> Outbound {
        // IKE itself and packets already encrypted are never protected again.
        let is_ike = matches!(&pkt.payload, IpPayload::Udp(UdpDatagram { data: UdpData::Isakmp(_), .. }));
        if is_ike || matches!(pkt.payload, IpPayload::Esp(_)) || pkt.dst.is_multicast() {
            return Outbound::Clear(pkt);
        }
        let Some(target) = self.crypto_target(iface, &pkt) else { return Outbound::Clear(pkt) };

        let sa = self.rt.crypto.sas.iter_mut().find(|s| s.peer == target.peer && s.proxy.covers(&pkt));
        if let Some(sa) = sa {
            sa.encaps += 1;
            let (src, dst) = if sa.transform.transport { (pkt.src, pkt.dst) } else { (sa.local, sa.peer) };
            let esp = EspPacket { spi: sa.spi_out, seq: sa.encaps as u32, transform: sa.transform, inner: Box::new(pkt) };
            return Outbound::Protected(Ipv4Packet { src, dst, ttl: DEFAULT_TTL, payload: IpPayload::Esp(esp) });
        }

        let peer = target.peer;
        let started = self.crypto_start(target, actions);
        let reason = if started {
            format!("IPsec: no security association with {peer} yet, IKE negotiation started")
        } else {
            format!("IPsec: waiting for IKE with {peer}")
        };
        let frame = Frame::new(self.interfaces[iface].mac, crate::addr::MacAddr::ZERO, FramePayload::Ipv4(pkt));
        actions.push(Action::Dropped { iface, frame, reason });
        Outbound::Held
    }

    /// Starts (or continues) the negotiation for `target`. True if a new
    /// exchange began.
    fn crypto_start(&mut self, target: Target, actions: &mut Vec<Action>) -> bool {
        let now = self.rt.now_ms;
        let peer = target.peer;
        if self.rt.crypto.failed.get(&peer).is_some_and(|t| now < t + RETRY_AFTER_MS) {
            return false;
        }
        // A phase 2 still waiting for a phase 1 that is gone is started again.
        let has_ike = self.rt.crypto.ike.iter().any(|s| s.peer == peer);
        if !has_ike {
            self.rt.crypto.phase2.retain(|p| p.target.peer != peer || p.last.is_some());
        }
        if self.rt.crypto.phase2.iter().any(|p| p.target.peer == peer && p.target.proxy == target.proxy) {
            return false;
        }
        let policies = self.crypto.effective_policies();
        if policies.iter().all(|p| p.authentication == IkeAuth::PreShare) && self.crypto.key_for(peer).is_none() {
            self.give_up(peer, actions, format!("%CRYPTO-4-IKMP_NO_PRESHARED_KEY: no pre-shared key for peer {peer} (crypto isakmp key ... address {peer})"));
            return false;
        }
        let spi_in = self.crypto_random(peer);
        let msg_id = self.crypto_random(peer);
        self.rt.crypto.phase2.push(Phase2 { target: target.clone(), msg_id, spi_in, last: None });

        match self.rt.crypto.ike.iter().position(|s| s.peer == peer) {
            Some(i) if self.rt.crypto.ike[i].state == IkeState::QmIdle => self.send_qm1(peer, actions),
            Some(_) => {} // phase 1 is running; QM1 follows when it is done
            None => {
                let icookie = self.crypto_cookie(peer);
                let conn_id = self.next_conn_id();
                let msg = IsakmpMessage {
                    icookie,
                    rcookie: 0,
                    exchange: IkeExchange::MainMode,
                    msg_id: 0,
                    step: 1,
                    body: IsakmpBody::Proposals(policies.iter().map(|p| p.proposal()).collect()),
                };
                let sent = self.isakmp_send(target.local, peer, msg, 0, actions);
                self.rt.crypto.ike.push(IkeSa {
                    peer,
                    local: target.local,
                    initiator: true,
                    icookie,
                    rcookie: 0,
                    state: IkeState::MmNoState,
                    proposal: None,
                    conn_id,
                    created: now,
                    last: Some(sent),
                });
            }
        }
        true
    }

    /// Sends QM1 for every phase 2 waiting on `peer`.
    fn send_qm1(&mut self, peer: Ipv4Addr, actions: &mut Vec<Action>) {
        let Some(sa) = self.rt.crypto.ike.iter().find(|s| s.peer == peer && s.state == IkeState::QmIdle) else { return };
        let (icookie, rcookie) = (sa.icookie, sa.rcookie);
        for i in 0..self.rt.crypto.phase2.len() {
            let p = &self.rt.crypto.phase2[i];
            if p.target.peer != peer || p.last.is_some() {
                continue;
            }
            let msg = IsakmpMessage {
                icookie,
                rcookie,
                exchange: IkeExchange::QuickMode,
                msg_id: p.msg_id,
                step: 1,
                body: IsakmpBody::QuickOffer { proxy: p.target.proxy, transforms: vec![p.target.transform], spi: p.spi_in },
            };
            let local = p.target.local;
            let sent = self.isakmp_send(local, peer, msg, 0, actions);
            self.rt.crypto.phase2[i].last = Some(sent);
        }
    }

    // ----- receiving ISAKMP --------------------------------------------------------

    pub(crate) fn isakmp_receive(&mut self, iface: usize, peer: Ipv4Addr, local: Ipv4Addr, msg: IsakmpMessage, now: u64, actions: &mut Vec<Action>) {
        let reply = |msg: &IsakmpMessage, step: u8, body: IsakmpBody| IsakmpMessage { step, body, ..msg.clone() };
        match (msg.exchange, msg.step, &msg.body) {
            (_, _, IsakmpBody::Notify(what)) => {
                let what = *what;
                if self.rt.crypto.ike.iter().any(|s| s.peer == peer && s.initiator)
                    || self.rt.crypto.phase2.iter().any(|p| p.target.peer == peer)
                {
                    let stage = if msg.exchange == IkeExchange::QuickMode { "phase 2 (IPsec)" } else { "phase 1 (ISAKMP)" };
                    self.give_up(peer, actions, format!("%CRYPTO-4-IKE_NEGOTIATION_FAILED: {stage} with {peer} refused by the peer: {what}"));
                }
            }

            // ----- Main Mode, responder side -----
            (IkeExchange::MainMode, 1, IsakmpBody::Proposals(offers)) => {
                if let Some(i) = self.ike_index(peer, &msg) {
                    self.resend_last(i, actions);
                    return;
                }
                // Both routers started at the same moment (GRE over IPsec:
                // each side's first OSPF hello). The higher address keeps
                // initiating; the lower one gives way and answers.
                let racing = self.rt.crypto.ike.iter().any(|s| s.peer == peer && s.initiator && s.state == IkeState::MmNoState);
                if racing && local > peer {
                    return;
                }
                // A new MM1 replaces an older phase 1 with the same peer.
                self.rt.crypto.ike.retain(|s| s.peer != peer);
                let mine = self.crypto.effective_policies();
                let chosen = mine.iter().find_map(|p| offers.iter().find(|o| o.same_suite(&p.proposal())).map(|o| (p, o)));
                let Some((policy, offer)) = chosen else {
                    log(actions, format!("%CRYPTO-6-IKMP_MODE_FAILURE: Processing of Main mode failed with peer at {peer} (no matching isakmp policy)"));
                    let notify = reply(&msg, 0, IsakmpBody::Notify("NO_PROPOSAL_CHOSEN"));
                    self.isakmp_send(local, peer, IsakmpMessage { exchange: IkeExchange::Informational, ..notify }, 0, actions);
                    return;
                };
                let proposal = IkeProposal { lifetime: policy.lifetime.min(offer.lifetime), ..*offer };
                let rcookie = self.crypto_cookie(peer);
                let conn_id = self.next_conn_id();
                let out = IsakmpMessage { rcookie, ..reply(&msg, 2, IsakmpBody::Chosen(proposal)) };
                let sent = self.isakmp_send(local, peer, out, 0, actions);
                self.rt.crypto.ike.push(IkeSa {
                    peer,
                    local,
                    initiator: false,
                    icookie: msg.icookie,
                    rcookie,
                    state: IkeState::MmSaSetup,
                    proposal: Some(proposal),
                    conn_id,
                    created: now,
                    last: Some(sent),
                });
            }
            (IkeExchange::MainMode, 3, IsakmpBody::KeyExchange { .. }) => {
                let Some(i) = self.ike_index(peer, &msg) else { return };
                if self.rt.crypto.ike[i].state != IkeState::MmSaSetup {
                    return self.resend_last(i, actions);
                }
                let group = self.rt.crypto.ike[i].proposal.map_or(1, |p| p.group);
                let sent = self.isakmp_send(local, peer, reply(&msg, 4, IsakmpBody::KeyExchange { group }), 0, actions);
                let sa = &mut self.rt.crypto.ike[i];
                sa.state = IkeState::MmKeyExch;
                sa.last = Some(sent);
            }
            (IkeExchange::MainMode, 5, IsakmpBody::Auth { id, hash }) => {
                let Some(i) = self.ike_index(peer, &msg) else { return };
                if self.rt.crypto.ike[i].state != IkeState::MmKeyExch {
                    return self.resend_last(i, actions);
                }
                let sa = self.rt.crypto.ike[i].clone();
                let rsa = sa.proposal.is_some_and(|p| p.authentication == IkeAuth::RsaSig);
                let key = self.crypto.key_for(peer).map(str::to_string);
                let ok = !rsa && key.as_deref().is_some_and(|k| auth_hash(k, sa.icookie, sa.rcookie, *id) == *hash);
                if !ok {
                    let why = if rsa {
                        "authentication rsa-sig needs certificates, which the simulator does not have (use authentication pre-share)".to_string()
                    } else if key.is_none() {
                        format!("no pre-shared key for {peer}")
                    } else {
                        "pre-shared keys do not match".to_string()
                    };
                    log(actions, format!("%CRYPTO-4-IKMP_BAD_MESSAGE: IKE message from {peer} failed its sanity check or is malformed ({why})"));
                    self.rt.crypto.ike.remove(i);
                    let notify = reply(&msg, 0, IsakmpBody::Notify("AUTHENTICATION_FAILED"));
                    self.isakmp_send(local, peer, IsakmpMessage { exchange: IkeExchange::Informational, ..notify }, 0, actions);
                    return;
                }
                let my_hash = auth_hash(key.as_deref().unwrap_or_default(), sa.icookie, sa.rcookie, local);
                let sent = self.isakmp_send(local, peer, reply(&msg, 6, IsakmpBody::Auth { id: local, hash: my_hash }), 0, actions);
                let sa = &mut self.rt.crypto.ike[i];
                sa.state = IkeState::QmIdle;
                sa.last = Some(sent);
                // Traffic of ours that was waiting (we gave way in a race) can go now.
                self.send_qm1(peer, actions);
            }

            // ----- Main Mode, initiator side -----
            (IkeExchange::MainMode, 2, IsakmpBody::Chosen(p)) => {
                let Some(i) = self.ike_index(peer, &msg) else { return };
                if !self.rt.crypto.ike[i].initiator || self.rt.crypto.ike[i].state != IkeState::MmNoState {
                    return;
                }
                let group = p.group;
                let out = reply(&msg, 3, IsakmpBody::KeyExchange { group });
                let sent = self.isakmp_send(local, peer, out, 0, actions);
                let sa = &mut self.rt.crypto.ike[i];
                sa.rcookie = msg.rcookie;
                sa.proposal = Some(*p);
                sa.state = IkeState::MmSaSetup;
                sa.last = Some(sent);
            }
            (IkeExchange::MainMode, 4, IsakmpBody::KeyExchange { .. }) => {
                let Some(i) = self.ike_index(peer, &msg) else { return };
                if !self.rt.crypto.ike[i].initiator || self.rt.crypto.ike[i].state != IkeState::MmSaSetup {
                    return;
                }
                let sa = self.rt.crypto.ike[i].clone();
                let key = self.crypto.key_for(peer).unwrap_or_default().to_string();
                let hash = auth_hash(&key, sa.icookie, sa.rcookie, local);
                let sent = self.isakmp_send(local, peer, reply(&msg, 5, IsakmpBody::Auth { id: local, hash }), 0, actions);
                let sa = &mut self.rt.crypto.ike[i];
                sa.state = IkeState::MmKeyExch;
                sa.last = Some(sent);
            }
            (IkeExchange::MainMode, 6, IsakmpBody::Auth { id, hash }) => {
                let Some(i) = self.ike_index(peer, &msg) else { return };
                if !self.rt.crypto.ike[i].initiator || self.rt.crypto.ike[i].state != IkeState::MmKeyExch {
                    return;
                }
                let sa = self.rt.crypto.ike[i].clone();
                let key = self.crypto.key_for(peer).unwrap_or_default().to_string();
                if auth_hash(&key, sa.icookie, sa.rcookie, *id) != *hash {
                    self.give_up(peer, actions, format!("%CRYPTO-4-IKMP_BAD_MESSAGE: IKE message from {peer} failed its sanity check or is malformed"));
                    return;
                }
                let sa = &mut self.rt.crypto.ike[i];
                sa.state = IkeState::QmIdle;
                sa.last = None;
                self.send_qm1(peer, actions);
            }

            // ----- Quick Mode -----
            (IkeExchange::QuickMode, 1, IsakmpBody::QuickOffer { proxy, transforms, spi }) => {
                let Some(i) = self.ike_index(peer, &msg) else { return };
                if self.rt.crypto.ike[i].state != IkeState::QmIdle {
                    return;
                }
                // A repeated QM1 (our QM2 got lost): answer again.
                if let Some(sa) = self.rt.crypto.sas.iter().find(|s| s.peer == peer && s.spi_out == *spi) {
                    let out = reply(&msg, 2, IsakmpBody::QuickAccept { proxy: *proxy, transform: sa.transform, spi: sa.spi_in });
                    self.isakmp_send(local, peer, out, 0, actions);
                    return;
                }
                let wanted = proxy.mirrored();
                // Both sides offered the same flow at once: as in phase 1 the
                // higher address keeps its own offer and the lower one answers.
                let racing = self.rt.crypto.phase2.iter().any(|p| p.target.peer == peer && p.target.proxy == wanted && p.last.is_some());
                if racing {
                    if local > peer {
                        return;
                    }
                    self.rt.crypto.phase2.retain(|p| !(p.target.peer == peer && p.target.proxy == wanted));
                }
                let target = match self.crypto_target_for_peer(iface, peer, local, &wanted) {
                    Ok(t) => t,
                    Err(why) => {
                        log(actions, format!("%CRYPTO-6-IPSEC_PROPOSAL_REJECTED: IPsec proposal from {peer} rejected: {why}"));
                        let notify = reply(&msg, 0, IsakmpBody::Notify("INVALID_ID_INFORMATION"));
                        self.isakmp_send(local, peer, IsakmpMessage { exchange: IkeExchange::Informational, ..notify }, 0, actions);
                        return;
                    }
                };
                if !transforms.contains(&target.transform) {
                    let offered: Vec<String> = transforms.iter().map(|t| format!("{} ({})", t.text(), t.mode())).collect();
                    log(
                        actions,
                        format!(
                            "%CRYPTO-6-IPSEC_PROPOSAL_REJECTED: IPsec proposal from {peer} rejected: transform set mismatch (peer offers {}, this router wants {} ({}))",
                            offered.join(", "),
                            target.transform.text(),
                            target.transform.mode()
                        ),
                    );
                    let notify = reply(&msg, 0, IsakmpBody::Notify("NO_PROPOSAL_CHOSEN"));
                    self.isakmp_send(local, peer, IsakmpMessage { exchange: IkeExchange::Informational, ..notify }, 0, actions);
                    return;
                }
                let spi_in = self.crypto_random(peer);
                let conn_id = self.next_conn_id();
                let out = reply(&msg, 2, IsakmpBody::QuickAccept { proxy: *proxy, transform: target.transform, spi: spi_in });
                self.isakmp_send(local, peer, out, 0, actions);
                self.install_sa(target, spi_in, *spi, conn_id, now);
            }
            (IkeExchange::QuickMode, 2, IsakmpBody::QuickAccept { transform, spi, .. }) => {
                let Some(p) = self.rt.crypto.phase2.iter().position(|p| p.target.peer == peer && p.msg_id == msg.msg_id) else { return };
                let phase2 = self.rt.crypto.phase2.remove(p);
                let conn_id = self.next_conn_id();
                let target = Target { transform: *transform, ..phase2.target };
                self.isakmp_send(local, peer, reply(&msg, 3, IsakmpBody::QuickDone), 0, actions);
                self.install_sa(target, phase2.spi_in, *spi, conn_id, now);
                self.rt.crypto.failed.remove(&peer);
                log(actions, format!("%CRYPTO-5-SESSION_STATUS: Crypto tunnel is UP. Peer {peer}:500 Id: {peer}"));
            }
            (IkeExchange::QuickMode, 3, IsakmpBody::QuickDone) => {
                log(actions, format!("%CRYPTO-5-SESSION_STATUS: Crypto tunnel is UP. Peer {peer}:500 Id: {peer}"));
            }
            _ => {}
        }
    }

    fn resend_last(&mut self, i: usize, actions: &mut Vec<Action>) {
        let sa = &self.rt.crypto.ike[i];
        let Some(last) = sa.last.clone() else { return };
        let (local, peer) = (sa.local, sa.peer);
        let sent = self.isakmp_send(local, peer, last.msg, last.tries, actions);
        self.rt.crypto.ike[i].last = Some(sent);
    }

    /// Responder: the local settings that fit a peer's QM1 (its proxy
    /// identities mirrored), or why there are none.
    fn crypto_target_for_peer(&self, iface: usize, peer: Ipv4Addr, local: Ipv4Addr, wanted: &ProxyId) -> Result<Target, String> {
        // A protected GRE tunnel towards the peer.
        if wanted.proto == 47 {
            for t in &self.interfaces {
                let Some(cfg) = &t.tunnel else { continue };
                if cfg.destination != Some(peer) || cfg.source_ip != Some(local) {
                    continue;
                }
                let Some(profile) = &cfg.protection else { continue };
                let transform = self
                    .crypto
                    .profiles
                    .iter()
                    .find(|p| &p.name == profile)
                    .and_then(|p| self.transform_named(p.transform_set.as_ref()))
                    .ok_or(format!("profile {profile} has no transform set"))?;
                return Ok(Target { peer, local, iface: t.name.clone(), proxy: *wanted, transform, origin: SaOrigin::Profile(profile.clone()) });
            }
        }
        let ifc = &self.interfaces[iface];
        let map = self.crypto.bindings.get(&ifc.name).ok_or(format!("no crypto map on {}", ifc.name))?;
        let mut seen_peer = false;
        for entry in self.crypto.maps.iter().filter(|m| &m.name == map) {
            if entry.peer != Some(peer) {
                continue;
            }
            seen_peer = true;
            let Some(lines) = entry.acl.as_ref().and_then(|a| self.acl_lines(a)) else { continue };
            let Some(transform) = self.transform_named(entry.transform_set.as_ref()) else { continue };
            if lines.iter().any(|e| e.permit && ProxyId::from_acl(e) == *wanted) {
                return Ok(Target {
                    peer,
                    local,
                    iface: ifc.name.clone(),
                    proxy: *wanted,
                    transform,
                    origin: SaOrigin::Map(entry.name.clone(), entry.seq),
                });
            }
        }
        if seen_peer {
            Err(format!("proxy identities not supported: no access list line here mirrors {} (the two ACLs must be mirror images)", wanted.mirrored().text()))
        } else {
            Err(format!("no crypto map entry on {} with set peer {peer}", ifc.name))
        }
    }

    fn install_sa(&mut self, target: Target, spi_in: u32, spi_out: u32, conn_id: u32, now: u64) {
        let crypto = &mut self.rt.crypto;
        crypto.sas.retain(|s| !(s.peer == target.peer && s.proxy == target.proxy));
        crypto.sas.push(IpsecSa {
            peer: target.peer,
            local: target.local,
            iface: target.iface,
            proxy: target.proxy,
            transform: target.transform,
            origin: target.origin,
            spi_in,
            spi_out,
            encaps: 0,
            decaps: 0,
            created: now,
            conn_id,
        });
    }

    // ----- ESP -------------------------------------------------------------------

    pub(crate) fn esp_receive(&mut self, iface: usize, src_mac: crate::addr::MacAddr, src: Ipv4Addr, esp: EspPacket, now: u64, actions: &mut Vec<Action>) {
        let Some(sa) = self.rt.crypto.sas.iter_mut().find(|s| s.spi_in == esp.spi && s.peer == src) else {
            if !self.rt.crypto.bad_spi_logged.contains(&esp.spi) {
                self.rt.crypto.bad_spi_logged.push(esp.spi);
                let dst = self.interfaces[iface].addr.map(|a| a.ip).unwrap_or(Ipv4Addr::UNSPECIFIED);
                log(
                    actions,
                    format!(
                        "%CRYPTO-4-RECVD_PKT_INV_SPI: decaps: rec'd IPSEC packet has invalid spi for destaddr={dst}, prot=50, spi=0x{:X}, srcaddr={src}",
                        esp.spi
                    ),
                );
            }
            return;
        };
        sa.decaps += 1;
        self.handle_ipv4(iface, src_mac, *esp.inner, now, actions);
    }

    // ----- timers ------------------------------------------------------------------

    /// Every second: re-send unanswered IKE messages, give up after a few.
    pub fn crypto_tick(&mut self, now: u64, actions: &mut Vec<Action>) {
        let mut timed_out = Vec::new();
        for i in 0..self.rt.crypto.ike.len() {
            let sa = &self.rt.crypto.ike[i];
            if !sa.initiator || sa.state == IkeState::QmIdle {
                continue;
            }
            let Some(last) = sa.last.clone() else { continue };
            if now < last.at + RETRANSMIT_MS {
                continue;
            }
            if last.tries + 1 >= MAX_TRIES {
                timed_out.push(sa.peer);
                continue;
            }
            let (local, peer) = (sa.local, sa.peer);
            let sent = self.isakmp_send(local, peer, last.msg, last.tries + 1, actions);
            self.rt.crypto.ike[i].last = Some(sent);
        }
        for i in 0..self.rt.crypto.phase2.len() {
            let p = &self.rt.crypto.phase2[i];
            let Some(last) = p.last.clone() else { continue };
            if now < last.at + RETRANSMIT_MS {
                continue;
            }
            if last.tries + 1 >= MAX_TRIES {
                timed_out.push(p.target.peer);
                continue;
            }
            let (local, peer) = (p.target.local, p.target.peer);
            let sent = self.isakmp_send(local, peer, last.msg, last.tries + 1, actions);
            self.rt.crypto.phase2[i].last = Some(sent);
        }
        timed_out.dedup();
        for peer in timed_out {
            self.give_up(peer, actions, format!("%CRYPTO-4-IKMP_NO_RESPONSE: no answer from IKE peer {peer} (is it reachable, with a crypto map for this router?)"));
        }
    }

    /// `ISAKMP is ON` the first time a crypto map is applied.
    pub(crate) fn crypto_map_applied(&mut self, actions: &mut Vec<Action>) {
        if !self.rt.crypto.isakmp_on {
            self.rt.crypto.isakmp_on = true;
            log(actions, "%CRYPTO-6-ISAKMP_ON_OFF: ISAKMP is ON".into());
        }
    }

    /// `clear crypto sa`.
    pub fn crypto_clear_sa(&mut self) {
        self.rt.crypto.sas.clear();
        self.rt.crypto.phase2.clear();
        self.rt.crypto.failed.clear();
    }

    /// `clear crypto isakmp`.
    pub fn crypto_clear_isakmp(&mut self) {
        self.rt.crypto.ike.clear();
        self.rt.crypto.failed.clear();
    }

    // ----- show ----------------------------------------------------------------------

    pub fn show_crypto_isakmp_sa(&self) -> String {
        let mut out = String::from("IPv4 Crypto ISAKMP SA\ndst             src             state          conn-id status\n");
        for sa in &self.rt.crypto.ike {
            let (dst, src) = if sa.initiator { (sa.peer, sa.local) } else { (sa.local, sa.peer) };
            let status = if sa.state == IkeState::QmIdle { "ACTIVE" } else { "" };
            let _ = writeln!(out, "{:<16}{:<16}{:<15}{:>7} {status}", dst, src, sa.state.label(), sa.conn_id);
        }
        out
    }

    pub fn show_crypto_isakmp_policy(&self) -> String {
        let mut out = String::from("\nGlobal IKE policy\n");
        for p in &self.crypto.policies {
            let _ = writeln!(out, "Protection suite of priority {}", p.priority);
            p.describe(&mut out);
        }
        out.push_str("Default protection suite\n");
        IsakmpPolicy::new(65535).describe(&mut out);
        out
    }

    pub fn show_crypto_ipsec_sa(&self, now: u64) -> String {
        let mut out = String::new();
        let mut ifaces: Vec<String> = self.crypto.bindings.keys().cloned().collect();
        for sa in &self.rt.crypto.sas {
            if !ifaces.contains(&sa.iface) {
                ifaces.push(sa.iface.clone());
            }
        }
        if ifaces.is_empty() {
            return "No SAs found\n".into();
        }
        for name in ifaces {
            let _ = writeln!(out, "\ninterface: {name}");
            let local = self.interfaces.iter().find(|i| i.name == name).and_then(|i| match &i.tunnel {
                Some(t) => t.source_ip,
                None => i.addr.map(|a| a.ip),
            });
            let tag = match self.crypto.bindings.get(&name) {
                Some(map) => map.clone(),
                None => format!("{name}-head-0"),
            };
            let local_text = local.map(|ip| ip.to_string()).unwrap_or_else(|| "0.0.0.0".into());
            let _ = writeln!(out, "    Crypto map tag: {tag}, local addr {local_text}");
            let sas: Vec<&IpsecSa> = self.rt.crypto.sas.iter().filter(|s| s.iface == name).collect();
            if sas.is_empty() {
                out.push_str("\n   (no IPsec SAs yet: send traffic that matches the crypto map's access list)\n");
            }
            for sa in sas {
                let age_s = now.saturating_sub(sa.created) / 1000;
                let remaining = IPSEC_LIFETIME_S.saturating_sub(age_s);
                let _ = writeln!(out, "\n   protected vrf: (none)");
                let _ = writeln!(out, "   local  ident (addr/mask/prot/port): {}", ProxyId::ident(&sa.proxy.local, sa.proxy.proto));
                let _ = writeln!(out, "   remote ident (addr/mask/prot/port): {}", ProxyId::ident(&sa.proxy.remote, sa.proxy.proto));
                let _ = writeln!(out, "   current_peer {} port 500", sa.peer);
                let flag = match sa.origin {
                    SaOrigin::Map(..) => "origin_is_acl,",
                    SaOrigin::Profile(_) => "",
                };
                let _ = writeln!(out, "     PERMIT, flags={{{flag}}}");
                let _ = writeln!(out, "    #pkts encaps: {0}, #pkts encrypt: {0}, #pkts digest: {0}", sa.encaps);
                let _ = writeln!(out, "    #pkts decaps: {0}, #pkts decrypt: {0}, #pkts verify: {0}", sa.decaps);
                out.push_str("    #pkts compressed: 0, #pkts decompressed: 0\n");
                out.push_str("    #pkts not compressed: 0, #pkts compr. failed: 0\n");
                out.push_str("    #pkts not decompressed: 0, #pkts decompress failed: 0\n");
                out.push_str("    #send errors 0, #recv errors 0\n\n");
                let _ = writeln!(out, "     local crypto endpt.: {}, remote crypto endpt.: {}", sa.local, sa.peer);
                let _ = writeln!(out, "     path mtu 1500, ip mtu 1500, ip mtu idb {}", sa.iface);
                let _ = writeln!(out, "     current outbound spi: 0x{:X}({})\n", sa.spi_out, sa.spi_out);
                let map_text = match &sa.origin {
                    SaOrigin::Map(name, _) => format!("crypto map: {name}"),
                    SaOrigin::Profile(_) => format!("crypto map: {}-head-0", sa.iface),
                };
                for (dir, spi, id) in [("inbound", sa.spi_in, sa.conn_id), ("outbound", sa.spi_out, sa.conn_id + 1)] {
                    let _ = writeln!(out, "     {dir} esp sas:");
                    let _ = writeln!(out, "      spi: 0x{spi:X}({spi})");
                    let _ = writeln!(out, "        transform: {} ,", sa.transform.text());
                    let _ = writeln!(out, "        in use settings ={{{}, }}", sa.transform.mode());
                    let _ = writeln!(out, "        conn id: {id}, flow_id: {id}, {map_text}");
                    let _ = writeln!(out, "        sa timing: remaining key lifetime (k/sec): (4608000/{remaining})");
                    out.push_str("        IV size: 16 bytes\n        replay detection support: Y\n        Status: ACTIVE\n\n");
                    let _ = writeln!(out, "     {dir} ah sas:\n");
                }
            }
        }
        out
    }

    pub fn show_crypto_map(&self) -> String {
        let mut out = String::new();
        for entry in &self.crypto.maps {
            let _ = writeln!(out, "\nCrypto Map \"{}\" {} ipsec-isakmp", entry.name, entry.seq);
            match entry.peer {
                Some(p) => {
                    let _ = writeln!(out, "\tPeer = {p}");
                }
                None => out.push_str("\tNo peers configured\n"),
            }
            match &entry.acl {
                Some(acl) => {
                    let _ = writeln!(out, "\tExtended IP access list {acl}");
                    for e in self.acl_lines(acl).map(|l| l.as_slice()).unwrap_or_default() {
                        let _ = writeln!(out, "\t    access-list {acl} {}", e.text());
                    }
                }
                None => out.push_str("\tNo matching address list set.\n"),
            }
            let current = self.rt.crypto.sas.iter().find(|s| s.origin == SaOrigin::Map(entry.name.clone(), entry.seq)).map(|s| s.peer);
            if let Some(p) = current {
                let _ = writeln!(out, "\tCurrent peer: {p}");
            }
            out.push_str("\tSecurity association lifetime: 4608000 kilobytes/3600 seconds\n\tPFS (Y/N): N\n\tTransform sets={\n");
            if let Some(ts) = entry.transform_set.as_ref().and_then(|n| self.crypto.transform_set(n)) {
                let _ = writeln!(out, "\t\t{}:  {{ {}  }} ,", ts.name, ts.transform.text());
            }
            out.push_str("\t}\n");
            if entry.peer.is_none() || entry.acl.is_none() || entry.transform_set.is_none() {
                out.push_str("\t(incomplete: needs set peer, set transform-set and match address)\n");
            }
            let ifaces: Vec<&String> = self.crypto.bindings.iter().filter(|(_, m)| **m == entry.name).map(|(i, _)| i).collect();
            let _ = writeln!(out, "\tInterfaces using crypto map {}:", entry.name);
            for i in ifaces {
                let _ = writeln!(out, "\t\t{i}");
            }
        }
        if out.is_empty() {
            out.push_str("No crypto maps configured\n");
        }
        out
    }

    pub fn show_crypto_transform_sets(&self) -> String {
        let mut out = String::new();
        for ts in &self.crypto.transform_sets {
            let _ = writeln!(out, "Transform set {}: {{ {}  }}", ts.name, ts.transform.text());
            let _ = writeln!(out, "   will negotiate = {{ {},  }},\n", ts.transform.mode());
        }
        out
    }

    pub fn show_crypto_session(&self) -> String {
        let mut out = String::from("Crypto session current status\n");
        let mut peers: Vec<(String, Ipv4Addr)> = Vec::new();
        for sa in &self.rt.crypto.ike {
            let iface = self.rt.crypto.sas.iter().find(|s| s.peer == sa.peer).map(|s| s.iface.clone()).unwrap_or_else(|| {
                self.resolve_underlay(sa.peer).map(|(i, _)| self.interfaces[i].name.clone()).unwrap_or_default()
            });
            if !peers.contains(&(iface.clone(), sa.peer)) {
                peers.push((iface, sa.peer));
            }
        }
        for (iface, peer) in peers {
            let ike = self.rt.crypto.ike.iter().find(|s| s.peer == peer);
            let sas: Vec<&IpsecSa> = self.rt.crypto.sas.iter().filter(|s| s.peer == peer).collect();
            let status = match (ike.map(|s| s.state), sas.is_empty()) {
                (Some(IkeState::QmIdle), false) => "UP-ACTIVE",
                (Some(IkeState::QmIdle), true) => "UP-IDLE",
                _ => "UP-NEGOTIATING",
            };
            let _ = writeln!(out, "\nInterface: {iface}\nSession status: {status}\nPeer: {peer} port 500");
            if let Some(s) = ike {
                let state = if s.state == IkeState::QmIdle { "Active" } else { "Inactive" };
                let _ = writeln!(out, "  IKEv1 SA: local {}/500 remote {peer}/500 {state}", s.local);
            }
            for sa in sas {
                let _ = writeln!(out, "  IPSEC FLOW: permit {}", sa.proxy.text());
                let origin = match sa.origin {
                    SaOrigin::Map(..) => "crypto map",
                    SaOrigin::Profile(_) => "crypto profile",
                };
                let _ = writeln!(out, "        Active SAs: 2, origin: {origin}");
            }
        }
        out
    }

    /// Global `crypto ...` lines of `show running-config`.
    pub(crate) fn crypto_config_lines(&self, out: &mut String) {
        let c = &self.crypto;
        if c.is_empty() {
            return;
        }
        for p in &c.policies {
            let _ = writeln!(out, "crypto isakmp policy {}", p.priority);
            if p.encryption != IkeCipher::Des {
                let _ = writeln!(out, " encr {}", p.encryption.config_text());
            }
            if p.hash != IkeHash::Sha {
                let _ = writeln!(out, " hash {}", p.hash.config_text());
            }
            if p.authentication != IkeAuth::RsaSig {
                let _ = writeln!(out, " authentication {}", p.authentication.config_text());
            }
            if p.group != 1 {
                let _ = writeln!(out, " group {}", p.group);
            }
            if p.lifetime != 86_400 {
                let _ = writeln!(out, " lifetime {}", p.lifetime);
            }
            out.push_str("!\n");
        }
        for k in &c.keys {
            if k.mask == Ipv4Addr::BROADCAST {
                let _ = writeln!(out, "crypto isakmp key {} address {}", k.key, k.address);
            } else {
                let _ = writeln!(out, "crypto isakmp key {} address {} {}", k.key, k.address, k.mask);
            }
        }
        if !c.keys.is_empty() {
            out.push_str("!\n");
        }
        for ts in &c.transform_sets {
            let _ = writeln!(out, "crypto ipsec transform-set {} {}", ts.name, ts.transform.text());
            if ts.transform.transport {
                out.push_str(" mode transport\n");
            }
        }
        if !c.transform_sets.is_empty() {
            out.push_str("!\n");
        }
        for p in &c.profiles {
            let _ = writeln!(out, "crypto ipsec profile {}", p.name);
            if let Some(ts) = &p.transform_set {
                let _ = writeln!(out, " set transform-set {ts}");
            }
            out.push_str("!\n");
        }
        for m in &c.maps {
            let _ = writeln!(out, "crypto map {} {} ipsec-isakmp", m.name, m.seq);
            if let Some(p) = m.peer {
                let _ = writeln!(out, " set peer {p}");
            }
            if let Some(ts) = &m.transform_set {
                let _ = writeln!(out, " set transform-set {ts}");
            }
            if let Some(acl) = &m.acl {
                let _ = writeln!(out, " match address {acl}");
            }
            out.push_str("!\n");
        }
    }

    /// ` crypto map NAME` in an interface block.
    pub(crate) fn crypto_iface_config_lines(&self, iface: &str, out: &mut String) {
        if let Some(map) = self.crypto.bindings.get(iface) {
            let _ = writeln!(out, " crypto map {map}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transform_sets_parse() {
        let t = EspTransform::parse(&["esp-aes", "256", "esp-sha-hmac"]).unwrap();
        assert_eq!(t.text(), "esp-aes 256 esp-sha-hmac");
        assert_eq!(EspTransform::parse(&["esp-3des"]).unwrap().text(), "esp-3des");
        assert!(EspTransform::parse(&["esp-sha-hmac"]).is_err(), "an encryption transform is required");
        assert!(EspTransform::parse(&["esp-aes", "esp-des"]).is_err());
    }

    #[test]
    fn proxies_mirror() {
        let line = crate::acl::parse_entry(true, true, "ip 192.168.1.0 0.0.0.255 192.168.2.0 0.0.0.255").unwrap();
        let p = ProxyId::from_acl(&line);
        assert_eq!(ProxyId::ident(&p.local, p.proto), "(192.168.1.0/255.255.255.0/0/0)");
        let peer_line = crate::acl::parse_entry(true, true, "ip 192.168.2.0 0.0.0.255 192.168.1.0 0.0.0.255").unwrap();
        assert_eq!(ProxyId::from_acl(&peer_line), p.mirrored());
    }
}
