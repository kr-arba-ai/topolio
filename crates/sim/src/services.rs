//! Services a server device offers: DNS, DHCP, HTTP (web) and NTP (time).
//!
//! These are simulated services inside the topology. Nothing here opens a
//! socket on the host: a "request" is a packet object travelling over the
//! simulated cables, and the answer is computed from the configuration the
//! user typed into the server's Services tab.
//!
//! Each service is a small, pure function from a request to an answer, so
//! the server device (`pc.rs`) only has to unpack packets and send replies.

use crate::addr::{self, MacAddr};
use crate::packet::{DhcpMessage, DhcpOp, DnsMessage, DnsRcode, HttpMessage, NtpMessage, NtpMode};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Largest web page a server keeps, in bytes.
pub const PAGE_SIZE_LIMIT: usize = 64 * 1024;
const LIST_LIMIT: usize = 200;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Services {
    #[serde(default)]
    pub dns: DnsService,
    #[serde(default)]
    pub dhcp: DhcpService,
    #[serde(default)]
    pub http: HttpService,
    #[serde(default)]
    pub ntp: NtpService,
    /// Collector for `logging host` messages (UDP 514).
    #[serde(default)]
    pub syslog: crate::syslog::SyslogService,
}

impl Services {
    /// What a new server starts with: the web service on with a sample
    /// page, as in Packet Tracer; everything else off.
    pub fn new_server() -> Self {
        Services {
            dns: DnsService::default(),
            dhcp: DhcpService {
                enabled: false,
                pools: vec![DhcpServicePool { name: "serverPool".into(), max_users: 50, ..Default::default() }],
                leases: Vec::new(),
            },
            http: HttpService { enabled: true, pages: default_pages() },
            ntp: NtpService::default(),
            syslog: crate::syslog::SyslogService::default(),
        }
    }

    /// Checks a configuration sent from the Services tab. Returns a message
    /// for the user when something is wrong.
    pub fn validate(&self) -> Result<(), String> {
        if self.dns.records.len() > LIST_LIMIT
            || self.dhcp.pools.len() > LIST_LIMIT
            || self.http.pages.len() > LIST_LIMIT
        {
            return Err("항목이 너무 많아요.".into());
        }
        for r in &self.dns.records {
            if normalize_name(&r.name).is_empty() || r.name.chars().any(char::is_whitespace) {
                return Err(format!("DNS 이름이 올바르지 않습니다: {}", r.name));
            }
        }
        for p in &self.dhcp.pools {
            if p.name.trim().is_empty() {
                return Err("DHCP 풀 이름을 입력하세요.".into());
            }
            if let Some(mask) = p.mask {
                if !matches!(addr::mask_to_prefix(mask), Some(1..=30)) {
                    return Err(format!("DHCP 풀 {}의 서브넷 마스크가 올바르지 않습니다.", p.name));
                }
            }
        }
        for page in &self.http.pages {
            if !valid_page_name(&page.name) {
                return Err(format!("파일 이름이 올바르지 않습니다: {}", page.name));
            }
            if page.content.len() > PAGE_SIZE_LIMIT {
                return Err(format!("{} 파일이 너무 커요 (최대 64KB).", page.name));
            }
        }
        Ok(())
    }
}

// ----- DNS ---------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DnsService {
    pub enabled: bool,
    pub records: Vec<DnsRecord>,
}

/// An A record: name → IPv4 address.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DnsRecord {
    pub name: String,
    pub address: Ipv4Addr,
}

/// Lower case, no trailing dot: `WWW.Example.com.` → `www.example.com`.
pub fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl DnsService {
    /// Answers a query; `None` when the service is off (no reply at all).
    pub fn answer(&self, query: &DnsMessage) -> Option<DnsMessage> {
        if !self.enabled || query.response {
            return None;
        }
        let wanted = normalize_name(&query.name);
        let found = self.records.iter().find(|r| normalize_name(&r.name) == wanted).map(|r| r.address);
        Some(DnsMessage {
            id: query.id,
            response: true,
            name: query.name.clone(),
            answer: found,
            rcode: if found.is_some() { DnsRcode::NoError } else { DnsRcode::NxDomain },
        })
    }
}

// ----- DHCP --------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DhcpService {
    pub enabled: bool,
    pub pools: Vec<DhcpServicePool>,
    /// Addresses handed out. Leases never expire in the simulation.
    #[serde(default)]
    pub leases: Vec<DhcpLease>,
}

/// A pool as Packet Tracer's server shows it: hand out `max_users`
/// addresses starting at `start_ip`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct DhcpServicePool {
    pub name: String,
    pub default_gateway: Option<Ipv4Addr>,
    pub dns_server: Option<Ipv4Addr>,
    pub start_ip: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub max_users: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub pool: String,
}

impl DhcpServicePool {
    /// The addresses of the pool, in order, that may be handed out.
    fn range(&self) -> Option<(u32, u32, Ipv4Addr)> {
        let (start, mask) = (self.start_ip?, self.mask?);
        let first = u32::from(start);
        let broadcast = u32::from(addr::broadcast(start, mask));
        let last = first.saturating_add(self.max_users.max(1) - 1).min(broadcast.saturating_sub(1));
        (first <= last).then_some((first, last, mask))
    }
}

impl DhcpService {
    /// Answers a client heard by a server whose own address is `own`.
    /// Without relays a server only serves its own subnet, so the pool
    /// used is the one whose range lies in that subnet.
    pub fn answer(&mut self, msg: &DhcpMessage, own: Ipv4Addr, own_mask: Ipv4Addr) -> Option<DhcpMessage> {
        if !self.enabled {
            return None;
        }
        let pool = self
            .pools
            .iter()
            .find(|p| p.range().is_some_and(|(first, _, _)| addr::network(Ipv4Addr::from(first), own_mask) == addr::network(own, own_mask)))?
            .clone();
        let (_, _, mask) = pool.range()?;
        let reply = |op, your_ip| DhcpMessage {
            op,
            xid: msg.xid,
            client_mac: msg.client_mac,
            your_ip,
            server: Some(own),
            requested: None,
            mask: Some(mask),
            router: pool.default_gateway,
            dns: pool.dns_server,
        };
        match msg.op {
            DhcpOp::Discover => {
                let ip = self.address_for(msg.client_mac, &pool, own)?;
                Some(reply(DhcpOp::Offer, ip))
            }
            DhcpOp::Request => {
                if msg.server.is_some_and(|s| s != own) {
                    return None; // the client took another server's offer
                }
                let wanted = msg.requested?;
                match self.address_for(msg.client_mac, &pool, own) {
                    Some(ip) if ip == wanted => {
                        self.leases.retain(|l| l.mac != msg.client_mac);
                        self.leases.push(DhcpLease { ip, mac: msg.client_mac, pool: pool.name.clone() });
                        Some(reply(DhcpOp::Ack, ip))
                    }
                    _ => Some(reply(DhcpOp::Nak, Ipv4Addr::UNSPECIFIED)),
                }
            }
            _ => None,
        }
    }

    /// The address this client has, or the first free one of the pool.
    /// The server's own address, the gateway and the DNS server are skipped.
    fn address_for(&self, mac: MacAddr, pool: &DhcpServicePool, own: Ipv4Addr) -> Option<Ipv4Addr> {
        let (first, last, _) = pool.range()?;
        let in_pool = |ip: Ipv4Addr| (first..=last).contains(&u32::from(ip));
        if let Some(l) = self.leases.iter().find(|l| l.mac == mac && in_pool(l.ip)) {
            return Some(l.ip);
        }
        (first..=last).map(Ipv4Addr::from).find(|&ip| {
            ip != own
                && Some(ip) != pool.default_gateway
                && Some(ip) != pool.dns_server
                && !self.leases.iter().any(|l| l.ip == ip)
        })
    }
}

// ----- HTTP --------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct HttpService {
    pub enabled: bool,
    pub pages: Vec<WebPage>,
}

/// A file served by the web server (`index.html`, `about.html`, ...).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WebPage {
    pub name: String,
    pub content: String,
}

fn valid_page_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && !name.starts_with('.')
}

impl HttpService {
    /// The response to `GET path`. `/` is `index.html`.
    pub fn respond(&self, path: &str) -> HttpMessage {
        let file = path.split(['?', '#']).next().unwrap_or("").trim_start_matches('/');
        let file = if file.is_empty() { "index.html" } else { file };
        match self.pages.iter().find(|p| p.name.eq_ignore_ascii_case(file)) {
            Some(page) => HttpMessage::Response { status: 200, reason: "OK".into(), body: page.content.clone() },
            None => HttpMessage::Response {
                status: 404,
                reason: "Not Found".into(),
                body: format!(
                    "<html><head><title>404 Not Found</title></head><body>\
                     <h1>Not Found</h1><p>The requested URL /{} was not found on this server.</p></body></html>",
                    escape_html(file)
                ),
            },
        }
    }
}

pub fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn default_pages() -> Vec<WebPage> {
    vec![
        WebPage {
            name: "index.html".into(),
            content: "<html>\n<head><title>Topolio Web Server</title></head>\n<body>\n\
                      <h1>Topolio 웹 서버</h1>\n\
                      <p>이 페이지는 토폴로지 안의 가상 서버가 보낸 것입니다.</p>\n\
                      <p><a href=\"helloworld.html\">helloworld.html</a></p>\n\
                      </body>\n</html>\n"
                .into(),
        },
        WebPage {
            name: "helloworld.html".into(),
            content: "<html>\n<head><title>Hello</title></head>\n<body>\n<h2>Hello, World!</h2>\n\
                      <p><a href=\"index.html\">처음으로</a></p>\n</body>\n</html>\n"
                .into(),
        },
    ]
}

// ----- NTP -------------------------------------------------------------

/// The server's clock, handed out to NTP clients (routers with `ntp server`).
/// By default it is the host computer's clock (UTC); `offset_ms` moves it,
/// so the Services tab can set any date and time.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct NtpService {
    pub enabled: bool,
    #[serde(default)]
    pub offset_ms: i64,
}

impl NtpService {
    /// The server's time now, in ms since 1970 UTC.
    pub fn now_ms(&self) -> u64 {
        (crate::ntp::wall_clock_ms() as i64 + self.offset_ms).max(0) as u64
    }

    /// Answers a client request; silent when the service is off.
    pub fn answer(&self, req: &NtpMessage) -> Option<NtpMessage> {
        if !self.enabled || req.mode != NtpMode::Client {
            return None;
        }
        Some(NtpMessage { mode: NtpMode::Server, stratum: 1, originate_ms: req.originate_ms, transmit_ms: self.now_ms() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_answers_case_insensitively_and_says_nxdomain() {
        let dns = DnsService {
            enabled: true,
            records: vec![DnsRecord { name: "www.topolio.lab".into(), address: "10.0.0.5".parse().unwrap() }],
        };
        let q = |name: &str| DnsMessage { id: 7, response: false, name: name.into(), answer: None, rcode: DnsRcode::NoError };
        assert_eq!(dns.answer(&q("WWW.topolio.lab.")).unwrap().answer, Some("10.0.0.5".parse().unwrap()));
        assert_eq!(dns.answer(&q("nope.lab")).unwrap().rcode, DnsRcode::NxDomain);
        let off = DnsService { enabled: false, ..dns };
        assert!(off.answer(&q("www.topolio.lab")).is_none());
    }

    #[test]
    fn http_serves_index_and_404() {
        let http = HttpService { enabled: true, pages: default_pages() };
        assert!(matches!(http.respond("/"), HttpMessage::Response { status: 200, .. }));
        assert!(matches!(http.respond("/helloworld.html"), HttpMessage::Response { status: 200, .. }));
        assert!(matches!(http.respond("/missing.html"), HttpMessage::Response { status: 404, .. }));
    }

    #[test]
    fn ntp_answers_only_when_on() {
        let req = NtpMessage { mode: NtpMode::Client, stratum: 16, originate_ms: 5, transmit_ms: 0 };
        let mut ntp = NtpService { enabled: false, offset_ms: 0 };
        assert!(ntp.answer(&req).is_none());
        ntp.enabled = true;
        ntp.offset_ms = -1_000_000;
        let a = ntp.answer(&req).unwrap();
        assert_eq!((a.mode, a.originate_ms, a.stratum), (NtpMode::Server, 5, 1));
        assert!(a.transmit_ms + 999_000 < crate::ntp::wall_clock_ms());
    }
}
