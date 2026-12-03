//! Applications of a PC or server: the DNS client (`nslookup`, `ping NAME`),
//! the web browser, and the services a server answers (DNS, DHCP, HTTP,
//! NTP). Everything runs on simulated packets inside the topology.

use super::{say, Job, Pc, HOST_TTL, REPLY_TIMEOUT_MS, TRACERT_MAX_HOPS};
use crate::addr::MacAddr;
use crate::device::{Action, Timer};
use crate::packet::*;
use serde::Serialize;
use std::net::Ipv4Addr;

/// Each name lookup or page load step is tried this many times.
const TRIES: u8 = 2;

/// What to do once `nslookup`/`ping NAME`/`tracert NAME` resolved the name.
#[derive(Clone, Copy, Debug)]
pub enum AfterLookup {
    Print,
    Ping { count: Option<u32> },
    Trace,
}

#[derive(Debug)]
pub struct LookupJob {
    pub name: String,
    pub server: Ipv4Addr,
    pub id: u16,
    pub src_port: u16,
    pub then: AfterLookup,
    pub tries: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowseStage {
    /// Waiting for the DNS answer for the host name.
    Resolving { id: u16 },
    /// SYN sent, waiting for SYN-ACK.
    Connecting { server: Ipv4Addr },
    /// GET sent, waiting for the page.
    Requested { server: Ipv4Addr },
}

#[derive(Debug)]
pub struct BrowserJob {
    pub url: String,
    pub host: String,
    pub path: String,
    pub port: u16,
    /// Our side of the TCP connection (and of the DNS query).
    pub src_port: u16,
    pub stage: BrowseStage,
    pub tries: u8,
}

/// What the browser shows: a page, or an error explaining why there is none.
#[derive(Clone, Debug, Serialize)]
pub struct BrowserPage {
    pub url: String,
    /// HTTP status (200, 404) when a server answered.
    pub status: Option<u16>,
    pub body: Option<String>,
    pub error: Option<String>,
}

impl Pc {
    pub(super) fn next_port(&mut self) -> u16 {
        self.rt.next_port = self.rt.next_port.wrapping_add(1) % 30000;
        EPHEMERAL_PORT_BASE + self.rt.next_port
    }

    fn next_dns_id(&mut self) -> u16 {
        self.rt.next_dns_id = self.rt.next_dns_id.wrapping_add(1).max(1);
        self.rt.next_dns_id
    }

    pub(super) fn send_udp(&mut self, dst: Ipv4Addr, src_port: u16, dst_port: u16, data: UdpData, actions: &mut Vec<Action>) -> bool {
        let Some(src) = self.addr().map(|a| a.ip) else { return false };
        let pkt = Ipv4Packet { src, dst, ttl: HOST_TTL, payload: IpPayload::Udp(UdpDatagram { src_port, dst_port, data }) };
        self.send_ip(pkt, actions)
    }

    pub(super) fn send_tcp(&mut self, dst: Ipv4Addr, seg: TcpSegment, actions: &mut Vec<Action>) -> bool {
        let Some(src) = self.addr().map(|a| a.ip) else { return false };
        self.send_ip(Ipv4Packet { src, dst, ttl: HOST_TTL, payload: IpPayload::Tcp(seg) }, actions)
    }

    fn send_dns_query(&mut self, server: Ipv4Addr, name: &str, id: u16, src_port: u16, actions: &mut Vec<Action>) -> bool {
        let query = DnsMessage { id, response: false, name: name.to_string(), answer: None, rcode: DnsRcode::NoError };
        self.send_udp(server, src_port, DNS_PORT, UdpData::Dns(query), actions)
    }

    // ----- nslookup / ping NAME ------------------------------------------

    pub(super) fn nslookup_command(&mut self, args: &[&str], actions: &mut Vec<Action>) {
        let (name, server) = match args {
            [name] => (*name, self.dns_server),
            [name, server] => match server.parse::<Ipv4Addr>() {
                Ok(s) => (*name, Some(s)),
                Err(_) => return say(actions, "Usage: nslookup NAME [DNS_SERVER_IP]\n\n"),
            },
            _ => return say(actions, "Usage: nslookup NAME [DNS_SERVER_IP]\n\n"),
        };
        match server {
            Some(server) => self.lookup_with(name, server, AfterLookup::Print, actions),
            None => say(actions, "\n*** Default servers are not available\nServer:  UnKnown\nAddress:  0.0.0.0\n\n"),
        }
    }

    /// `ping NAME` / `tracert NAME`: ask the configured DNS server first.
    pub(super) fn start_lookup(&mut self, name: &str, then: AfterLookup, _now: u64, actions: &mut Vec<Action>) {
        match self.dns_server {
            Some(server) => self.lookup_with(name, server, then, actions),
            None => cannot_resolve(name, then, actions),
        }
    }

    fn lookup_with(&mut self, name: &str, server: Ipv4Addr, then: AfterLookup, actions: &mut Vec<Action>) {
        let (id, src_port) = (self.next_dns_id(), self.next_port());
        self.rt.job = Some(Job::Lookup(LookupJob { name: name.to_string(), server, id, src_port, then, tries: 0 }));
        actions.push(Action::Schedule { delay_ms: 0, timer: Timer::PcStep { generation: self.rt.generation } });
    }

    /// Sends (or resends) the query; gives up after [`TRIES`] timeouts.
    pub(super) fn lookup_step(&mut self, mut job: LookupJob, generation: u64, actions: &mut Vec<Action>) {
        if job.tries >= TRIES {
            match job.then {
                AfterLookup::Print => say(
                    actions,
                    &format!(
                        "DNS request timed out.\n    timeout was {REPLY_TIMEOUT_MS} milli seconds.\nServer:  UnKnown\nAddress:  {}\n\n*** Request to UnKnown timed-out\n\n",
                        job.server
                    ),
                ),
                then => cannot_resolve(&job.name, then, actions),
            }
            actions.push(Action::ConsoleStateChanged);
            return;
        }
        job.tries += 1;
        let (server, name, id, port) = (job.server, job.name.clone(), job.id, job.src_port);
        self.rt.job = Some(Job::Lookup(job));
        if !self.send_dns_query(server, &name, id, port, actions) {
            self.rt.job = None;
            say(actions, "\n*** Can't find a route to the DNS server (no IP address or gateway)\n\n");
            actions.push(Action::ConsoleStateChanged);
            return;
        }
        actions.push(Action::Schedule { delay_ms: REPLY_TIMEOUT_MS, timer: Timer::PcStep { generation } });
    }

    fn dns_response(&mut self, msg: &DnsMessage, now: u64, actions: &mut Vec<Action>) {
        if matches!(&self.rt.browser, Some(BrowserJob { stage: BrowseStage::Resolving { id }, .. }) if *id == msg.id) {
            return self.browser_resolved(msg.answer, actions);
        }
        let Some(Job::Lookup(job)) = &self.rt.job else { return };
        if job.id != msg.id {
            return;
        }
        let Some(Job::Lookup(job)) = self.rt.job.take() else { return };
        self.rt.generation += 1; // cancel the timeout
        match (job.then, msg.answer) {
            (AfterLookup::Print, answer) => {
                let mut out = format!("\nServer: [{0}]\nAddress:  {0}\n\n", job.server);
                match answer {
                    Some(ip) => out.push_str(&format!("Non-authoritative answer:\nName:\t{}\nAddress:  {ip}\n\n", job.name)),
                    None => out.push_str(&format!("*** [{}] can't find {}: Non-existent domain\n\n", job.server, job.name)),
                }
                say(actions, &out);
                actions.push(Action::ConsoleStateChanged);
            }
            (AfterLookup::Ping { count }, Some(ip)) => {
                say(actions, &format!("\nPinging {} [{ip}] with 32 bytes of data:\n\n", job.name));
                self.begin_ping(ip, count, now, actions);
            }
            (AfterLookup::Trace, Some(ip)) => {
                say(
                    actions,
                    &format!("\nTracing route to {} [{ip}]\nover a maximum of {TRACERT_MAX_HOPS} hops:\n\n", job.name),
                );
                self.begin_trace(ip, actions);
            }
            (then, None) => {
                cannot_resolve(&job.name, then, actions);
                actions.push(Action::ConsoleStateChanged);
            }
        }
    }

    // ----- web browser ---------------------------------------------------

    /// Loads `url` in the browser. The result arrives as an
    /// [`Action::Browser`] once the page (or an error) is in.
    pub fn browse(&mut self, url: &str) -> Vec<Action> {
        let mut actions = Vec::new();
        self.rt.browser = None;
        self.rt.browser_generation += 1;
        let url = url.trim();
        let (host, port, path) = match parse_url(url) {
            Ok(parts) => parts,
            Err(error) => {
                finish(&mut actions, url, None, None, Some(error));
                return actions;
            }
        };
        let shown = if port == HTTP_PORT { format!("http://{host}{path}") } else { format!("http://{host}:{port}{path}") };
        if self.addr().is_none() {
            finish(&mut actions, &shown, None, None, Some("이 장치에 IP 주소가 없어요. IP 설정을 먼저 하세요.".into()));
            return actions;
        }
        let stage = match host.parse::<Ipv4Addr>() {
            Ok(server) => BrowseStage::Connecting { server },
            Err(_) if self.dns_server.is_none() => {
                let error = format!("{host}의 주소를 찾을 수 없어요. DNS 서버가 설정되어 있지 않습니다 (IP 설정 탭의 DNS 서버).");
                finish(&mut actions, &shown, None, None, Some(error));
                return actions;
            }
            Err(_) => BrowseStage::Resolving { id: self.next_dns_id() },
        };
        let src_port = self.next_port();
        self.rt.browser = Some(BrowserJob { url: shown, host, path, port, src_port, stage, tries: 0 });
        self.browser_send(&mut actions);
        actions
    }

    /// Sends the packet of the current stage and arms its timeout.
    fn browser_send(&mut self, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.browser.as_mut() else { return };
        job.tries += 1;
        let (stage, host, path, port, src_port) = (job.stage, job.host.clone(), job.path.clone(), job.port, job.src_port);
        let sent = match stage {
            BrowseStage::Resolving { id } => {
                let server = self.dns_server.unwrap_or(Ipv4Addr::UNSPECIFIED);
                self.send_dns_query(server, &host, id, src_port, actions)
            }
            BrowseStage::Connecting { server } => {
                let syn = TcpSegment { src_port, dst_port: port, seq: 0, ack: 0, flags: TcpFlags::SYN, http: None, app: None };
                self.send_tcp(server, syn, actions)
            }
            BrowseStage::Requested { server } => {
                let get = HttpMessage::Request { method: "GET".into(), host, path };
                let seg = TcpSegment { src_port, dst_port: port, seq: 1, ack: 1, flags: TcpFlags::PSH_ACK, http: Some(get), app: None };
                self.send_tcp(server, seg, actions)
            }
        };
        if !sent {
            let error = "목적지로 가는 경로가 없어요. 기본 게이트웨이를 확인하세요.".to_string();
            return self.browser_finish(None, None, Some(error), actions);
        }
        self.rt.browser_generation += 1;
        let generation = self.rt.browser_generation;
        actions.push(Action::Schedule { delay_ms: REPLY_TIMEOUT_MS, timer: Timer::BrowserStep { generation } });
    }

    /// A browser step timed out: try again, then give up.
    pub(super) fn browser_step(&mut self, generation: u64, actions: &mut Vec<Action>) {
        if generation != self.rt.browser_generation {
            return;
        }
        let Some(job) = &self.rt.browser else { return };
        if job.tries < TRIES {
            return self.browser_send(actions);
        }
        let error = match job.stage {
            BrowseStage::Resolving { .. } => format!("{}의 주소를 찾을 수 없어요. DNS 서버가 응답하지 않습니다.", job.host),
            BrowseStage::Connecting { server } => format!("Request Timeout: {server}에 연결할 수 없어요."),
            BrowseStage::Requested { .. } => "Request Timeout: 서버가 페이지를 보내지 않았어요.".to_string(),
        };
        self.browser_finish(None, None, Some(error), actions);
    }

    fn browser_resolved(&mut self, answer: Option<Ipv4Addr>, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.browser.as_mut() else { return };
        match answer {
            Some(server) => {
                job.stage = BrowseStage::Connecting { server };
                job.tries = 0;
                self.browser_send(actions);
            }
            None => {
                let error = format!("{}의 주소를 찾을 수 없어요. DNS 서버에 이 이름이 없습니다 (Non-existent domain).", job.host);
                self.browser_finish(None, None, Some(error), actions);
            }
        }
    }

    fn browser_finish(&mut self, status: Option<u16>, body: Option<String>, error: Option<String>, actions: &mut Vec<Action>) {
        let Some(job) = self.rt.browser.take() else { return };
        self.rt.browser_generation += 1;
        finish(actions, &job.url, status, body, error);
    }

    /// A TCP segment for the browser's connection.
    fn browser_segment(&mut self, from: Ipv4Addr, seg: &TcpSegment, actions: &mut Vec<Action>) -> bool {
        let Some(job) = &self.rt.browser else { return false };
        let server = match job.stage {
            BrowseStage::Connecting { server } | BrowseStage::Requested { server } => server,
            BrowseStage::Resolving { .. } => return false,
        };
        if seg.dst_port != job.src_port || seg.src_port != job.port || from != server {
            return false;
        }
        if seg.flags.rst {
            let error = format!(
                "{server}:{}이(가) 연결을 거부했어요. 서버의 HTTP 서비스가 꺼져 있는지 확인하세요.",
                job.port
            );
            self.browser_finish(None, None, Some(error), actions);
            return true;
        }
        let (src_port, port) = (job.src_port, job.port);
        match (job.stage, &seg.http) {
            (BrowseStage::Connecting { .. }, None) if seg.flags.syn && seg.flags.ack => {
                // Complete the handshake, then ask for the page.
                let ack = TcpSegment { src_port, dst_port: port, seq: 1, ack: 1, flags: TcpFlags::ACK, http: None, app: None };
                self.send_tcp(server, ack, actions);
                if let Some(job) = self.rt.browser.as_mut() {
                    job.stage = BrowseStage::Requested { server };
                    job.tries = 0;
                }
                self.browser_send(actions);
            }
            (BrowseStage::Requested { .. }, Some(HttpMessage::Response { status, body, .. })) => {
                let (status, body) = (*status, body.clone());
                let len = seg.http.as_ref().map(HttpMessage::len).unwrap_or(0);
                // The server closed the connection with its answer: acknowledge it.
                let ack = TcpSegment { src_port, dst_port: port, seq: seg.ack, ack: seg.seq + len + 1, flags: TcpFlags::ACK, http: None, app: None };
                self.send_tcp(server, ack, actions);
                self.browser_finish(Some(status), Some(body), None, actions);
            }
            _ => {}
        }
        true
    }

    // ----- receiving UDP / TCP -------------------------------------------

    pub(super) fn handle_udp(&mut self, from: Ipv4Addr, udp: UdpDatagram, now: u64, actions: &mut Vec<Action>) {
        match udp.data {
            UdpData::Dns(msg) if msg.response => self.dns_response(&msg, now, actions),
            UdpData::Dns(query) if udp.dst_port == DNS_PORT => {
                let Some(answer) = self.services.as_ref().and_then(|s| s.dns.answer(&query)) else { return };
                self.send_udp(from, DNS_PORT, udp.src_port, UdpData::Dns(answer), actions);
            }
            UdpData::Snmp(msg) => self.snmp_response(from, udp.dst_port, &msg, actions),
            UdpData::Syslog(msg) if udp.dst_port == SYSLOG_PORT => {
                let Some(services) = self.services.as_mut() else { return };
                let time = services.ntp.now_ms();
                if services.syslog.receive(from, &msg, time) {
                    actions.push(Action::ViewChanged);
                }
            }
            UdpData::Ntp(req) if udp.dst_port == NTP_PORT => {
                let Some(answer) = self.services.as_ref().and_then(|s| s.ntp.answer(&req)) else { return };
                self.send_udp(from, NTP_PORT, udp.src_port, UdpData::Ntp(answer), actions);
            }
            _ => {}
        }
    }

    pub(super) fn handle_tcp(&mut self, from: Ipv4Addr, to: Ipv4Addr, seg: TcpSegment, actions: &mut Vec<Action>) {
        if self.browser_segment(from, &seg, actions) || self.remote_segment(from, &seg, actions) {
            return;
        }
        let web_on = self.services.as_ref().is_some_and(|s| s.http.enabled);
        let reply = |flags, seq, ack, http| TcpSegment { src_port: seg.dst_port, dst_port: seg.src_port, seq, ack, flags, http, app: None };
        let answer = if seg.dst_port == HTTP_PORT && web_on {
            match &seg.http {
                _ if seg.flags.syn => Some(reply(TcpFlags::SYN_ACK, 0, 1, None)),
                Some(HttpMessage::Request { path, .. }) => {
                    let page = self.services.as_ref().map(|s| s.http.respond(path));
                    let ack = seg.seq + seg.http.as_ref().map(HttpMessage::len).unwrap_or(0);
                    // HTTP/1.0: the answer also closes the connection (FIN).
                    page.map(|p| reply(TcpFlags::FIN_PSH_ACK, 1, ack, Some(p)))
                }
                _ => None,
            }
        } else if seg.flags.syn {
            // Nothing listens on this port: refuse the connection.
            Some(reply(TcpFlags::RST_ACK, 0, seg.seq + 1, None))
        } else {
            None
        };
        if let Some(answer) = answer {
            let pkt = Ipv4Packet { src: to, dst: from, ttl: HOST_TTL, payload: IpPayload::Tcp(answer) };
            self.send_ip(pkt, actions);
        }
    }

    /// DHCP service of a server: answers clients on its own subnet with a
    /// broadcast (the client has no address yet).
    pub(super) fn serve_dhcp(&mut self, msg: &DhcpMessage, actions: &mut Vec<Action>) {
        let Some(own) = self.addr() else { return };
        let Some(services) = self.services.as_mut() else { return };
        let Some(reply) = services.dhcp.answer(msg, own.ip, own.mask) else { return };
        let packet = Ipv4Packet {
            src: own.ip,
            dst: Ipv4Addr::BROADCAST,
            ttl: HOST_TTL,
            payload: IpPayload::Udp(UdpDatagram {
                src_port: DHCP_SERVER_PORT,
                dst_port: DHCP_CLIENT_PORT,
                data: UdpData::Dhcp(reply),
            }),
        };
        let mac = self.interfaces[0].mac;
        actions.push(Action::Send { iface: 0, frame: Frame::new(mac, MacAddr::BROADCAST, FramePayload::Ipv4(packet)) });
        // The lease list shows in the Services tab.
        actions.push(Action::ConfigChanged);
    }
}

fn cannot_resolve(name: &str, then: AfterLookup, actions: &mut Vec<Action>) {
    match then {
        AfterLookup::Trace => say(actions, &format!("Unable to resolve target system name {name}.\n\n")),
        _ => say(actions, &format!("Ping request could not find host {name}. Please check the name and try again.\n\n")),
    }
}

fn finish(actions: &mut Vec<Action>, url: &str, status: Option<u16>, body: Option<String>, error: Option<String>) {
    actions.push(Action::Browser(BrowserPage { url: url.to_string(), status, body, error }));
}

/// `http://host[:port]/path` (the scheme is optional) → (host, port, path).
pub fn parse_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = if let Some(rest) = url.strip_prefix("http://") {
        rest
    } else if url.starts_with("https://") {
        return Err("HTTPS는 지원하지 않아요. http:// 주소를 쓰세요.".into());
    } else if url.contains("://") {
        return Err("http:// 주소만 열 수 있어요.".into());
    } else {
        url
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| format!("포트 번호가 올바르지 않아요: {p}"))?),
        None => (authority, HTTP_PORT),
    };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() || host.chars().any(|c| c.is_whitespace()) {
        return Err("주소를 입력하세요. 예: http://www.topolio.lab 또는 http://192.168.1.20".into());
    }
    Ok((host, port, path))
}

#[cfg(test)]
mod tests {
    use super::parse_url;

    #[test]
    fn urls_are_split_into_host_port_and_path() {
        assert_eq!(parse_url("www.a.lab").unwrap(), ("www.a.lab".into(), 80, "/".into()));
        assert_eq!(parse_url("http://10.0.0.5:8080/x.html").unwrap(), ("10.0.0.5".into(), 8080, "/x.html".into()));
        assert!(parse_url("https://a").is_err());
        assert!(parse_url("").is_err());
    }
}
