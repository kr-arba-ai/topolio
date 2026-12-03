//! Practice labs for the server device: DNS, DHCP, web (HTTP) and NTP.
//! They share one layout:
//!
//! ```text
//!                 R1  Gi0/0 192.168.1.1  (gateway, NTP client)
//!                  |
//!                 SW1 Gi0/1
//!        Fa0/1 / Fa0/2 |      \ Fa0/11.. Fa0/14
//!         PC0    PC1          servers .10 DNS  .11 DHCP  .20 WEB  .40 NTP
//! ```

use super::{add_switch, gi, type_lines};
use crate::device::DeviceKind;
use crate::services::*;
use crate::topology::{CableChoice, Endpoint, Topology};
use crate::DeviceId;
use std::net::Ipv4Addr;

const MASK: &str = "255.255.255.0";
const GATEWAY: &str = "192.168.1.1";
pub const DNS_IP: &str = "192.168.1.10";
pub const DHCP_IP: &str = "192.168.1.11";
pub const WEB_IP: &str = "192.168.1.20";
pub const NTP_IP: &str = "192.168.1.40";

fn ip(text: &str) -> Ipv4Addr {
    text.parse().expect("lab address")
}

fn ep(device: DeviceId, iface: usize) -> Endpoint {
    Endpoint { device, iface }
}

/// R1 and SW1 cabled together; returns (router, switch).
fn base(t: &mut Topology, router_extra: &[&str]) -> (DeviceId, DeviceId) {
    let r1 = t.add_device(DeviceKind::Router, 480.0, 72.0);
    t.rename_device(r1, "R1");
    let mut lines = vec![
        "enable",
        "configure terminal",
        "hostname R1",
        "interface GigabitEthernet0/0",
        "description LAN 192.168.1.0/24",
        "ip address 192.168.1.1 255.255.255.0",
        "no shutdown",
        "exit",
    ];
    lines.extend_from_slice(router_extra);
    lines.extend_from_slice(&["end", "write memory"]);
    type_lines(t, r1, &lines);
    let sw = add_switch(t, DeviceKind::Switch, "SW1", 480.0, 216.0, &[]);
    t.connect(ep(r1, 0), ep(sw, gi(1)), CableChoice::Auto).expect("uplink");
    (r1, sw)
}

/// A PC with a static address (and DNS server), or DHCP when `addr` is `None`.
fn add_host_pc(t: &mut Topology, name: &str, x: f64, addr: Option<&str>, dns: Option<&str>, to: Endpoint) -> DeviceId {
    let pc = t.add_device(DeviceKind::Pc, x, 384.0);
    t.rename_device(pc, name);
    match addr {
        Some(a) => t
            .set_host_ip(pc, Some(ip(a)), Some(ip(MASK)), Some(ip(GATEWAY)), dns.map(ip))
            .expect("pc address"),
        None => t.set_pc_dhcp(pc).expect("pc dhcp"),
    }
    t.connect(ep(pc, 0), to, CableChoice::Auto).expect("pc cable");
    pc
}

/// A server with a static address and the given services, cabled to `to`.
fn add_server(t: &mut Topology, name: &str, x: f64, addr: &str, dns: Option<&str>, services: Services, to: Endpoint) -> DeviceId {
    let server = t.add_device(DeviceKind::Server, x, 384.0);
    t.rename_device(server, name);
    t.set_host_ip(server, Some(ip(addr)), Some(ip(MASK)), Some(ip(GATEWAY)), dns.map(ip)).expect("server address");
    t.set_services(server, services).expect("services");
    t.connect(ep(server, 0), to, CableChoice::Auto).expect("server cable");
    server
}

/// Only the services listed are on; HTTP is turned off unless given.
fn only(dns: Option<DnsService>, dhcp: Option<DhcpService>, http: Option<HttpService>, ntp: Option<NtpService>) -> Services {
    let defaults = Services::new_server();
    Services {
        dns: dns.unwrap_or_default(),
        dhcp: dhcp.unwrap_or(DhcpService { enabled: false, ..defaults.dhcp }),
        http: http.unwrap_or(HttpService { enabled: false, ..defaults.http }),
        ntp: ntp.unwrap_or_default(),
        syslog: defaults.syslog,
    }
}

fn dns_service(with_www: bool) -> DnsService {
    let mut records = vec![
        DnsRecord { name: "router.topolio.lab".into(), address: ip(GATEWAY) },
        DnsRecord { name: "dns.topolio.lab".into(), address: ip(DNS_IP) },
        DnsRecord { name: "pc0.topolio.lab".into(), address: ip("192.168.1.101") },
    ];
    if with_www {
        records.insert(0, DnsRecord { name: "www.topolio.lab".into(), address: ip(WEB_IP) });
    }
    DnsService { enabled: true, records }
}

fn dhcp_service() -> DhcpService {
    DhcpService {
        enabled: true,
        pools: vec![DhcpServicePool {
            name: "serverPool".into(),
            default_gateway: Some(ip(GATEWAY)),
            dns_server: Some(ip(DNS_IP)),
            start_ip: Some(ip("192.168.1.100")),
            mask: Some(ip(MASK)),
            max_users: 50,
        }],
        leases: Vec::new(),
    }
}

fn web_service() -> HttpService {
    let index = "<html>\n<head><title>Topolio 실습 웹 서버</title></head>\n<body>\n\
                 <h1>환영합니다!</h1>\n\
                 <p>이 페이지는 토폴로지 안의 <b>WEB-Server (192.168.1.20)</b>가 HTTP로 보낸 것입니다.</p>\n\
                 <ul>\n<li><a href=\"about.html\">about.html</a> - 다른 페이지로 이동</li>\n\
                 <li><a href=\"missing.html\">missing.html</a> - 없는 페이지 (404)</li>\n</ul>\n\
                 </body>\n</html>\n";
    let about = "<html>\n<head><title>About</title></head>\n<body>\n<h2>About</h2>\n\
                 <p>서버의 서비스 탭 → HTTP에서 이 파일을 고치고 브라우저에서 새로고침해 보세요.</p>\n\
                 <p><a href=\"index.html\">처음으로</a></p>\n</body>\n</html>\n";
    HttpService {
        enabled: true,
        pages: vec![
            WebPage { name: "index.html".into(), content: index.into() },
            WebPage { name: "about.html".into(), content: about.into() },
        ],
    }
}

/// The server's clock is the host computer's time (offset 0).
fn ntp_service() -> NtpService {
    NtpService { enabled: true, offset_ms: 0 }
}

const R1_NTP: &[&str] = &["clock timezone KST 9", "ntp server 192.168.1.40"];

fn note(t: &mut Topology, lines: &[&str]) {
    let h = 40.0 + 20.0 * lines.len() as f64;
    t.add_note(48.0, 496.0, 900.0, h, &lines.join("\n"));
}

/// DNS: a PC resolves names on DNS-Server.
pub fn server_dns_lab() -> Topology {
    let mut t = Topology::new("서버 실습 1 - DNS");
    let (_, sw) = base(&mut t, &[]);
    add_host_pc(&mut t, "PC0", 240.0, Some("192.168.1.101"), Some(DNS_IP), ep(sw, 0));
    add_server(&mut t, "DNS-Server", 720.0, DNS_IP, None, only(Some(dns_service(false)), None, None, None), ep(sw, 10));
    note(
        &mut t,
        &[
            "서버 실습 1 - DNS (이름 → IP 주소)",
            "PC0 192.168.1.101 (DNS 서버 192.168.1.10) · DNS-Server 192.168.1.10 · R1 192.168.1.1",
            "",
            "1. 패킷 캡처를 켜고 필터에서 DNS만 남겨 두세요.",
            "2. PC0 명령 프롬프트: nslookup router.topolio.lab → Address: 192.168.1.1",
            "3. ping router.topolio.lab → \"Pinging router.topolio.lab [192.168.1.1]\" 후 응답",
            "4. nslookup nothing.topolio.lab → Non-existent domain (NXDOMAIN 응답)",
            "5. DNS-Server 더블클릭 → 서비스 탭 → DNS: 이름 web.topolio.lab, 주소 192.168.1.50 추가",
            "   → PC0에서 nslookup web.topolio.lab 으로 확인",
            "6. DNS 서비스를 끄고 nslookup router.topolio.lab → DNS request timed out",
        ],
    );
    t
}

/// DHCP: two PCs get their addresses from DHCP-Server (not the router).
pub fn server_dhcp_lab() -> Topology {
    let mut t = Topology::new("서버 실습 2 - DHCP");
    let (_, sw) = base(&mut t, &[]);
    add_server(&mut t, "DHCP-Server", 720.0, DHCP_IP, None, only(None, Some(dhcp_service()), None, None), ep(sw, 10));
    add_host_pc(&mut t, "PC0", 180.0, None, None, ep(sw, 0));
    add_host_pc(&mut t, "PC1", 330.0, None, None, ep(sw, 1));
    note(
        &mut t,
        &[
            "서버 실습 2 - DHCP 서버",
            "DHCP-Server 192.168.1.11 · 풀 serverPool: 시작 192.168.1.100, 50개, 게이트웨이 .1, DNS .10",
            "PC0, PC1은 DHCP(자동)로 설정되어 있어요. R1에는 DHCP 설정이 없어요.",
            "",
            "1. PC0 IP 설정 탭 → \"DHCP 요청 성공\", IP 192.168.1.100 (PC1은 .101)",
            "2. PC0 명령 프롬프트: ipconfig /all → 게이트웨이 192.168.1.1, DNS Servers 192.168.1.10",
            "3. ping 192.168.1.1 → 게이트웨이(R1) 응답",
            "4. DHCP-Server 서비스 탭 → DHCP 아래 '할당된 주소'에 두 PC의 MAC과 IP가 보여요.",
            "5. 패킷 캡처(DHCP)를 켜고 PC0에서 ipconfig /release → ipconfig /renew",
            "   → DISCOVER, OFFER, REQUEST, ACK 4단계를 확인",
            "6. 풀의 시작 IP를 192.168.1.150으로 바꾸고 저장 → 새 PC를 추가해 DHCP로 받아 보세요.",
            "7. DHCP 서비스를 끄고 PC1에서 ipconfig /renew → DHCP request failed",
        ],
    );
    t
}

/// Web: the PC's browser loads pages from WEB-Server by address and by name.
pub fn server_web_lab() -> Topology {
    let mut t = Topology::new("서버 실습 3 - 웹(HTTP)");
    let (_, sw) = base(&mut t, &[]);
    add_host_pc(&mut t, "PC0", 240.0, Some("192.168.1.101"), Some(DNS_IP), ep(sw, 0));
    add_server(&mut t, "DNS-Server", 640.0, DNS_IP, None, only(Some(dns_service(true)), None, None, None), ep(sw, 10));
    add_server(&mut t, "WEB-Server", 800.0, WEB_IP, Some(DNS_IP), only(None, None, Some(web_service()), None), ep(sw, 11));
    note(
        &mut t,
        &[
            "서버 실습 3 - 웹 서버(HTTP) + DNS",
            "PC0 192.168.1.101 · DNS-Server 192.168.1.10 (www.topolio.lab → .20) · WEB-Server 192.168.1.20",
            "",
            "1. 패킷 캡처를 켜고 DNS, TCP, HTTP만 남겨 두세요.",
            "2. PC0 → 웹 브라우저 탭 → http://192.168.1.20 → 환영 페이지 (TCP 3-way 핸드셰이크 → GET → 200 OK)",
            "3. http://www.topolio.lab → DNS로 이름을 찾은 다음 같은 페이지",
            "4. 페이지의 about.html 링크 클릭 → 다른 페이지, missing.html → 404 Not Found",
            "5. WEB-Server 서비스 탭 → HTTP → index.html 내용을 고치고 저장 → 브라우저 새로고침",
            "6. HTTP 서비스를 끄고 새로고침 → 연결 거부(RST)",
            "7. PC0 명령 프롬프트: nslookup www.topolio.lab → 192.168.1.20",
        ],
    );
    t
}

/// NTP: R1 sets its clock from NTP-Server.
pub fn server_ntp_lab() -> Topology {
    let mut t = Topology::new("서버 실습 4 - NTP");
    let (_, sw) = base(&mut t, R1_NTP);
    add_host_pc(&mut t, "PC0", 240.0, Some("192.168.1.101"), None, ep(sw, 0));
    add_server(&mut t, "NTP-Server", 720.0, NTP_IP, None, only(None, None, None, Some(ntp_service())), ep(sw, 10));
    note(
        &mut t,
        &[
            "서버 실습 4 - NTP (시간 동기화)",
            "NTP-Server 192.168.1.40 (서버 시각 = 이 컴퓨터 시각) · R1: clock timezone KST 9, ntp server 192.168.1.40",
            "",
            "1. 패킷 캡처를 켜고 NTP만 남겨 두세요. R1이 몇 초마다 client 요청, 서버가 server 응답을 보내요.",
            "2. R1 CLI: show clock → 지금 한국 시각 (동기화 전이면 *로 시작하고 1993년 3월 1일)",
            "3. show ntp status → Clock is synchronized, stratum 2, reference is 192.168.1.40",
            "4. show ntp associations → *~192.168.1.40 .LOCL. (sys.peer)",
            "5. NTP-Server 서비스 탭 → NTP에서 날짜·시각을 바꾸고 저장 → 16초 안에 R1 show clock이 따라가요.",
            "6. NTP 서비스를 끄면 응답이 없어 약 50초 뒤 show ntp status가 unsynchronized, show clock 앞에 *",
            "7. 새 라우터에서 직접: conf t → ntp server 192.168.1.40 → do show clock",
        ],
    );
    t
}

/// All four servers together; PC0 gets everything from DHCP.
pub fn server_all_lab() -> Topology {
    let mut t = Topology::new("서버 실습 5 - 종합 (DNS·DHCP·WEB·NTP)");
    let (_, sw) = base(&mut t, R1_NTP);
    let dns = only(Some(dns_service(true)), None, None, None);
    add_server(&mut t, "DNS-Server", 520.0, DNS_IP, None, dns, ep(sw, 10));
    add_server(&mut t, "DHCP-Server", 640.0, DHCP_IP, Some(DNS_IP), only(None, Some(dhcp_service()), None, None), ep(sw, 11));
    add_server(&mut t, "WEB-Server", 760.0, WEB_IP, Some(DNS_IP), only(None, None, Some(web_service()), None), ep(sw, 12));
    add_server(&mut t, "NTP-Server", 880.0, NTP_IP, Some(DNS_IP), only(None, None, None, Some(ntp_service())), ep(sw, 13));
    add_host_pc(&mut t, "PC0", 240.0, None, None, ep(sw, 0));
    note(
        &mut t,
        &[
            "서버 실습 5 - 종합: PC - SW - R1, 스위치에 DNS·DHCP·WEB·NTP 서버",
            "PC0은 DHCP로 주소, 게이트웨이, DNS 서버를 모두 받아요.",
            "",
            "1. PC0 IP 설정 → DHCP 요청 성공 (192.168.1.100, DNS 192.168.1.10)",
            "2. PC0 웹 브라우저 → http://www.topolio.lab → DHCP로 받은 DNS로 이름을 찾고 페이지 표시",
            "3. PC0 명령 프롬프트: nslookup www.topolio.lab, ping router.topolio.lab",
            "4. R1 CLI: show clock, show ntp status → NTP-Server(192.168.1.40)와 동기화",
            "5. 패킷 캡처 필터에서 DHCP, DNS, TCP, HTTP, NTP를 하나씩 켜 보며 흐름을 확인하세요.",
        ],
    );
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Node;
    use crate::lab::run_for;
    use crate::SimEvent;

    fn id(t: &Topology, name: &str) -> DeviceId {
        t.view().devices.iter().find(|d| d.name == name).unwrap().id
    }

    fn console(t: &mut Topology, dev: DeviceId, line: &str, ms: u64) -> String {
        t.drain_events();
        t.console_input(dev, line);
        run_for(t, ms);
        t.drain_events()
            .into_iter()
            .filter_map(|e| match e {
                SimEvent::Console { device, text } if device == dev => Some(text),
                _ => None,
            })
            .collect()
    }

    fn browse(t: &mut Topology, dev: DeviceId, url: &str) -> crate::pc::BrowserPage {
        t.drain_events();
        t.browse(dev, url).unwrap();
        for _ in 0..4000 {
            run_for(t, 10);
            for e in t.drain_events() {
                if let SimEvent::Browser { device, page } = e {
                    if device == dev {
                        return page;
                    }
                }
            }
        }
        panic!("browser never finished");
    }

    #[test]
    fn dns_lab_resolves_pings_by_name_and_reports_missing_names() {
        let mut t = server_dns_lab();
        run_for(&mut t, 3000);
        let pc = id(&t, "PC0");
        let out = console(&mut t, pc, "nslookup router.topolio.lab", 8000);
        assert!(out.contains("Address:  192.168.1.1\n\n"), "{out}");
        let out = console(&mut t, pc, "nslookup nothing.topolio.lab", 8000);
        assert!(out.contains("Non-existent domain"), "{out}");
        let out = console(&mut t, pc, "ping -n 2 router.topolio.lab", 12000);
        assert!(out.contains("Pinging router.topolio.lab [192.168.1.1]"), "{out}");
        assert!(out.contains("Received = 2"), "{out}");
    }

    #[test]
    fn dhcp_lab_hands_out_addresses_gateway_and_dns() {
        let mut t = server_dhcp_lab();
        run_for(&mut t, 10_000);
        let addr = |t: &Topology, name: &str| match &t.devices[&id(t, name)].node {
            Node::Pc(p) => (p.addr().map(|a| a.ip.to_string()), p.gateway, p.dns_server),
            _ => unreachable!(),
        };
        let (ip0, gw, dns) = addr(&t, "PC0");
        let (ip1, _, _) = addr(&t, "PC1");
        let mut ips = vec![ip0.unwrap(), ip1.unwrap()];
        ips.sort();
        assert_eq!(ips, ["192.168.1.100", "192.168.1.101"]);
        assert_eq!(gw, Some(ip(GATEWAY)));
        assert_eq!(dns, Some(ip(DNS_IP)));
        let server = &t.view().devices.into_iter().find(|d| d.name == "DHCP-Server").unwrap();
        assert_eq!(server.services.as_ref().unwrap().dhcp.leases.len(), 2);
    }

    #[test]
    fn web_lab_loads_pages_by_address_and_name_and_reports_errors() {
        let mut t = server_web_lab();
        run_for(&mut t, 3000);
        let pc = id(&t, "PC0");
        let page = browse(&mut t, pc, "http://192.168.1.20");
        assert_eq!(page.status, Some(200), "{page:?}");
        assert!(page.body.unwrap().contains("환영합니다"));
        let page = browse(&mut t, pc, "www.topolio.lab/about.html");
        assert_eq!(page.status, Some(200), "{page:?}");
        assert!(page.body.unwrap().contains("About"));
        assert_eq!(browse(&mut t, pc, "http://www.topolio.lab/nope.html").status, Some(404));
        assert!(browse(&mut t, pc, "http://nothing.topolio.lab").error.unwrap().contains("Non-existent"));

        // Turn the web service off: the connection is refused.
        let web = id(&t, "WEB-Server");
        let Node::Pc(p) = &t.devices[&web].node else { unreachable!() };
        let mut services = (**p.services.as_ref().unwrap()).clone();
        services.http.enabled = false;
        t.set_services(web, services).unwrap();
        let page = browse(&mut t, pc, "http://192.168.1.20");
        assert!(page.error.unwrap().contains("거부"));
    }

    #[test]
    fn ntp_lab_synchronizes_the_router_clock_and_notices_a_silent_server() {
        let mut t = server_ntp_lab();
        let r1 = id(&t, "R1");
        let out = console(&mut t, r1, "show clock", 100);
        assert!(out.contains("*") && out.contains("1993"), "{out}");
        run_for(&mut t, 10_000);
        let out = console(&mut t, r1, "show ntp status", 100);
        assert!(out.contains("Clock is synchronized, stratum 2, reference is 192.168.1.40"), "{out}");
        let out = console(&mut t, r1, "show clock", 100);
        assert!(!out.contains("*") && out.contains("KST") && !out.contains("1993"), "{out}");
        let out = console(&mut t, r1, "show ntp associations", 100);
        assert!(out.contains("*~192.168.1.40"), "{out}");

        // Turn the service off: after three unanswered polls the clock is unsynchronized.
        let srv = id(&t, "NTP-Server");
        let Node::Pc(p) = &t.devices[&srv].node else { unreachable!() };
        let mut services = (**p.services.as_ref().unwrap()).clone();
        services.ntp.enabled = false;
        t.set_services(srv, services).unwrap();
        run_for(&mut t, 70_000);
        let out = console(&mut t, r1, "show ntp status", 100);
        assert!(out.contains("unsynchronized"), "{out}");
        let out = console(&mut t, r1, "show clock", 100);
        assert!(out.starts_with("R1#show clock\n*"), "{out}");
    }

    #[test]
    fn all_in_one_lab_browses_by_name_with_dhcp_settings() {
        let mut t = server_all_lab();
        run_for(&mut t, 10_000);
        let pc = id(&t, "PC0");
        let page = browse(&mut t, pc, "www.topolio.lab");
        assert_eq!(page.status, Some(200), "{page:?}");
    }
}
