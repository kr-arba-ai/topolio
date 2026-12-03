//! Practice labs for GRE tunnels, IPsec site-to-site VPNs and the
//! zone-based firewall. These labs start fully configured so the feature
//! can be watched right away; the note on each canvas lists what to look
//! at and what to change to see it break.

use super::routing::{add_router, add_web_server, cable, ep, note};
use super::{add_pc, add_switch, gi};
use crate::device::DeviceKind;
use crate::topology::Topology;
use crate::DeviceId;

/// Two sites joined over an "internet" router that knows nothing about the
/// private networks:
///
/// ```text
///  PC1 ── Gi0/0 R1 Gi0/1 ── Gi0/0 ISP Gi0/1 ── Gi0/1 R2 Gi0/0 ── PC2
///  192.168.1.0/24   203.0.113.0/24   198.51.100.0/24   192.168.2.0/24
/// ```
///
/// `r1_extra` / `r2_extra` are typed after the addressing.
fn two_sites(t: &mut Topology, r1_extra: &[&str], r2_extra: &[&str]) -> (DeviceId, DeviceId, DeviceId) {
    let mut c1 = vec![
        "interface GigabitEthernet0/0",
        "description LAN site 1",
        "ip address 192.168.1.1 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "description to ISP",
        "ip address 203.0.113.1 255.255.255.0",
        "no shutdown",
        "exit",
        "ip route 0.0.0.0 0.0.0.0 203.0.113.2",
    ];
    c1.extend_from_slice(r1_extra);
    let r1 = add_router(t, "R1", 288.0, 120.0, &c1);
    let isp = add_router(
        t,
        "ISP",
        480.0,
        120.0,
        &[
            "interface GigabitEthernet0/0",
            "description to R1",
            "ip address 203.0.113.2 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "description to R2",
            "ip address 198.51.100.2 255.255.255.0",
            "no shutdown",
        ],
    );
    let mut c2 = vec![
        "interface GigabitEthernet0/0",
        "description LAN site 2",
        "ip address 192.168.2.1 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "description to ISP",
        "ip address 198.51.100.1 255.255.255.0",
        "no shutdown",
        "exit",
        "ip route 0.0.0.0 0.0.0.0 198.51.100.2",
    ];
    c2.extend_from_slice(r2_extra);
    let r2 = add_router(t, "R2", 672.0, 120.0, &c2);
    cable(t, ep(r1, 1), ep(isp, 0));
    cable(t, ep(isp, 1), ep(r2, 1));
    add_pc(t, "PC1", 96.0, 120.0, "192.168.1.10", Some("192.168.1.1"), ep(r1, 0));
    add_pc(t, "PC2", 864.0, 120.0, "192.168.2.10", Some("192.168.2.1"), ep(r2, 0));
    (r1, isp, r2)
}

/// IKE phase 1 policy and key, the same on both sites (`peer` differs).
fn isakmp_lines(peer: &'static str) -> Vec<&'static str> {
    let key: &'static str = match peer {
        "198.51.100.1" => "crypto isakmp key topolio123 address 198.51.100.1",
        _ => "crypto isakmp key topolio123 address 203.0.113.1",
    };
    vec![
        "crypto isakmp policy 10",
        "encryption aes 256",
        "hash sha256",
        "authentication pre-share",
        "group 14",
        "lifetime 86400",
        "exit",
        key,
    ]
}

/// GRE tunnel between two sites, static routes through it.
pub fn gre_tunnel_lab() -> Topology {
    let mut t = Topology::new("GRE 터널 실습");
    two_sites(
        &mut t,
        &[
            "interface Tunnel0",
            "description GRE to R2",
            "ip address 172.16.0.1 255.255.255.252",
            "tunnel source GigabitEthernet0/1",
            "tunnel destination 198.51.100.1",
            "exit",
            "ip route 192.168.2.0 255.255.255.0 172.16.0.2",
        ],
        &[
            "interface Tunnel0",
            "description GRE to R1",
            "ip address 172.16.0.2 255.255.255.252",
            "tunnel source GigabitEthernet0/1",
            "tunnel destination 203.0.113.1",
            "exit",
            "ip route 192.168.1.0 255.255.255.0 172.16.0.1",
        ],
    );
    note(
        &mut t,
        264.0,
        &[
            "GRE 터널 실습 (interface Tunnel0)",
            "ISP는 192.168.1.0/24, 192.168.2.0/24 경로를 몰라요. R1과 R2가 GRE 터널(172.16.0.0/30)로 사설망끼리 이어져 있어요.",
            "",
            "1. PC1에서 ping 192.168.2.10 → 성공 (첫 패킷은 ARP 때문에 시간 초과될 수 있어요). tracert 192.168.2.10 → 홉이 R1, R2(172.16.0.2)뿐: ISP는 안 보여요",
            "2. 패킷 캡처 켜고 다시 ping → ISP 구간에는 GRE 이벤트: 바깥 IP 203.0.113.1 → 198.51.100.1, 상세에 Inner IPv4/ICMP가 들어 있어요",
            "3. R1: show interfaces tunnel 0 (Tunnel source/destination), show ip interface brief, show ip route (S 192.168.2.0 via 172.16.0.2)",
            "4. 터널 다운 실험: R1 interface g0/1 → shutdown → Tunnel0 line protocol down (%LINEPROTO), ping 실패 → no shutdown 으로 복구",
            "5. OSPF로 바꾸기 (R1, R2 둘 다): no ip route 192.168.2.0 255.255.255.0 172.16.0.2 (R2는 192.168.1.0 ... 172.16.0.1)",
            "   router ospf 1 → network 172.16.0.0 0.0.0.3 area 0 → network 192.168.1.0 0.0.0.255 area 0 (R2는 192.168.2.0)",
            "   → show ip ospf neighbor 에 Tunnel0 이웃, show ip route 에 O 192.168.2.0 [110/1001] via 172.16.0.2, Tunnel0 (터널 cost 1000)",
            "6. ISP의 show ip route 에는 사설망이 없어요: GRE는 암호화가 없어서 캡처에서 안쪽 패킷이 그대로 보여요 → IPsec 실습으로",
        ],
    );
    t
}

/// Site-to-site IPsec with crypto maps.
pub fn ipsec_vpn_lab() -> Topology {
    let mut t = Topology::new("IPsec 사이트 간 VPN 실습");
    let mut r1 = isakmp_lines("198.51.100.1");
    r1.extend_from_slice(&[
        "crypto ipsec transform-set TS esp-aes 256 esp-sha-hmac",
        "exit",
        "ip access-list extended VPN-TRAFFIC",
        "permit ip 192.168.1.0 0.0.0.255 192.168.2.0 0.0.0.255",
        "exit",
        "crypto map VPN-MAP 10 ipsec-isakmp",
        "set peer 198.51.100.1",
        "set transform-set TS",
        "match address VPN-TRAFFIC",
        "exit",
        "interface GigabitEthernet0/1",
        "crypto map VPN-MAP",
    ]);
    let mut r2 = isakmp_lines("203.0.113.1");
    r2.extend_from_slice(&[
        "crypto ipsec transform-set TS esp-aes 256 esp-sha-hmac",
        "exit",
        "ip access-list extended VPN-TRAFFIC",
        "permit ip 192.168.2.0 0.0.0.255 192.168.1.0 0.0.0.255",
        "exit",
        "crypto map VPN-MAP 10 ipsec-isakmp",
        "set peer 203.0.113.1",
        "set transform-set TS",
        "match address VPN-TRAFFIC",
        "exit",
        "interface GigabitEthernet0/1",
        "crypto map VPN-MAP",
    ]);
    two_sites(&mut t, &r1, &r2);
    note(
        &mut t,
        264.0,
        &[
            "IPsec 사이트 간 VPN 실습 (crypto map)",
            "R1·R2 설정: isakmp policy 10 (aes 256 / sha256 / pre-share / group 14), key topolio123, transform-set TS (esp-aes 256 esp-sha-hmac),",
            "ACL VPN-TRAFFIC(서로 거울상), crypto map VPN-MAP → g0/1. ISP는 사설망 경로를 몰라서 VPN 없이는 통신이 안 돼요.",
            "",
            "1. 패킷 캡처를 켜고 PC1에서 ping 192.168.2.10 → 처음 한두 개는 시간 초과(IKE 협상 중 DROP), 이후 성공",
            "2. 캡처 순서: ISAKMP MM1~MM6 (1단계: 정책 합의 → DH 키 교환 → 사전 공유 키 인증) → QM1~QM3 (2단계: IPsec SA) → ESP",
            "   ESP 상세: SPI, 순번, Encrypted data. ISP 구간에는 192.168.x 주소가 안 보여요 (바깥 IP는 203.0.113.1 ↔ 198.51.100.1)",
            "3. R1: show crypto isakmp sa (QM_IDLE ACTIVE), show crypto ipsec sa (#pkts encaps/decaps 증가), show crypto map, show crypto session",
            "4. 키 불일치: R2 conf t → crypto isakmp key wrong123 address 203.0.113.1 → R1·R2 clear crypto isakmp, clear crypto sa → ping",
            "   → R2 콘솔 %CRYPTO-4-IKMP_BAD_MESSAGE, R1 은 실패 로그. 다시 topolio123 으로 고치면 복구",
            "5. 정책 불일치: R2 crypto isakmp policy 10 → hash md5 → clear 후 ping → NO_PROPOSAL_CHOSEN. hash sha256 으로 복구",
            "6. ACL 거울상 실험: R2 ip access-list extended VPN-TRAFFIC 의 줄을 192.168.2.0 → 192.168.3.0 으로 바꾸면 2단계에서 거절 (proxy identities)",
            "7. transform-set 불일치: R2 crypto ipsec transform-set TS esp-3des esp-sha-hmac → clear crypto sa → ping → IPSEC_PROPOSAL_REJECTED",
        ],
    );
    t
}

/// GRE over IPsec (tunnel protection) with OSPF through the tunnel.
pub fn gre_over_ipsec_lab() -> Topology {
    let mut t = Topology::new("GRE over IPsec + OSPF 실습");
    let common = [
        "crypto ipsec transform-set TS-GRE esp-aes 256 esp-sha-hmac",
        "mode transport",
        "exit",
        "crypto ipsec profile GRE-PROTECT",
        "set transform-set TS-GRE",
        "exit",
    ];
    let mut r1 = isakmp_lines("198.51.100.1");
    r1.extend_from_slice(&common);
    r1.extend_from_slice(&[
        "interface Tunnel0",
        "ip address 172.16.0.1 255.255.255.252",
        "tunnel source GigabitEthernet0/1",
        "tunnel destination 198.51.100.1",
        "tunnel protection ipsec profile GRE-PROTECT",
        "exit",
        "router ospf 1",
        "router-id 1.1.1.1",
        "network 172.16.0.0 0.0.0.3 area 0",
        "network 192.168.1.0 0.0.0.255 area 0",
        "passive-interface GigabitEthernet0/0",
    ]);
    let mut r2 = isakmp_lines("203.0.113.1");
    r2.extend_from_slice(&common);
    r2.extend_from_slice(&[
        "interface Tunnel0",
        "ip address 172.16.0.2 255.255.255.252",
        "tunnel source GigabitEthernet0/1",
        "tunnel destination 203.0.113.1",
        "tunnel protection ipsec profile GRE-PROTECT",
        "exit",
        "router ospf 1",
        "router-id 2.2.2.2",
        "network 172.16.0.0 0.0.0.3 area 0",
        "network 192.168.2.0 0.0.0.255 area 0",
        "passive-interface GigabitEthernet0/0",
    ]);
    two_sites(&mut t, &r1, &r2);
    note(
        &mut t,
        264.0,
        &[
            "GRE over IPsec + OSPF 실습 (tunnel protection ipsec profile)",
            "crypto map 대신 Tunnel0 에 IPsec 프로필을 걸었어요. GRE는 멀티캐스트(OSPF hello)를 실어 나르고, IPsec(transport 모드)이 GRE 전체를 암호화해요.",
            "",
            "1. 캡처를 켜고 기다리면: OSPF hello가 터널로 나가려는 순간 IKE 시작 (ISAKMP MM1~6, QM1~3) → 이후 ESP 안에 GRE 안에 OSPF",
            "   ESP 상세의 Protected packet 줄에 'GRE ... [OSPF Hello ...]' 가 보여요",
            "2. R1: show ip ospf neighbor (2.2.2.2, Tunnel0 FULL), show ip route → O 192.168.2.0 via 172.16.0.2, Tunnel0",
            "3. PC1에서 ping 192.168.2.10 → 성공. R1: show crypto ipsec sa → interface: Tunnel0, ident (203.0.113.1/255.255.255.255/47/0) = GRE만 보호",
            "4. show crypto isakmp sa, show crypto session, show interfaces tunnel 0 (Tunnel protection via IPSec)",
            "5. 실험: R2 interface tunnel 0 → no tunnel protection ipsec profile GRE-PROTECT → R1은 암호화, R2는 평문 GRE → OSPF 이웃이 끊겨요 (40초)",
            "   다시 tunnel protection ipsec profile GRE-PROTECT 로 복구 (R1·R2에서 clear crypto sa 하면 새로 협상)",
            "6. crypto map 방식(IPsec 실습)과 비교: 프로필 방식은 ACL이 필요 없고, 라우팅 프로토콜로 경로가 자동으로 바뀌어요",
        ],
    );
    t
}

/// Zone-based policy firewall with INSIDE, OUTSIDE and DMZ zones.
///
/// ```text
///  PC1, PC2 ── SW-IN ── Gi0/0 R1 Gi0/1 ── SW-OUT ── OUT-PC, WEB-OUT
///  192.168.1.0/24 (INSIDE)    │       203.0.113.0/24 (OUTSIDE)
///                          Gi0/2 ── DMZ-WEB 172.16.1.10 (DMZ)
/// ```
pub fn zone_firewall_lab() -> Topology {
    let mut t = Topology::new("영역 기반 방화벽(ZBF) 실습");
    let r1 = add_router(
        &mut t,
        "R1",
        480.0,
        144.0,
        &[
            "zone security INSIDE",
            "description user LAN",
            "zone security OUTSIDE",
            "description internet",
            "zone security DMZ",
            "description public servers",
            "exit",
            "class-map type inspect match-any INSIDE-TRAFFIC",
            "match protocol icmp",
            "match protocol tcp",
            "match protocol udp",
            "exit",
            "class-map type inspect match-any WEB-ONLY",
            "match protocol http",
            "exit",
            "policy-map type inspect INSIDE-OUT-POLICY",
            "class type inspect INSIDE-TRAFFIC",
            "inspect",
            "exit",
            "class class-default",
            "drop",
            "exit",
            "exit",
            "policy-map type inspect TO-DMZ-POLICY",
            "class type inspect WEB-ONLY",
            "inspect",
            "exit",
            "class class-default",
            "drop",
            "exit",
            "exit",
            "zone-pair security IN-TO-OUT source INSIDE destination OUTSIDE",
            "service-policy type inspect INSIDE-OUT-POLICY",
            "exit",
            "zone-pair security IN-TO-DMZ source INSIDE destination DMZ",
            "service-policy type inspect INSIDE-OUT-POLICY",
            "exit",
            "zone-pair security OUT-TO-DMZ source OUTSIDE destination DMZ",
            "service-policy type inspect TO-DMZ-POLICY",
            "exit",
            "interface GigabitEthernet0/0",
            "description INSIDE",
            "ip address 192.168.1.1 255.255.255.0",
            "zone-member security INSIDE",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "description OUTSIDE",
            "ip address 203.0.113.1 255.255.255.0",
            "zone-member security OUTSIDE",
            "no shutdown",
            "interface GigabitEthernet0/2",
            "description DMZ",
            "ip address 172.16.1.1 255.255.255.0",
            "zone-member security DMZ",
            "no shutdown",
        ],
    );
    let sw_in = add_switch(&mut t, DeviceKind::Switch, "SW-IN", 240.0, 144.0, &[]);
    cable(&mut t, ep(r1, 0), ep(sw_in, gi(1)));
    add_pc(&mut t, "PC1", 96.0, 72.0, "192.168.1.10", Some("192.168.1.1"), ep(sw_in, 0));
    add_pc(&mut t, "PC2", 96.0, 216.0, "192.168.1.11", Some("192.168.1.1"), ep(sw_in, 1));
    let sw_out = add_switch(&mut t, DeviceKind::Switch, "SW-OUT", 720.0, 144.0, &[]);
    cable(&mut t, ep(r1, 1), ep(sw_out, gi(1)));
    add_pc(&mut t, "OUT-PC", 864.0, 72.0, "203.0.113.20", Some("203.0.113.1"), ep(sw_out, 0));
    add_web_server(&mut t, "WEB-OUT", 864.0, 216.0, "203.0.113.10", "203.0.113.1", "인터넷 웹 서버", ep(sw_out, 1));
    add_web_server(&mut t, "DMZ-WEB", 480.0, 312.0, "172.16.1.10", "172.16.1.1", "DMZ 공개 웹 서버", ep(r1, 2));
    note(
        &mut t,
        408.0,
        &[
            "영역 기반 방화벽(ZBF) 실습 - INSIDE / OUTSIDE / DMZ",
            "zone-pair: INSIDE→OUTSIDE, INSIDE→DMZ (icmp/tcp/udp inspect), OUTSIDE→DMZ (http만 inspect). 나머지 방향은 zone-pair가 없어 차단.",
            "inspect = 상태 추적: 나간 패킷의 응답은 반대 방향 정책 없이 자동 허용. (단순화를 위해 NAT는 생략)",
            "",
            "1. PC1: ping 203.0.113.10, 웹 http://203.0.113.10 → 성공. OUT-PC: ping 192.168.1.10 → 실패 (FIREWALL 이벤트: no zone-pair from OUTSIDE to INSIDE)",
            "2. OUT-PC: 웹 http://172.16.1.10 → 성공, ping 172.16.1.10 → 실패 (class-default drop). PC1 → DMZ는 ping·웹 모두 성공",
            "3. R1: show policy-map type inspect zone-pair sessions → Established Sessions (출발지:포트 => 목적지:포트), 클래스별 패킷 수",
            "   show zone security, show zone-pair security, show class-map type inspect, show policy-map type inspect",
            "4. 캡처 필터: FIREWALL 버튼만 켜면 방화벽이 버린 패킷만 보여요 (상세에 zone-pair, 정책, 클래스)",
            "5. inspect → pass 실험: policy-map type inspect INSIDE-OUT-POLICY → class type inspect INSIDE-TRAFFIC → pass",
            "   → PC1 ping 203.0.113.10 실패: 요청은 나가지만 응답(OUTSIDE→INSIDE)을 허용할 상태가 없어요. 다시 inspect 로 복구",
            "6. 존 없는 인터페이스: interface g0/2 → no zone-member security → PC1→DMZ 실패 (존 ↔ 비존 사이는 항상 차단). 다시 zone-member security DMZ",
            "7. 라우터 자신(self 존)으로 가는 트래픽은 zone-pair가 없으면 허용: OUT-PC → ping 203.0.113.1 성공",
        ],
    );
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{PacketEvent, PacketKind};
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

    /// Pings and returns the console output and the packets seen meanwhile.
    fn ping(t: &mut Topology, pc: DeviceId, ip: &str) -> (String, Vec<PacketEvent>) {
        t.drain_events();
        t.console_input(pc, &format!("ping -n 6 {ip}"));
        run_for(t, 60_000);
        let mut out = String::new();
        let mut packets = Vec::new();
        for e in t.drain_events() {
            match e {
                SimEvent::Console { device, text } if device == pc => out.push_str(&text),
                SimEvent::Packet(p) => packets.push(p),
                _ => {}
            }
        }
        (out, packets)
    }

    fn replied(out: &str) -> bool {
        out.contains("Reply from") && !out.contains("Received = 0")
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

    fn reload(t: &Topology) -> Topology {
        let mut t: Topology = serde_json::from_str(&serde_json::to_string(t).unwrap()).unwrap();
        t.after_load();
        t
    }

    #[test]
    fn every_vpn_lab_survives_save_and_load() {
        for build in [gre_tunnel_lab, ipsec_vpn_lab, gre_over_ipsec_lab, zone_firewall_lab] {
            let mut t = build();
            run_for(&mut t, 3000);
            let r1 = id(&t, "R1");
            let before = console(&mut t, r1, "show running-config", 100);
            let mut loaded = reload(&t);
            console(&mut loaded, r1, "enable", 10);
            let after = console(&mut loaded, r1, "show running-config", 100);
            assert_eq!(before, after, "{}", t.name);
        }
    }

    #[test]
    fn gre_lab_pings_through_the_tunnel_and_captures_gre() {
        let mut t = gre_tunnel_lab();
        run_for(&mut t, 3000);
        let r1 = id(&t, "R1");
        let ifc = console(&mut t, r1, "show interfaces Tunnel0", 100);
        assert!(ifc.contains("Tunnel0 is up, line protocol is up"), "{ifc}");
        assert!(ifc.contains("Tunnel source 203.0.113.1 (GigabitEthernet0/1), destination 198.51.100.1"), "{ifc}");
        let pc1 = id(&t, "PC1");
        let (out, packets) = ping(&mut t, pc1, "192.168.2.10");
        assert!(replied(&out), "{out}");
        let gre = packets.iter().find(|p| p.kind == PacketKind::Gre).expect("a GRE packet");
        assert!(gre.summary.contains("GRE"), "{}", gre.summary);
        assert!(gre.layers.iter().any(|l| l.name.contains("Inner")), "{:?}", gre.layers);

        // The tunnel goes down with its source interface and the ping stops.
        console(&mut t, r1, "conf t", 10);
        console(&mut t, r1, "interface g0/1", 10);
        let out = console(&mut t, r1, "shutdown", 3000);
        assert!(out.contains("Interface Tunnel0, changed state to down"), "{out}");
        console(&mut t, r1, "end", 10);
    }

    #[test]
    fn gre_lab_runs_ospf_over_the_tunnel() {
        let mut t = gre_tunnel_lab();
        run_for(&mut t, 3000);
        let (r1, r2) = (id(&t, "R1"), id(&t, "R2"));
        for (dev, line) in [(r1, "conf t"), (r1, "no ip route 192.168.2.0 255.255.255.0 172.16.0.2"), (r1, "router ospf 1"),
            (r1, "network 172.16.0.0 0.0.0.3 area 0"), (r1, "network 192.168.1.0 0.0.0.255 area 0"), (r1, "end"),
            (r2, "conf t"), (r2, "no ip route 192.168.1.0 255.255.255.0 172.16.0.1"), (r2, "router ospf 1"),
            (r2, "network 172.16.0.0 0.0.0.3 area 0"), (r2, "network 192.168.2.0 0.0.0.255 area 0"), (r2, "end")]
        {
            t.console_input(dev, line);
        }
        run_for(&mut t, 45_000);
        let nbr = console(&mut t, r1, "show ip ospf neighbor", 100);
        assert!(nbr.contains("FULL") && nbr.contains("Tunnel0"), "{nbr}");
        let route = console(&mut t, r1, "show ip route", 100);
        assert!(route.lines().any(|l| l.starts_with('O') && l.contains("192.168.2.0") && l.contains("Tunnel0")), "{route}");
        let pc1 = id(&t, "PC1");
        let (out, _) = ping(&mut t, pc1, "192.168.2.10");
        assert!(replied(&out), "{out}");
    }

    #[test]
    fn ipsec_lab_negotiates_and_encrypts() {
        let mut t = ipsec_vpn_lab();
        run_for(&mut t, 3000);
        let pc1 = id(&t, "PC1");
        let (out, packets) = ping(&mut t, pc1, "192.168.2.10");
        assert!(replied(&out), "{out}");
        assert!(packets.iter().any(|p| p.kind == PacketKind::Isakmp), "ISAKMP seen");
        let esp = packets.iter().find(|p| p.kind == PacketKind::Esp).expect("an ESP packet");
        assert!(esp.summary.contains("ESP"), "{}", esp.summary);
        // Between the routers only ISAKMP and ESP: no clear ICMP to the far LAN on the ISP links.
        let isp = id(&t, "ISP");
        assert!(
            !packets.iter().any(|p| (p.from_device == isp || p.to_device == isp) && p.kind == PacketKind::Icmp),
            "clear ICMP crossed the ISP"
        );

        let r1 = id(&t, "R1");
        let isakmp = console(&mut t, r1, "show crypto isakmp sa", 100);
        assert!(isakmp.contains("198.51.100.1") && isakmp.contains("QM_IDLE"), "{isakmp}");
        let ipsec = console(&mut t, r1, "show crypto ipsec sa", 100);
        assert!(ipsec.contains("#pkts encaps:") && !ipsec.contains("#pkts encaps: 0,"), "{ipsec}");
        assert!(ipsec.contains("#pkts decaps:") && !ipsec.contains("#pkts decaps: 0,"), "{ipsec}");
        let session = console(&mut t, r1, "show crypto session", 100);
        assert!(session.contains("UP-ACTIVE"), "{session}");

        // Clearing the SAs makes the next ping negotiate again.
        console(&mut t, r1, "clear crypto sa", 100);
        console(&mut t, r1, "clear crypto isakmp", 100);
        let (out, packets) = ping(&mut t, pc1, "192.168.2.10");
        assert!(replied(&out), "{out}");
        assert!(packets.iter().any(|p| p.kind == PacketKind::Isakmp));
    }

    #[test]
    fn ipsec_with_a_wrong_key_never_comes_up() {
        let mut t = ipsec_vpn_lab();
        run_for(&mut t, 3000);
        let r2 = id(&t, "R2");
        for line in ["conf t", "no crypto isakmp key topolio123 address 203.0.113.1", "crypto isakmp key wrongkey address 203.0.113.1", "end"] {
            t.console_input(r2, line);
        }
        let pc1 = id(&t, "PC1");
        let (out, packets) = ping(&mut t, pc1, "192.168.2.10");
        assert!(!replied(&out), "{out}");
        assert!(!packets.iter().any(|p| p.kind == PacketKind::Esp), "no ESP without SAs");
        let r1 = id(&t, "R1");
        let isakmp = console(&mut t, r1, "show crypto isakmp sa", 100);
        assert!(!isakmp.contains("QM_IDLE"), "{isakmp}");
    }

    #[test]
    fn gre_over_ipsec_lab_runs_ospf_inside_esp() {
        let mut t = gre_over_ipsec_lab();
        run_for(&mut t, 50_000);
        let r1 = id(&t, "R1");
        let nbr = console(&mut t, r1, "show ip ospf neighbor", 100);
        assert!(nbr.contains("FULL") && nbr.contains("Tunnel0"), "{nbr}");
        let pc1 = id(&t, "PC1");
        let (out, packets) = ping(&mut t, pc1, "192.168.2.10");
        assert!(replied(&out), "{out}");
        assert!(packets.iter().any(|p| p.kind == PacketKind::Esp));
        let isp = id(&t, "ISP");
        assert!(
            !packets.iter().any(|p| (p.from_device == isp || p.to_device == isp) && p.kind == PacketKind::Gre),
            "clear GRE crossed the ISP"
        );
        let ifc = console(&mut t, r1, "show interfaces Tunnel0", 100);
        assert!(ifc.contains("Tunnel protection via IPSec"), "{ifc}");
    }

    #[test]
    fn zone_firewall_lab_allows_inspected_traffic_and_drops_the_rest() {
        let mut t = zone_firewall_lab();
        run_for(&mut t, 3000);
        let (pc1, out_pc) = (id(&t, "PC1"), id(&t, "OUT-PC"));

        let (out, _) = ping(&mut t, pc1, "203.0.113.10");
        assert!(replied(&out), "inside → outside: {out}");
        let page = browse(&mut t, pc1, "http://203.0.113.10");
        assert_eq!(page.status, Some(200), "{page:?}");

        let (out, packets) = ping(&mut t, out_pc, "192.168.1.10");
        assert!(!replied(&out), "outside → inside: {out}");
        assert!(packets.iter().any(|p| p.kind == PacketKind::Firewall), "a firewall drop event");

        let page = browse(&mut t, out_pc, "http://172.16.1.10");
        assert_eq!(page.status, Some(200), "outside → DMZ web: {page:?}");
        let (out, _) = ping(&mut t, out_pc, "172.16.1.10");
        assert!(!replied(&out), "outside → DMZ ping: {out}");

        let (out, _) = ping(&mut t, out_pc, "203.0.113.1");
        assert!(replied(&out), "outside → router itself: {out}");

        let r1 = id(&t, "R1");
        t.console_input(pc1, "ping -n 50 203.0.113.10");
        run_for(&mut t, 4000);
        let sessions = console(&mut t, r1, "show policy-map type inspect zone-pair sessions", 100);
        assert!(sessions.contains("IN-TO-OUT") && sessions.contains("192.168.1.10"), "{sessions}");

        // pass instead of inspect: requests leave but replies are dropped.
        for line in ["conf t", "policy-map type inspect INSIDE-OUT-POLICY", "class type inspect INSIDE-TRAFFIC", "pass", "end"] {
            t.console_input(r1, line);
        }
        console(&mut t, r1, "clear zone-pair inspect sessions", 100);
        run_for(&mut t, 60_000);
        let (out, _) = ping(&mut t, pc1, "203.0.113.10");
        assert!(!replied(&out), "pass has no state for the reply: {out}");
    }
}
