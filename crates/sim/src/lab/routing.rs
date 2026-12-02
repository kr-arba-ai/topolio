//! Practice labs for dynamic routing (RIP, OSPF single and multi area)
//! and NAT/PAT. Each canvas has a note with the steps to try.

use super::{add_pc, add_switch, gi, type_lines};
use crate::device::DeviceKind;
use crate::services::{Services, WebPage};
use crate::topology::{CableChoice, Endpoint, Topology};
use crate::DeviceId;

const MASK: &str = "255.255.255.0";

pub(super) fn ep(device: DeviceId, iface: usize) -> Endpoint {
    Endpoint { device, iface }
}

pub(super) fn cable(t: &mut Topology, a: Endpoint, b: Endpoint) {
    t.connect(a, b, CableChoice::Auto).expect("lab cable");
}

/// A router whose canvas label is its hostname, configured with `config`.
pub(super) fn add_router(t: &mut Topology, name: &str, x: f64, y: f64, config: &[&str]) -> DeviceId {
    let r = t.add_device(DeviceKind::Router, x, y);
    t.rename_device(r, name);
    let hostname = format!("hostname {name}");
    let mut lines = vec!["enable", "configure terminal", &hostname];
    lines.extend_from_slice(config);
    lines.extend_from_slice(&["end", "write memory"]);
    type_lines(t, r, &lines);
    r
}

/// A server with only HTTP on, serving one page.
pub(super) fn add_web_server(t: &mut Topology, name: &str, x: f64, y: f64, ip: &str, gateway: &str, title: &str, to: Endpoint) -> DeviceId {
    let s = t.add_device(DeviceKind::Server, x, y);
    t.rename_device(s, name);
    t.set_host_ip(s, ip.parse().ok(), MASK.parse().ok(), gateway.parse().ok(), None).expect("server address");
    let mut services = Services::new_server();
    services.http.enabled = true;
    services.http.pages = vec![WebPage {
        name: "index.html".into(),
        content: format!(
            "<html>\n<head><title>{title}</title></head>\n<body>\n<h1>{title}</h1>\n\
             <p>{name} ({ip})가 보낸 페이지입니다.</p>\n</body>\n</html>\n"
        ),
    }];
    t.set_services(s, services).expect("services");
    cable(t, ep(s, 0), to);
    s
}

pub(super) fn note(t: &mut Topology, y: f64, lines: &[&str]) {
    let h = 40.0 + 20.0 * lines.len() as f64;
    t.add_note(48.0, y, 912.0, h, &lines.join("\n"));
}

/// RIP version 2 over three routers in a row.
///
/// ```text
///  PC1 ── Gi0/1 R1 Gi0/0 ── Gi0/0 R2 Gi0/1 ── Gi0/0 R3 Gi0/1 ── PC3
///  192.168.1.0/24   10.0.12.0/24      10.0.23.0/24    192.168.3.0/24
/// ```
pub fn rip_lab() -> Topology {
    let mut t = Topology::new("RIP v2 실습");
    let rip = |lan: &'static str| -> Vec<&'static str> {
        vec!["router rip", "version 2", "network 10.0.0.0", lan, "no auto-summary"]
    };
    let mut c1 = vec![
        "interface GigabitEthernet0/0",
        "ip address 10.0.12.1 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "description LAN 192.168.1.0/24",
        "ip address 192.168.1.1 255.255.255.0",
        "no shutdown",
        "exit",
    ];
    c1.extend(rip("network 192.168.1.0"));
    c1.push("passive-interface GigabitEthernet0/1");
    let r1 = add_router(&mut t, "R1", 192.0, 120.0, &c1);
    let c2 = [
        "interface GigabitEthernet0/0",
        "ip address 10.0.12.2 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "ip address 10.0.23.2 255.255.255.0",
        "no shutdown",
        "exit",
        "router rip",
        "version 2",
        "network 10.0.0.0",
        "no auto-summary",
    ];
    let r2 = add_router(&mut t, "R2", 480.0, 120.0, &c2);
    let mut c3 = vec![
        "interface GigabitEthernet0/0",
        "ip address 10.0.23.3 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "description LAN 192.168.3.0/24",
        "ip address 192.168.3.1 255.255.255.0",
        "no shutdown",
        "exit",
    ];
    c3.extend(rip("network 192.168.3.0"));
    c3.push("passive-interface GigabitEthernet0/1");
    let r3 = add_router(&mut t, "R3", 768.0, 120.0, &c3);
    cable(&mut t, ep(r1, 0), ep(r2, 0));
    cable(&mut t, ep(r2, 1), ep(r3, 0));
    add_pc(&mut t, "PC1", 192.0, 312.0, "192.168.1.10", Some("192.168.1.1"), ep(r1, 1));
    add_pc(&mut t, "PC3", 768.0, 312.0, "192.168.3.10", Some("192.168.3.1"), ep(r3, 1));
    note(
        &mut t,
        432.0,
        &[
            "RIP v2 실습 (거리 벡터, 홉 수)",
            "R1 - R2 - R3 일렬. 모두 router rip / version 2 / no auto-summary. LAN 쪽(Gi0/1)은 passive-interface.",
            "",
            "1. 패킷 캡처를 켜고 필터에서 RIP만 남기면 30초마다 224.0.0.9로 가는 Response가 보여요.",
            "2. R1 CLI: show ip route → R 192.168.3.0/24 [120/2] via 10.0.12.2 (2홉), R 10.0.23.0/24 [120/1]",
            "3. show ip protocols, show ip rip database 로 타이머·네트워크·정보 출처 확인",
            "4. PC1에서 ping 192.168.3.10 → 성공, tracert 192.168.3.10 → 10.0.12.2 → 10.0.23.3 → PC3",
            "5. 장애: R2 conf t → interface g0/1 → shutdown → R1의 R 192.168.3.0이 바로 사라져요",
            "   (트리거 업데이트로 metric 16 전파). no shutdown 하면 다시 배워요.",
            "6. 실험: R3 router rip → auto-summary → R1에 R 192.168.3.0/24 대신 클래스풀 요약이 보이는지 비교",
            "7. 실험: R2에서 version 1 → R1/R3(v2)와 버전이 달라 경로를 못 배워요. version 2로 복구",
        ],
    );
    t
}

/// OSPF in one area: three routers in a triangle.
///
/// ```text
///            R1 (1.1.1.1) ── PC1 192.168.1.0/24
///     Gi0/0 /        \ Gi0/1
///  10.0.12.0/24     10.0.13.0/24
///   Gi0/0 /            \ Gi0/1
///   R2 (2.2.2.2) ─────── R3 (3.3.3.3) ── PC3 192.168.3.0/24
///         Gi0/1 10.0.23.0/24 Gi0/0
/// ```
pub fn ospf_lab() -> Topology {
    let mut t = Topology::new("OSPF 단일 area 실습");
    let ospf = |rid: &'static str| -> Vec<&'static str> {
        vec![
            "router ospf 1",
            rid,
            "network 10.0.0.0 0.255.255.255 area 0",
            "network 192.168.0.0 0.0.255.255 area 0",
            "passive-interface GigabitEthernet0/2",
        ]
    };
    let mut c1 = vec![
        "interface GigabitEthernet0/0",
        "ip address 10.0.12.1 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "ip address 10.0.13.1 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/2",
        "description LAN 192.168.1.0/24",
        "ip address 192.168.1.1 255.255.255.0",
        "no shutdown",
        "exit",
    ];
    c1.extend(ospf("router-id 1.1.1.1"));
    let r1 = add_router(&mut t, "R1", 480.0, 96.0, &c1);
    let mut c2 = vec![
        "interface GigabitEthernet0/0",
        "ip address 10.0.12.2 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "ip address 10.0.23.2 255.255.255.0",
        "no shutdown",
        "exit",
    ];
    c2.extend(ospf("router-id 2.2.2.2"));
    let r2 = add_router(&mut t, "R2", 264.0, 288.0, &c2);
    let mut c3 = vec![
        "interface GigabitEthernet0/0",
        "ip address 10.0.23.3 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "ip address 10.0.13.3 255.255.255.0",
        "no shutdown",
        "interface GigabitEthernet0/2",
        "description LAN 192.168.3.0/24",
        "ip address 192.168.3.1 255.255.255.0",
        "no shutdown",
        "exit",
    ];
    c3.extend(ospf("router-id 3.3.3.3"));
    let r3 = add_router(&mut t, "R3", 696.0, 288.0, &c3);
    cable(&mut t, ep(r1, 0), ep(r2, 0));
    cable(&mut t, ep(r1, 1), ep(r3, 1));
    cable(&mut t, ep(r2, 1), ep(r3, 0));
    add_pc(&mut t, "PC1", 744.0, 96.0, "192.168.1.10", Some("192.168.1.1"), ep(r1, 2));
    add_pc(&mut t, "PC3", 864.0, 288.0, "192.168.3.10", Some("192.168.3.1"), ep(r3, 2));
    note(
        &mut t,
        408.0,
        &[
            "OSPF 단일 area 실습 (링크 상태, 비용)",
            "R1/R2/R3 삼각형, 모두 area 0. router-id 1.1.1.1 / 2.2.2.2 / 3.3.3.3, LAN(Gi0/2)은 passive-interface.",
            "",
            "1. 캡처 필터를 OSPF로: Hello(10초), DB Description → LS Request → LS Update → LS Ack 순서를 볼 수 있어요.",
            "2. R1: show ip ospf neighbor → 2.2.2.2, 3.3.3.3 모두 FULL (링크마다 DR/BDR)",
            "3. R1: show ip route → O 192.168.3.0/24 [110/2] via 10.0.13.3 (직접 링크, 비용 1+1)",
            "4. show ip ospf database (Router LSA 3개), show ip ospf interface brief, show ip protocols",
            "5. 비용 바꾸기: R1 conf t → interface g0/1 → ip ospf cost 100",
            "   → O 192.168.3.0/24 [110/3] via 10.0.12.2 (R2를 돌아가는 길이 더 싸요)",
            "6. 장애: R1 interface g0/0 → shutdown → 이웃 2.2.2.2 DOWN 메시지, 경로가 g0/1(비용 101)로 바뀜",
            "7. PC1에서 tracert 192.168.3.10 으로 경로 변화를 확인해 보세요.",
        ],
    );
    t
}

/// OSPF with three areas: two ABRs join areas 1 and 2 to the backbone,
/// which is a LAN shared with a layer 3 switch (DR/BDR election).
///
/// ```text
///  area 1                     area 0 (SW0, 10.0.0.0/24)                area 2
///  PC1─R1 ──10.1.12.0/24── R2 (ABR) ─┐                ┌─ R3 (ABR) ──10.2.34.0/24── R4─PC4
///  192.168.1.0/24                    SW0 ── L3SW (DR) ─┘                        192.168.4.0/24
///                                          └ PC10 VLAN 10, 192.168.10.0/24
/// ```
pub fn ospf_multiarea_lab() -> Topology {
    let mut t = Topology::new("OSPF 다중 area 실습");
    let r1 = add_router(
        &mut t,
        "R1",
        96.0,
        96.0,
        &[
            "interface GigabitEthernet0/0",
            "ip address 10.1.12.1 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "description LAN area 1",
            "ip address 192.168.1.1 255.255.255.0",
            "no shutdown",
            "exit",
            "router ospf 1",
            "router-id 1.1.1.1",
            "network 10.1.12.0 0.0.0.255 area 1",
            "network 192.168.1.0 0.0.0.255 area 1",
            "passive-interface GigabitEthernet0/1",
        ],
    );
    let r2 = add_router(
        &mut t,
        "R2",
        336.0,
        96.0,
        &[
            "interface GigabitEthernet0/0",
            "ip address 10.1.12.2 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "ip address 10.0.0.2 255.255.255.0",
            "no shutdown",
            "exit",
            "router ospf 1",
            "router-id 2.2.2.2",
            "network 10.1.12.0 0.0.0.255 area 1",
            "network 10.0.0.0 0.0.0.255 area 0",
        ],
    );
    let r3 = add_router(
        &mut t,
        "R3",
        624.0,
        96.0,
        &[
            "interface GigabitEthernet0/0",
            "ip address 10.2.34.3 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "ip address 10.0.0.3 255.255.255.0",
            "no shutdown",
            "exit",
            "router ospf 1",
            "router-id 3.3.3.3",
            "network 10.0.0.0 0.0.0.255 area 0",
            "network 10.2.34.0 0.0.0.255 area 2",
        ],
    );
    let r4 = add_router(
        &mut t,
        "R4",
        864.0,
        96.0,
        &[
            "interface GigabitEthernet0/0",
            "ip address 10.2.34.4 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "description LAN area 2",
            "ip address 192.168.4.1 255.255.255.0",
            "no shutdown",
            "exit",
            "router ospf 1",
            "router-id 4.4.4.4",
            "network 10.2.34.0 0.0.0.255 area 2",
            "network 192.168.4.0 0.0.0.255 area 2",
            "passive-interface GigabitEthernet0/1",
        ],
    );
    let sw0 = add_switch(&mut t, DeviceKind::Switch, "SW0", 480.0, 216.0, &[]);
    let l3 = add_switch(
        &mut t,
        DeviceKind::L3Switch,
        "L3SW",
        480.0,
        336.0,
        &[
            "ip routing",
            "vlan 10",
            "name USERS",
            "interface FastEthernet0/1",
            "switchport mode access",
            "switchport access vlan 10",
            "interface vlan 1",
            "description backbone area 0",
            "ip address 10.0.0.10 255.255.255.0",
            "no shutdown",
            "interface vlan 10",
            "description USERS gateway",
            "ip address 192.168.10.1 255.255.255.0",
            "exit",
            "router ospf 1",
            "router-id 10.10.10.10",
            "network 10.0.0.0 0.0.0.255 area 0",
            "network 192.168.10.0 0.0.0.255 area 0",
            "passive-interface vlan10",
        ],
    );
    cable(&mut t, ep(r1, 0), ep(r2, 0));
    cable(&mut t, ep(r2, 1), ep(sw0, 0));
    cable(&mut t, ep(r3, 1), ep(sw0, 1));
    cable(&mut t, ep(l3, gi(1)), ep(sw0, gi(1)));
    cable(&mut t, ep(r3, 0), ep(r4, 0));
    add_pc(&mut t, "PC1", 96.0, 288.0, "192.168.1.10", Some("192.168.1.1"), ep(r1, 1));
    add_pc(&mut t, "PC4", 864.0, 288.0, "192.168.4.10", Some("192.168.4.1"), ep(r4, 1));
    add_pc(&mut t, "PC10", 720.0, 336.0, "192.168.10.10", Some("192.168.10.1"), ep(l3, 0));
    note(
        &mut t,
        456.0,
        &[
            "OSPF 다중 area 실습 (ABR, Type 3 Summary LSA, O IA)",
            "area 1: R1-R2 · area 0 (백본): R2, R3, L3SW가 SW0에 함께 연결된 LAN · area 2: R3-R4",
            "R2, R3은 두 area에 걸친 ABR. 백본 LAN에서는 DR/BDR 선출 (router-id가 큰 L3SW가 DR, R3이 BDR).",
            "",
            "1. R2: show ip ospf → \"It is an area border router\", Area BACKBONE(0)과 Area 1",
            "2. R1: show ip route → O IA 10.0.0.0/24, O IA 192.168.4.0/24, O IA 192.168.10.0/24 (다른 area 경로)",
            "   R2: show ip route → O 192.168.1.0/24 (같은 area) / O IA 192.168.4.0/24",
            "3. R1: show ip ospf database → Router Link States (Area 1) + Summary Net Link States (Area 1)",
            "4. R2: show ip ospf neighbor → 1.1.1.1 FULL, 3.3.3.3 FULL/BDR, 10.10.10.10 FULL/DR",
            "5. PC1에서 ping 192.168.4.10, tracert 192.168.4.10 → area 1 → 0 → 2를 거쳐 가요",
            "6. 실험: R2 g0/1에 ip ospf priority 255 → R2가 백본 LAN의 DR이 돼요 (show ip ospf interface brief)",
            "7. 실험: R4 router ospf 1 → network 10.2.34.0 0.0.0.255 area 0 으로 바꾸면 area가 맞지 않아 이웃이 끊겨요",
        ],
    );
    t
}

/// The shared part of the NAT labs: an inside LAN, the edge router R1, an
/// ISP router and an outside LAN with a web server.
///
/// ```text
///  inside 192.168.1.0/24                         outside
///  PCs ── SW1 ── Gi0/0 R1 Gi0/1 ── 203.0.113.0/24 ── Gi0/0 ISP Gi0/1 ── SW2 ── WEB 198.51.100.10
///                   (inside)  (outside) .1            .2      198.51.100.1    OUT-PC .20
/// ```
/// ISP has no route to 192.168.1.0/24: inside hosts only get answers
/// through NAT.
fn nat_base(t: &mut Topology, name: &str, r1_extra: &[&str]) -> (DeviceId, DeviceId) {
    *t = Topology::new(name);
    let mut c1 = vec![
        "interface GigabitEthernet0/0",
        "description inside LAN",
        "ip address 192.168.1.1 255.255.255.0",
        "ip nat inside",
        "no shutdown",
        "interface GigabitEthernet0/1",
        "description to ISP",
        "ip address 203.0.113.1 255.255.255.0",
        "ip nat outside",
        "no shutdown",
        "exit",
        "ip route 0.0.0.0 0.0.0.0 203.0.113.2",
        "access-list 1 permit 192.168.1.0 0.0.0.255",
    ];
    c1.extend_from_slice(r1_extra);
    let r1 = add_router(t, "R1", 384.0, 96.0, &c1);
    let isp = add_router(
        t,
        "ISP",
        648.0,
        96.0,
        &[
            "interface GigabitEthernet0/0",
            "ip address 203.0.113.2 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "ip address 198.51.100.1 255.255.255.0",
            "no shutdown",
        ],
    );
    cable(t, ep(r1, 1), ep(isp, 0));
    let sw1 = add_switch(t, DeviceKind::Switch, "SW1", 168.0, 96.0, &[]);
    cable(t, ep(r1, 0), ep(sw1, gi(1)));
    let sw2 = add_switch(t, DeviceKind::Switch, "SW2", 864.0, 96.0, &[]);
    cable(t, ep(isp, 1), ep(sw2, gi(1)));
    add_web_server(t, "WEB", 792.0, 264.0, "198.51.100.10", "198.51.100.1", "인터넷 웹 서버", ep(sw2, 0));
    add_pc(t, "OUT-PC", 936.0, 264.0, "198.51.100.20", Some("198.51.100.1"), ep(sw2, 1));
    (r1, sw1)
}

/// PAT (overload on the outside interface) plus a static NAT for an
/// inside web server.
pub fn nat_pat_lab() -> Topology {
    let mut t = Topology::new("");
    let (_, sw1) = nat_base(
        &mut t,
        "NAT 실습 1 - Static NAT와 PAT",
        &[
            "ip nat inside source list 1 interface GigabitEthernet0/1 overload",
            "ip nat inside source static 192.168.1.100 203.0.113.100",
        ],
    );
    add_pc(&mut t, "PC1", 48.0, 264.0, "192.168.1.10", Some("192.168.1.1"), ep(sw1, 0));
    add_pc(&mut t, "PC2", 168.0, 264.0, "192.168.1.11", Some("192.168.1.1"), ep(sw1, 1));
    add_web_server(&mut t, "SRV-IN", 288.0, 264.0, "192.168.1.100", "192.168.1.1", "사내 웹 서버", ep(sw1, 2));
    note(
        &mut t,
        384.0,
        &[
            "NAT 실습 1 - Static NAT와 PAT (overload)",
            "안쪽 192.168.1.0/24 (R1 Gi0/0 = ip nat inside) · 바깥 203.0.113.0/24, 198.51.100.0/24 (R1 Gi0/1 = ip nat outside)",
            "ISP는 192.168.1.0/24 경로를 몰라요. 사설 주소는 NAT를 거쳐야만 인터넷과 통신할 수 있어요.",
            "",
            "1. PC1에서 ping 198.51.100.10 → 성공. R1: show ip nat translations",
            "   → icmp 203.0.113.1:1  192.168.1.10:1 ... (PAT: 바깥 인터페이스 주소 하나를 포트로 나눠 써요)",
            "2. PC2에서도 ping → 같은 203.0.113.1에 다른 포트(ID)로 변환. 캡처에서 R1 앞뒤의 출발지 주소를 비교해 보세요.",
            "3. PC1 웹 브라우저 → http://198.51.100.10 → tcp 변환 항목이 생겨요",
            "4. Static NAT: OUT-PC 웹 브라우저 → http://203.0.113.100 → 안쪽 SRV-IN(192.168.1.100)의 페이지가 열려요",
            "5. show ip nat statistics, show access-lists, show running-config 로 설정 확인. clear ip nat translation * 로 비우기",
            "6. 실험: R1 interface g0/0 → no ip nat inside → PC1 ping 실패 (ISP가 192.168.1.10으로 답할 길이 없음)",
        ],
    );
    t
}

/// Dynamic NAT from a pool of two addresses: the third host waits.
pub fn nat_pool_lab() -> Topology {
    let mut t = Topology::new("");
    let (_, sw1) = nat_base(
        &mut t,
        "NAT 실습 2 - Dynamic NAT (pool)",
        &["ip nat pool PUBLIC 203.0.113.10 203.0.113.11 netmask 255.255.255.0", "ip nat inside source list 1 pool PUBLIC"],
    );
    add_pc(&mut t, "PC1", 48.0, 264.0, "192.168.1.10", Some("192.168.1.1"), ep(sw1, 0));
    add_pc(&mut t, "PC2", 168.0, 264.0, "192.168.1.11", Some("192.168.1.1"), ep(sw1, 1));
    add_pc(&mut t, "PC3", 288.0, 264.0, "192.168.1.12", Some("192.168.1.1"), ep(sw1, 2));
    note(
        &mut t,
        384.0,
        &[
            "NAT 실습 2 - Dynamic NAT (주소 풀)",
            "R1: ip nat pool PUBLIC 203.0.113.10 203.0.113.11 + ip nat inside source list 1 pool PUBLIC (overload 없음)",
            "안쪽 호스트 하나가 풀 주소 하나를 차지해요. 풀에는 주소가 2개뿐이에요.",
            "",
            "1. PC1, PC2에서 차례로 ping 198.51.100.10 → 둘 다 성공",
            "2. R1: show ip nat translations → --- 203.0.113.10 192.168.1.10 / --- 203.0.113.11 192.168.1.11",
            "3. PC3에서 ping 198.51.100.10 → 실패 (풀이 바닥남). show ip nat statistics의 Misses가 늘어요",
            "4. R1: clear ip nat translation * 후 PC3에서 다시 ping → 이번엔 PC3이 주소를 받아요",
            "5. PAT로 바꾸기: conf t → ip nat inside source list 1 pool PUBLIC overload → 세 PC 모두 성공",
            "6. ISP가 풀 주소로 답을 보낼 때 R1이 ARP에 대신 응답해요 (캡처에서 ARP 203.0.113.10 확인)",
        ],
    );
    t
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// Checks the `show ip route` line that contains `text` has route code `code`.
    fn assert_route(table: &str, code: &str, text: &str) {
        let line = table.lines().find(|l| l.contains(text)).unwrap_or_else(|| panic!("no route {text}:\n{table}"));
        let rest = line.strip_prefix(code).unwrap_or_else(|| panic!("not {code}: {line}"));
        assert!(rest.starts_with(' ') && rest.trim_start().starts_with(|c: char| c.is_ascii_digit()), "not {code}: {line}");
    }

    /// Pings 6 times: the first echoes are lost while each router on the
    /// way resolves ARP, as on real gear. True if any reply came back.
    fn reachable(t: &mut Topology, pc: DeviceId, ip: &str) -> bool {
        let out = console(t, pc, &format!("ping -n 6 {ip}"), 60_000);
        !out.contains("Received = 0")
    }

    #[test]
    fn every_routing_lab_survives_save_and_load() {
        for build in [rip_lab, ospf_lab, ospf_multiarea_lab, nat_pat_lab, nat_pool_lab] {
            let mut t = build();
            run_for(&mut t, 3000);
            let json = serde_json::to_string(&t).unwrap();
            let loaded: Topology = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{}: {e}", t.name));
            assert_eq!(loaded.view().devices.len(), t.view().devices.len());
        }
    }

    #[test]
    fn nat_config_is_kept_after_reload() {
        let mut t = nat_pat_lab();
        run_for(&mut t, 3000);
        let mut t: Topology = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        t.after_load();
        run_for(&mut t, 3000);
        let pc1 = id(&t, "PC1");
        assert!(reachable(&mut t, pc1, "198.51.100.10"));
        let r1 = id(&t, "R1");
        let acl = console(&mut t, r1, "show access-lists", 100);
        assert!(acl.contains("permit 192.168.1.0 0.0.0.255"), "{acl}");
    }

    #[test]
    fn rip_lab_learns_routes_pings_and_withdraws_on_failure() {
        let mut t = rip_lab();
        run_for(&mut t, 5000);
        let r1 = id(&t, "R1");
        let route = console(&mut t, r1, "show ip route", 100);
        assert_route(&route, "R", "192.168.3.0/24 [120/2] via 10.0.12.2");
        assert_route(&route, "R", "10.0.23.0/24 [120/1] via 10.0.12.2");
        let pc1 = id(&t, "PC1");
        assert!(reachable(&mut t, pc1, "192.168.3.10"));
        let db = console(&mut t, r1, "show ip rip database", 100);
        assert!(db.contains("[2] via 10.0.12.2"), "{db}");
        let protocols = console(&mut t, r1, "show ip protocols", 100);
        assert!(protocols.contains("Routing Protocol is \"rip\""), "{protocols}");

        let r2 = id(&t, "R2");
        for line in ["configure terminal", "interface g0/1", "shutdown", "end"] {
            t.console_input(r2, line);
        }
        run_for(&mut t, 2000);
        let route = console(&mut t, r1, "show ip route", 100);
        assert!(!route.contains("192.168.3.0/24 [120"), "{route}");
        for line in ["configure terminal", "interface g0/1", "no shutdown", "end"] {
            t.console_input(r2, line);
        }
        run_for(&mut t, 3000);
        let route = console(&mut t, r1, "show ip route", 100);
        assert!(route.contains("192.168.3.0/24 [120/2]"), "{route}");
        // Saved and loaded again, the config still runs RIP.
        let json = serde_json::to_string(&t).unwrap();
        let mut t2: Topology = serde_json::from_str(&json).unwrap();
        t2.after_load();
        run_for(&mut t2, 5000);
        let route = console(&mut t2, r1, "show ip route", 100);
        assert!(route.contains("192.168.3.0/24 [120/2]"), "{route}");
    }

    #[test]
    fn ospf_lab_forms_adjacencies_follows_costs_and_fails_over() {
        let mut t = ospf_lab();
        run_for(&mut t, 5000);
        let r1 = id(&t, "R1");
        let nbr = console(&mut t, r1, "show ip ospf neighbor", 100);
        assert!(nbr.contains("2.2.2.2") && nbr.contains("3.3.3.3"), "{nbr}");
        assert_eq!(nbr.matches("FULL/").count(), 2, "{nbr}");
        let route = console(&mut t, r1, "show ip route", 100);
        assert_route(&route, "O", "192.168.3.0/24 [110/2] via 10.0.13.3");
        assert_route(&route, "O", "10.0.23.0/24 [110/2]");
        let pc1 = id(&t, "PC1");
        assert!(reachable(&mut t, pc1, "192.168.3.10"));

        for line in ["configure terminal", "interface g0/1", "ip ospf cost 100", "end"] {
            t.console_input(r1, line);
        }
        run_for(&mut t, 2000);
        let route = console(&mut t, r1, "show ip route", 100);
        assert!(route.contains("192.168.3.0/24 [110/3] via 10.0.12.2"), "{route}");

        for line in ["configure terminal", "interface g0/0", "shutdown", "end"] {
            t.console_input(r1, line);
        }
        run_for(&mut t, 2000);
        let route = console(&mut t, r1, "show ip route", 100);
        assert!(route.contains("192.168.3.0/24 [110/101] via 10.0.13.3"), "{route}");
        let db = console(&mut t, r1, "show ip ospf database", 100);
        assert!(db.contains("Router Link States (Area 0)"), "{db}");
        let cfg = console(&mut t, r1, "show running-config", 100);
        assert!(cfg.contains("router ospf 1\n router-id 1.1.1.1"), "{cfg}");
        assert!(cfg.contains(" ip ospf cost 100"), "{cfg}");
    }

    #[test]
    fn multiarea_lab_has_inter_area_routes_dr_election_and_end_to_end_reachability() {
        let mut t = ospf_multiarea_lab();
        run_for(&mut t, 8000);
        let r1 = id(&t, "R1");
        let route = console(&mut t, r1, "show ip route", 100);
        assert!(route.contains("O IA"), "{route}");
        assert!(route.contains("192.168.4.0/24 [110/"), "{route}");
        assert!(route.contains("192.168.10.0/24 [110/"), "{route}");
        let r2 = id(&t, "R2");
        let route2 = console(&mut t, r2, "show ip route", 100);
        assert_route(&route2, "O", "192.168.1.0/24 [110/2]");
        assert_route(&route2, "O IA", "192.168.4.0/24");
        let ospf = console(&mut t, r2, "show ip ospf", 100);
        assert!(ospf.contains("It is an area border router"), "{ospf}");
        let nbr = console(&mut t, r2, "show ip ospf neighbor", 100);
        assert!(nbr.contains("FULL/DR"), "{nbr}");
        assert!(nbr.contains("FULL/BDR"), "{nbr}");
        let db = console(&mut t, r1, "show ip ospf database", 100);
        assert!(db.contains("Summary Net Link States (Area 1)"), "{db}");

        let pc1 = id(&t, "PC1");
        assert!(reachable(&mut t, pc1, "192.168.4.10"));
        assert!(reachable(&mut t, pc1, "192.168.10.10"));
        let l3 = id(&t, "L3SW");
        let route = console(&mut t, l3, "show ip route", 100);
        assert_route(&route, "O IA", "192.168.1.0/24");

        // Area mismatch: R4 moves its link to area 0 and loses R3.
        let r4 = id(&t, "R4");
        for line in ["configure terminal", "router ospf 1", "no network 10.2.34.0 0.0.0.255 area 2", "network 10.2.34.0 0.0.0.255 area 0", "end"] {
            t.console_input(r4, line);
        }
        run_for(&mut t, 45_000);
        let nbr = console(&mut t, r4, "show ip ospf neighbor", 100);
        assert!(!nbr.contains("3.3.3.3"), "{nbr}");
    }

    #[test]
    fn nat_pat_lab_translates_flows_and_static_server() {
        let mut t = nat_pat_lab();
        run_for(&mut t, 3000);
        let pc1 = id(&t, "PC1");
        let pc2 = id(&t, "PC2");
        assert!(reachable(&mut t, pc1, "198.51.100.10"));
        assert!(reachable(&mut t, pc2, "198.51.100.10"));
        let r1 = id(&t, "R1");
        let nat = console(&mut t, r1, "show ip nat translations", 100);
        assert!(nat.contains("icmp 203.0.113.1:"), "{nat}");
        // PC1's flow kept id 1, so PC2's got the next free port.
        assert!(nat.contains("icmp 203.0.113.1:1024      192.168.1.11:1"), "{nat}");
        assert!(nat.contains("192.168.1.11:"), "{nat}");
        assert!(nat.contains("203.0.113.100") && nat.contains("192.168.1.100"), "{nat}");
        // Static NAT lets outside hosts reach the inside server.
        let out = id(&t, "OUT-PC");
        assert!(reachable(&mut t, out, "203.0.113.100"));
        // Without NAT the replies have no way back.
        for line in ["configure terminal", "interface g0/0", "no ip nat inside", "end"] {
            t.console_input(r1, line);
        }
        run_for(&mut t, 500);
        assert!(!reachable(&mut t, pc1, "198.51.100.10"));
    }

    #[test]
    fn nat_pool_lab_runs_out_of_addresses_then_overload_fixes_it() {
        let mut t = nat_pool_lab();
        run_for(&mut t, 3000);
        let (pc1, pc2, pc3) = (id(&t, "PC1"), id(&t, "PC2"), id(&t, "PC3"));
        assert!(reachable(&mut t, pc1, "198.51.100.10"));
        assert!(reachable(&mut t, pc2, "198.51.100.10"));
        assert!(!reachable(&mut t, pc3, "198.51.100.10"));
        let r1 = id(&t, "R1");
        let nat = console(&mut t, r1, "show ip nat translations", 100);
        assert!(nat.contains("---  203.0.113.10          192.168.1.10"), "{nat}");
        for line in ["configure terminal", "ip nat inside source list 1 pool PUBLIC overload", "end"] {
            t.console_input(r1, line);
        }
        assert!(reachable(&mut t, pc3, "198.51.100.10"));
    }
}
