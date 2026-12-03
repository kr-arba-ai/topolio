//! Practice lab for the firewall appliance: security levels, stateful
//! inspection, object NAT (dynamic PAT and static NAT), access lists and
//! the DHCP server.

use super::routing::{add_router, add_web_server, cable, ep, note};
use super::{add_switch, gi, type_lines};
use crate::device::DeviceKind;
use crate::topology::{CableChoice, Topology};
use crate::DeviceId;

/// A firewall whose canvas label is its hostname, configured with `config`.
pub(super) fn add_firewall(t: &mut Topology, name: &str, x: f64, y: f64, config: &[&str]) -> DeviceId {
    let fw = t.add_device(DeviceKind::Firewall, x, y);
    t.rename_device(fw, name);
    let hostname = format!("hostname {name}");
    let mut lines = vec!["enable", "", "configure terminal", &hostname];
    lines.extend_from_slice(config);
    lines.extend_from_slice(&["end", "write memory"]);
    type_lines(t, fw, &lines);
    fw
}

/// Configuration of the lab's firewall.
pub(super) const FW1_CONFIG: &[&str] = &[
    "interface GigabitEthernet1/1",
    "nameif inside",
    "security-level 100",
    "ip address 192.168.1.1 255.255.255.0",
    "no shutdown",
    "interface GigabitEthernet1/2",
    "nameif outside",
    "security-level 0",
    "ip address 203.0.113.2 255.255.255.0",
    "no shutdown",
    "interface GigabitEthernet1/3",
    "nameif dmz",
    "security-level 50",
    "ip address 172.16.1.1 255.255.255.0",
    "no shutdown",
    "exit",
    "route outside 0.0.0.0 0.0.0.0 203.0.113.1",
    "object network INSIDE-NET",
    "subnet 192.168.1.0 255.255.255.0",
    "nat (inside,outside) dynamic interface",
    "object network DMZ-NET",
    "subnet 172.16.1.0 255.255.255.0",
    "nat (dmz,outside) dynamic interface",
    "object network DMZ-WEB",
    "host 172.16.1.10",
    "nat (dmz,outside) static 203.0.113.10",
    "exit",
    "access-list OUTSIDE-IN extended permit tcp any host 172.16.1.10 eq www",
    "access-group OUTSIDE-IN in interface outside",
    "policy-map global_policy",
    "class inspection_default",
    "inspect icmp",
    "exit",
    "exit",
    "dhcpd address 192.168.1.100-192.168.1.150 inside",
    "dhcpd dns 198.51.100.53",
    "dhcpd enable inside",
];

/// Inside LAN (DHCP from the firewall), DMZ web server published with
/// static NAT, and an "internet" router that knows only public networks.
///
/// ```text
///  PC1, PC2 ── SW-IN ── Gi1/1 FW1 Gi1/2 ── Gi0/0 ISP Gi0/1 ── WEB-OUT
///  inside 100            |  outside 0          203.0.113.0/24   198.51.100.0/24
///  192.168.1.0/24       Gi1/3 dmz 50 ── DMZ-WEB 172.16.1.10 (= 203.0.113.10)
/// ```
pub fn asa_firewall_lab() -> Topology {
    let mut t = Topology::new("방화벽(ASA 스타일) 실습");
    let fw = add_firewall(&mut t, "FW1", 480.0, 144.0, FW1_CONFIG);
    let isp = add_router(
        &mut t,
        "ISP",
        720.0,
        144.0,
        &[
            "interface GigabitEthernet0/0",
            "description to FW1",
            "ip address 203.0.113.1 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "description internet servers",
            "ip address 198.51.100.1 255.255.255.0",
            "no shutdown",
        ],
    );
    cable(&mut t, ep(fw, 1), ep(isp, 0));
    add_web_server(&mut t, "WEB-OUT", 912.0, 144.0, "198.51.100.10", "198.51.100.1", "인터넷 웹 서버", ep(isp, 1));
    let sw = add_switch(&mut t, DeviceKind::Switch, "SW-IN", 264.0, 144.0, &[]);
    cable(&mut t, ep(fw, 0), ep(sw, gi(1)));
    for (i, (name, y)) in [("PC1", 72.0), ("PC2", 216.0)].into_iter().enumerate() {
        let pc = t.add_device(DeviceKind::Pc, 72.0, y);
        t.rename_device(pc, name);
        t.connect(ep(pc, 0), ep(sw, i), CableChoice::Auto).expect("pc cable");
        t.set_pc_dhcp(pc).expect("dhcp");
    }
    add_web_server(&mut t, "DMZ-WEB", 480.0, 312.0, "172.16.1.10", "172.16.1.1", "DMZ 공개 웹 서버", ep(fw, 2));
    note(
        &mut t,
        408.0,
        &[
            "방화벽(ASA 스타일) 실습 - inside(100) / dmz(50) / outside(0)",
            "기본 규칙: 높은 보안 레벨 → 낮은 레벨은 허용, 반대 방향은 차단. 나간 연결의 응답은 상태 테이블(conn)로 자동 허용.",
            "NAT: inside, dmz → outside는 인터페이스 주소로 PAT. DMZ-WEB은 203.0.113.10으로 static NAT, OUTSIDE-IN ACL이 웹(80)만 허용.",
            "",
            "1. PC1, PC2는 FW1의 dhcpd에서 주소를 받아요: PC1 ipconfig → 192.168.1.10x, 게이트웨이 192.168.1.1",
            "2. PC1: ping 198.51.100.10, 웹 http://198.51.100.10 → 성공. FW1: show conn, show xlate (192.168.1.x → 203.0.113.2 PAT)",
            "3. WEB-OUT 쪽에서 보면 출발지는 203.0.113.2. ISP는 사설망 경로가 없어도 응답이 돌아와요 (NAT 덕분)",
            "4. 인터넷 → DMZ: ISP에서 ping 203.0.113.10 → 실패 (ACL에 icmp 없음), WEB-OUT 웹 http://203.0.113.10 → 성공",
            "5. FW1: show access-list → OUTSIDE-IN의 hitcnt 증가. show nat, show nameif, show route, show running-config",
            "6. inspect icmp 실험: policy-map global_policy → class inspection_default → no inspect icmp → PC1 ping 실패 (응답이 막힘)",
            "7. DMZ(50) → inside(100)는 차단: DMZ-WEB에서 ping 192.168.1.1 이외의 inside 주소 → 실패",
            "8. logging enable, logging console informational → 연결이 생길 때마다 %FW-6-302013 Built ... 메시지",
        ],
    );
    t
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::lab::run_for;
    use crate::SimEvent;

    pub(crate) fn id(t: &Topology, name: &str) -> DeviceId {
        t.view().devices.iter().find(|d| d.name == name).unwrap().id
    }

    pub(crate) fn console(t: &mut Topology, dev: DeviceId, line: &str, ms: u64) -> String {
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

    fn ping(t: &mut Topology, from: DeviceId, ip: &str) -> String {
        console(t, from, &format!("ping -n 4 {ip}"), 30_000)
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

    #[test]
    fn firewall_lab_translates_inspects_and_filters() {
        let mut t = asa_firewall_lab();
        run_for(&mut t, 10_000);
        let (fw, pc1, isp) = (id(&t, "FW1"), id(&t, "PC1"), id(&t, "ISP"));
        let ip = console(&mut t, pc1, "ipconfig", 10);
        assert!(ip.contains("192.168.1.10"), "DHCP from the firewall: {ip}");

        let out = ping(&mut t, pc1, "198.51.100.10");
        assert!(replied(&out), "inside → outside with PAT and inspect icmp: {out}");
        let page = browse(&mut t, pc1, "http://198.51.100.10");
        assert_eq!(page.status, Some(200), "{page:?}");
        t.console_input(pc1, "ping -n 30 198.51.100.10");
        run_for(&mut t, 2500);
        let xlate = console(&mut t, fw, "show xlate", 10);
        assert!(xlate.contains("203.0.113.2"), "{xlate}");
        let conn = console(&mut t, fw, "show conn", 10);
        assert!(conn.contains("ICMP") && conn.contains("198.51.100.10"), "{conn}");
        run_for(&mut t, 40_000);

        // Outside → DMZ: only the web server through the static NAT.
        let out = console(&mut t, isp, "ping 203.0.113.10", 40_000);
        assert!(out.contains("Success rate is 0 percent"), "{out}");
        let web_out = id(&t, "WEB-OUT");
        let page = browse(&mut t, web_out, "http://203.0.113.10");
        assert_eq!(page.status, Some(200), "outside → DMZ web via static NAT: {page:?}");
        let acl = console(&mut t, fw, "show access-list", 10);
        assert!(acl.contains("OUTSIDE-IN") && !acl.contains("hitcnt=0)"), "{acl}");

        // Outside cannot reach the inside at all.
        let out = console(&mut t, isp, "ping 192.168.1.1", 40_000);
        assert!(out.contains("Success rate is 0 percent"), "{out}");

        // Without inspect icmp the echo replies are dropped.
        for line in ["conf t", "policy-map global_policy", "class inspection_default", "no inspect icmp", "end"] {
            t.console_input(fw, line);
        }
        console(&mut t, fw, "clear conn", 10);
        let out = ping(&mut t, pc1, "198.51.100.10");
        assert!(!replied(&out), "{out}");
    }

    #[test]
    fn firewall_cli_looks_like_the_appliance() {
        let mut t = asa_firewall_lab();
        run_for(&mut t, 3000);
        let fw = id(&t, "FW1");
        let run = console(&mut t, fw, "show running-config", 10);
        for want in [
            "hostname FW1",
            " nameif inside",
            " security-level 100",
            "object network INSIDE-NET",
            " nat (inside,outside) dynamic interface",
            "access-group OUTSIDE-IN in interface outside",
            "route outside 0.0.0.0 0.0.0.0 203.0.113.1",
            "dhcpd enable inside",
        ] {
            assert!(run.contains(want), "missing {want:?}:\n{run}");
        }
        let prompt = t.console_snapshot(fw).unwrap().prompt;
        assert_eq!(prompt, "FW1#");
        let nameif = console(&mut t, fw, "show nameif", 10);
        assert!(nameif.contains("dmz") && nameif.contains("50"), "{nameif}");
        console(&mut t, fw, "conf t", 10);
        assert_eq!(t.console_snapshot(fw).unwrap().prompt, "FW1(config)#");

        // Save and load keep the configuration.
        let mut loaded: Topology = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        loaded.after_load();
        console(&mut loaded, fw, "enable", 10);
        console(&mut loaded, fw, "", 10);
        let again = console(&mut loaded, fw, "show running-config", 10);
        assert_eq!(run.lines().filter(|l| l.starts_with(' ') || l.contains("nameif")).count(),
                   again.lines().filter(|l| l.starts_with(' ') || l.contains("nameif")).count(), "{again}");
    }
}
