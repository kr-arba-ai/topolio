//! Practice labs for access lists (ACL) and port security. Each canvas has
//! a note with the steps to try. The labs start without any ACL and with
//! port security only on the switch ports described in the note, so the
//! student types the commands.

use super::routing::{add_router, add_web_server, cable, ep, note};
use super::{add_pc, add_switch, gi};
use crate::device::DeviceKind;
use crate::topology::Topology;

/// Numbered standard and extended ACLs on one router.
///
/// ```text
///  PC-Admin ── Gi0/0 ┐
///  10.0.1.10         │
///                  R1 ── Gi0/1 ── WEB-Server 10.0.2.100
///  PC-Guest  ── Gi0/2 ┘
///  10.0.3.10
/// ```
pub fn acl_numbered_lab() -> Topology {
    let mut t = Topology::new("ACL 번호 실습 (표준·확장)");
    let r1 = add_router(
        &mut t,
        "R1",
        480.0,
        216.0,
        &[
            "interface GigabitEthernet0/0",
            "description Admin LAN",
            "ip address 10.0.1.1 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "description Server LAN",
            "ip address 10.0.2.1 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/2",
            "description Guest LAN",
            "ip address 10.0.3.1 255.255.255.0",
            "no shutdown",
        ],
    );
    add_pc(&mut t, "PC-Admin", 192.0, 120.0, "10.0.1.10", Some("10.0.1.1"), ep(r1, 0));
    add_web_server(&mut t, "WEB-Server", 768.0, 216.0, "10.0.2.100", "10.0.2.1", "ACL 실습 웹 서버", ep(r1, 1));
    add_pc(&mut t, "PC-Guest", 192.0, 312.0, "10.0.3.10", Some("10.0.3.1"), ep(r1, 2));
    note(
        &mut t,
        408.0,
        &[
            "ACL 실습 (번호 ACL: 표준 1-99, 확장 100-199)",
            "R1이 세 LAN을 라우팅해요. 처음엔 ACL이 없어서 PC-Admin, PC-Guest 모두 WEB-Server(10.0.2.100)에 ping과 웹이 돼요.",
            "",
            "1. 확인: PC-Guest 명령 프롬프트에서 ping 10.0.2.100 → 성공. 웹 브라우저로 http://10.0.2.100 도 열려요.",
            "2. 표준 ACL (출발지만 봄, 목적지에 가까운 곳에 적용): R1 conf t",
            "   access-list 10 deny 10.0.3.0 0.0.0.255",
            "   access-list 10 permit any",
            "   interface g0/1  →  ip access-group 10 out",
            "   → PC-Guest ping 10.0.2.100 은 실패(Destination host unreachable), PC-Admin 은 성공",
            "3. R1: show access-lists → 줄마다 (N matches) 카운터. show running-config 에서 ip access-group 확인",
            "4. 패킷 캡처를 켜고 PC-Guest가 ping을 하면 R1에서 빨간 DROP 이벤트가 보여요 (상세에 어느 ACL 몇 번 줄인지)",
            "5. 정리: interface g0/1 → no ip access-group 10 out → 다시 ping 성공",
            "6. 확장 ACL (프로토콜·포트까지 봄, 출발지에 가까운 곳에 적용): R1 conf t",
            "   access-list 101 permit tcp 10.0.3.0 0.0.0.255 host 10.0.2.100 eq www",
            "   access-list 101 deny ip 10.0.3.0 0.0.0.255 any",
            "   access-list 101 permit ip any any",
            "   interface g0/2  →  ip access-group 101 in",
            "   → PC-Guest: 웹 브라우저는 열리지만 ping 10.0.2.100 은 막혀요. PC-Admin 은 둘 다 돼요.",
            "7. 암묵적 deny: access-list 20 permit 10.0.1.0 0.0.0.255 만 만들어 g0/1 out 에 적용 → 목록에 없는 PC-Guest는 모두 차단",
            "8. 줄 순서 실험: access-list 101 맨 앞에 deny가 오면 뒤의 permit이 소용없어요. no access-list 101 로 지우고 순서를 바꿔 다시 입력",
            "9. clear access-list counters 로 카운터 초기화. 라우터가 직접 보내는 ping(R1 → 서버)은 out ACL이 막지 않아요.",
        ],
    );
    t
}

/// Named extended ACL on a layer 3 switch's SVI.
///
/// ```text
///   PC-Staff  Fa0/1 (VLAN 10)  192.168.10.11 ┐
///   PC-Guest  Fa0/2 (VLAN 20)  192.168.20.11 ├── L3SW1 (SVIs .1, ip routing)
///   DB-Server Fa0/3 (VLAN 30)  192.168.30.100┘
/// ```
pub fn acl_named_lab() -> Topology {
    let mut t = Topology::new("ACL 이름 실습 (L3 스위치)");
    let sw = add_switch(
        &mut t,
        DeviceKind::L3Switch,
        "L3SW1",
        480.0,
        216.0,
        &[
            "ip routing",
            "vlan 10",
            "name STAFF",
            "vlan 20",
            "name GUEST",
            "vlan 30",
            "name SERVER",
            "interface FastEthernet0/1",
            "switchport mode access",
            "switchport access vlan 10",
            "interface FastEthernet0/2",
            "switchport mode access",
            "switchport access vlan 20",
            "interface FastEthernet0/3",
            "switchport mode access",
            "switchport access vlan 30",
            "interface vlan 10",
            "ip address 192.168.10.1 255.255.255.0",
            "interface vlan 20",
            "ip address 192.168.20.1 255.255.255.0",
            "interface vlan 30",
            "ip address 192.168.30.1 255.255.255.0",
        ],
    );
    add_pc(&mut t, "PC-Staff", 192.0, 120.0, "192.168.10.11", Some("192.168.10.1"), ep(sw, 0));
    add_pc(&mut t, "PC-Guest", 192.0, 312.0, "192.168.20.11", Some("192.168.20.1"), ep(sw, 1));
    let server = add_web_server(&mut t, "DB-Server", 768.0, 216.0, "192.168.30.100", "192.168.30.1", "내부 서버 (STAFF 전용)", ep(sw, 2));
    // The helper uses a /24 mask on the server's own network: nothing more to set.
    let _ = (server, cable as fn(&mut Topology, _, _));
    note(
        &mut t,
        408.0,
        &[
            "이름 ACL 실습 (L3 스위치 SVI에 ip access-group)",
            "L3SW1이 VLAN 10(STAFF), 20(GUEST), 30(SERVER)를 라우팅해요. 처음엔 ACL이 없어 모두 서로 통신돼요.",
            "",
            "1. 확인: PC-Guest에서 ping 192.168.30.100 → 성공, 웹 http://192.168.30.100 도 열려요.",
            "2. L3SW1 conf t",
            "   ip access-list extended GUEST-IN",
            "    permit tcp 192.168.20.0 0.0.0.255 host 192.168.30.100 eq www",
            "    deny ip 192.168.20.0 0.0.0.255 192.168.30.0 0.0.0.255",
            "    permit ip any any",
            "   exit",
            "   interface vlan 20  →  ip access-group GUEST-IN in",
            "3. PC-Guest: 웹은 열리고 ping 192.168.30.100 은 실패. PC-Staff(VLAN 10)는 ping·웹 모두 성공 (ACL은 VLAN 20 SVI에만)",
            "4. show access-lists GUEST-IN → 줄 번호(10, 20, 30)와 (N matches). 패킷 캡처에는 DROP 이벤트가 보여요.",
            "5. 줄 끼워넣기: ip access-list extended GUEST-IN → 15 permit icmp 192.168.20.0 0.0.0.255 host 192.168.30.100 echo",
            "   → ping이 다시 성공 (15번이 deny 20번보다 먼저 평가). show access-lists 로 순서 확인",
            "6. 줄 지우기: no 15 → 다시 ping 실패. no ip access-list extended GUEST-IN 로 리스트 통째 삭제",
            "7. 같은 ACL을 interface vlan 30 → ip access-group <이름> out 으로 걸면 서버 쪽 출구에서도 막을 수 있어요.",
            "8. 표준 이름 ACL: ip access-list standard STAFF-ONLY → permit 192.168.10.0 0.0.0.255 (나머지는 암묵적 deny)",
            "9. 저장·복원: 워크스페이스를 닫았다 열어도 ACL과 access-group이 그대로 남아요 (show running-config).",
        ],
    );
    t
}

/// Port security: sticky + shutdown, a static address, and a switch with
/// two hosts behind one secured port.
///
/// ```text
///  PC-A  ── Fa0/1  sticky, max 1, violation shutdown
///  PC-B  ── Fa0/2  static MAC of PC-B, violation protect
///  SW2 ──── Fa0/3  max 1, violation restrict  (PC-C and PC-D behind SW2)
///  Intruder  Fa0/10 (no port security): move its cable to another port
/// ```
pub fn port_security_lab() -> Topology {
    let mut t = Topology::new("포트 보안 실습");
    let sw2 = add_switch(&mut t, DeviceKind::Switch, "SW2", 704.0, 336.0, &[]);
    // Addresses of the PCs are needed for the static entry, so build the PCs first.
    let pc_a = add_pc(&mut t, "PC-A", 160.0, 96.0, "192.168.1.11", None, ep(sw2, 23));
    t.delete_link(t.view().links.iter().find(|l| l.a.device == pc_a || l.b.device == pc_a).map(|l| l.id).unwrap_or(0));
    let pc_b = add_pc(&mut t, "PC-B", 160.0, 224.0, "192.168.1.12", None, ep(sw2, 22));
    t.delete_link(t.view().links.iter().find(|l| l.a.device == pc_b || l.b.device == pc_b).map(|l| l.id).unwrap_or(0));
    let mac_b = t.view().devices.iter().find(|d| d.id == pc_b).and_then(|d| d.interfaces.first().map(|i| i.mac.clone())).unwrap_or_default();
    let static_mac = format!("switchport port-security mac-address {mac_b}");
    let sw1 = add_switch(
        &mut t,
        DeviceKind::Switch,
        "SW1",
        448.0,
        216.0,
        &[
            "interface FastEthernet0/1",
            "description PC-A (sticky)",
            "switchport mode access",
            "switchport port-security",
            "switchport port-security maximum 1",
            "switchport port-security mac-address sticky",
            "interface FastEthernet0/2",
            "description PC-B (static MAC)",
            "switchport mode access",
            "switchport port-security",
            "switchport port-security violation protect",
            &static_mac,
            "interface FastEthernet0/3",
            "description to SW2 (PC-C, PC-D)",
            "switchport mode access",
            "switchport port-security",
            "switchport port-security maximum 1",
            "switchport port-security violation restrict",
        ],
    );
    cable(&mut t, ep(pc_a, 0), ep(sw1, 0));
    cable(&mut t, ep(pc_b, 0), ep(sw1, 1));
    cable(&mut t, ep(sw1, 2), ep(sw2, gi(1)));
    add_pc(&mut t, "PC-C", 864.0, 160.0, "192.168.1.13", None, ep(sw2, 0));
    add_pc(&mut t, "PC-D", 864.0, 288.0, "192.168.1.14", None, ep(sw2, 1));
    add_pc(&mut t, "Intruder", 160.0, 352.0, "192.168.1.66", None, ep(sw1, 9));
    note(
        &mut t,
        456.0,
        &[
            "포트 보안 실습 (SW1의 Fa0/1~Fa0/3에 설정되어 있어요)",
            "Fa0/1 PC-A: sticky(maximum 1, violation shutdown) / Fa0/2 PC-B: 고정 MAC + violation protect / Fa0/3: SW2 뒤의 PC-C·PC-D, maximum 1 + violation restrict",
            "Intruder는 포트 보안이 없는 Fa0/10에 꽂혀 있어요. 모든 PC는 192.168.1.0/24 (VLAN 1)",
            "",
            "1. SW1: show port-security → 세 포트의 최대/현재 MAC 수, 위반 횟수, 동작(Shutdown/Protect/Restrict)",
            "2. PC-A 에서 ping 192.168.1.12 (PC-B) → 성공. SW1: show port-security interface fa0/1 → Sticky MAC Addresses : 1",
            "   show running-config 에 switchport port-security mac-address sticky <PC-A의 MAC> 줄이 생겼어요.",
            "3. shutdown 위반: PC-A의 케이블을 뽑고 Intruder의 케이블을 Fa0/10 대신 Fa0/1에 꽂아 PC에서 ping → 다른 MAC이라 위반!",
            "   포트 점이 빨갛게(err-disabled) 변하고 SW1 콘솔에 %PM-4-ERR_DISABLE, %PORT_SECURITY-2-PSECURE_VIOLATION 이 떠요.",
            "   show port-security interface fa0/1 → Port Status : Secure-shutdown. show interfaces status → err-disabled",
            "4. 복구: PC-A를 다시 Fa0/1에 꽂고 SW1에서 interface fa0/1 → shutdown → no shutdown (Intruder가 그대로면 다시 err-disabled)",
            "5. protect: Intruder를 Fa0/2에 꽂아 ping → 조용히 버려지고 포트는 그대로 up (카운터도 오르지 않아요). PC-B는 계속 통신",
            "6. restrict: PC-C가 먼저 통신하면 Fa0/3의 유일한 허용 MAC이 돼요. 그 다음 PC-D가 통신하면 로그와 함께 버려지고 위반 카운터 증가, 포트는 up",
            "7. 패킷 캡처에서 DROP 이벤트로 어떤 프레임이 왜 버려졌는지 볼 수 있어요.",
            "8. 설정 실험: fa0/3 → switchport port-security maximum 2 → PC-C, PC-D 모두 통신. clear port-security dynamic 으로 학습한 MAC 초기화",
        ],
    );
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lab::run_for;
    use crate::{DeviceId, PacketKind, SimEvent};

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

    fn config(t: &mut Topology, dev: DeviceId, lines: &[&str]) {
        for l in ["enable", "configure terminal"].iter().chain(lines.iter()) {
            t.console_input(dev, l);
        }
        t.console_input(dev, "end");
    }

    /// Pings 6 times (the first echoes are lost while ARP resolves) and
    /// counts the real replies. ("Destination host unreachable" lines do
    /// not count, although Windows adds them to "Received".)
    fn replies(t: &mut Topology, pc: DeviceId, ip: &str) -> usize {
        console(t, pc, &format!("ping -n 6 {ip}"), 60_000).lines().filter(|l| l.contains("bytes=")).count()
    }

    /// Output of a command without the echoed prompt line.
    fn show(t: &mut Topology, dev: DeviceId, line: &str) -> String {
        t.console_input(dev, "enable");
        console(t, dev, line, 10).lines().skip(1).map(|l| format!("{l}\n")).collect()
    }

    /// Everything a command makes happen (packets included).
    fn capture(t: &mut Topology, dev: DeviceId, line: &str, ms: u64) -> Vec<SimEvent> {
        t.drain_events();
        t.console_input(dev, line);
        run_for(t, ms);
        t.drain_events()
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

    fn reloaded(t: &mut Topology) -> Topology {
        let mut loaded: Topology = serde_json::from_str(&serde_json::to_string(t).unwrap()).unwrap();
        loaded.after_load();
        run_for(&mut loaded, 3000);
        loaded
    }

    fn drops(events: &[SimEvent]) -> Vec<String> {
        events
            .iter()
            .filter_map(|e| match e {
                SimEvent::Packet(p) if p.kind == PacketKind::Drop => Some(p.summary.clone()),
                _ => None,
            })
            .collect()
    }

    // ----- ACL labs ---------------------------------------------------

    #[test]
    fn acl_labs_work_without_acls_and_start_clean() {
        let mut t = acl_numbered_lab();
        run_for(&mut t, 3000);
        let (admin, guest) = (id(&t, "PC-Admin"), id(&t, "PC-Guest"));
        assert!(replies(&mut t, admin, "10.0.2.100") >= 4);
        assert!(replies(&mut t, guest, "10.0.2.100") >= 4);
        assert_eq!(browse(&mut t, guest, "http://10.0.2.100").status, Some(200));
        let r1 = id(&t, "R1");
        assert_eq!(show(&mut t, r1, "show access-lists").trim(), "");

        let mut t = acl_named_lab();
        run_for(&mut t, 3000);
        let (staff, guest) = (id(&t, "PC-Staff"), id(&t, "PC-Guest"));
        assert!(replies(&mut t, staff, "192.168.30.100") >= 4);
        assert!(replies(&mut t, guest, "192.168.30.100") >= 4);
    }

    #[test]
    fn standard_acl_blocks_a_lan_on_the_outbound_interface() {
        let mut t = acl_numbered_lab();
        run_for(&mut t, 3000);
        let (r1, admin, guest) = (id(&t, "R1"), id(&t, "PC-Admin"), id(&t, "PC-Guest"));
        config(&mut t, r1, &["access-list 10 deny 10.0.3.0 0.0.0.255", "access-list 10 permit any", "interface g0/1", "ip access-group 10 out"]);
        t.drain_events();
        assert_eq!(replies(&mut t, guest, "10.0.2.100"), 0, "guest is denied");
        assert!(replies(&mut t, admin, "10.0.2.100") >= 4, "admin is permitted");

        let shown = show(&mut t, r1, "show access-lists");
        assert!(shown.contains("Standard IP access list 10"), "{shown}");
        assert!(shown.contains("10 deny 10.0.3.0 0.0.0.255 (") && shown.contains(" matches)"), "{shown}");
        assert!(shown.contains("20 permit any ("), "permit counted too:\n{shown}");
        let cfg = show(&mut t, r1, "show running-config");
        assert!(cfg.contains("ip access-group 10 out"), "{cfg}");

        // The denied packets show up in the capture, with the reason.
        let denied = drops(&capture(&mut t, guest, "ping -n 2 10.0.2.100", 20_000));
        assert!(!denied.is_empty(), "DROP events expected");
        assert!(denied[0].contains("Denied by ACL 10 (out GigabitEthernet0/1, line 10)"), "{}", denied[0]);

        // Removing the binding lifts the block.
        config(&mut t, r1, &["interface g0/1", "no ip access-group 10 out"]);
        assert!(replies(&mut t, guest, "10.0.2.100") >= 4);
        // Counters reset.
        show(&mut t, r1, "clear access-list counters");
        assert!(!show(&mut t, r1, "show access-lists").contains("match"));
    }

    #[test]
    fn extended_acl_allows_web_but_blocks_ping() {
        let mut t = acl_numbered_lab();
        run_for(&mut t, 3000);
        let (r1, admin, guest) = (id(&t, "R1"), id(&t, "PC-Admin"), id(&t, "PC-Guest"));
        config(
            &mut t,
            r1,
            &[
                "access-list 101 permit tcp 10.0.3.0 0.0.0.255 host 10.0.2.100 eq www",
                "access-list 101 deny ip 10.0.3.0 0.0.0.255 any",
                "access-list 101 permit ip any any",
                "interface g0/2",
                "ip access-group 101 in",
            ],
        );
        assert_eq!(browse(&mut t, guest, "http://10.0.2.100").status, Some(200), "web is permitted");
        assert_eq!(replies(&mut t, guest, "10.0.2.100"), 0, "ping is denied");
        assert!(replies(&mut t, admin, "10.0.2.100") >= 4);
        let shown = show(&mut t, r1, "show access-lists 101");
        assert!(shown.contains("Extended IP access list 101"), "{shown}");
        assert!(shown.contains("10 permit tcp 10.0.3.0 0.0.0.255 host 10.0.2.100 eq www ("), "{shown}");
        assert!(shown.contains("20 deny ip 10.0.3.0 0.0.0.255 any ("), "{shown}");
        // Only the one list is shown.
        assert!(!show(&mut t, r1, "show access-lists 55").contains("101"));
    }

    #[test]
    fn missing_match_is_an_implicit_deny_and_the_router_is_not_filtered() {
        let mut t = acl_numbered_lab();
        run_for(&mut t, 3000);
        let (r1, admin, guest) = (id(&t, "R1"), id(&t, "PC-Admin"), id(&t, "PC-Guest"));
        config(&mut t, r1, &["access-list 20 permit 10.0.1.0 0.0.0.255", "interface g0/1", "ip access-group 20 out"]);
        let denied = drops(&capture(&mut t, guest, "ping -n 2 10.0.2.100", 20_000));
        assert!(denied.iter().any(|d| d.contains("implicit deny")), "{denied:?}");
        assert!(replies(&mut t, admin, "10.0.2.100") >= 4);
        // Traffic the router itself sends is not filtered by its outbound list.
        let out = console(&mut t, r1, "ping 10.0.2.100", 30_000);
        assert!(out.contains("Success rate is 100 percent") || out.contains("Success rate is 80 percent"), "{out}");
        // A list that does not exist permits everything.
        config(&mut t, r1, &["interface g0/1", "ip access-group NOPE out"]);
        assert!(replies(&mut t, guest, "10.0.2.100") >= 4);
    }

    #[test]
    fn named_acl_on_a_layer_3_switch_with_sequence_numbers() {
        let mut t = acl_named_lab();
        run_for(&mut t, 3000);
        let (sw, staff, guest) = (id(&t, "L3SW1"), id(&t, "PC-Staff"), id(&t, "PC-Guest"));
        config(
            &mut t,
            sw,
            &[
                "ip access-list extended GUEST-IN",
                "permit tcp 192.168.20.0 0.0.0.255 host 192.168.30.100 eq www",
                "deny ip 192.168.20.0 0.0.0.255 192.168.30.0 0.0.0.255",
                "permit ip any any",
                "exit",
                "interface vlan 20",
                "ip access-group GUEST-IN in",
            ],
        );
        assert_eq!(t.console_snapshot(sw).unwrap().prompt, "L3SW1#");
        assert_eq!(browse(&mut t, guest, "http://192.168.30.100").status, Some(200));
        assert_eq!(replies(&mut t, guest, "192.168.30.100"), 0);
        assert!(replies(&mut t, staff, "192.168.30.100") >= 4, "VLAN 10 has no ACL");

        let shown = show(&mut t, sw, "show access-lists GUEST-IN");
        assert!(shown.contains("Extended IP access list GUEST-IN"), "{shown}");
        assert!(shown.contains("10 permit tcp") && shown.contains("20 deny ip") && shown.contains("30 permit ip any any"), "{shown}");
        assert!(show(&mut t, sw, "show running-config").contains(" ip access-group GUEST-IN in"));

        // The denied ping is visible in the capture on the guest's port.
        let denied = drops(&capture(&mut t, guest, "ping -n 2 192.168.30.100", 20_000));
        assert!(!denied.is_empty() && denied[0].contains("GUEST-IN"), "{denied:?}");

        // Insert a permit before the deny, then remove it again.
        config(&mut t, sw, &["ip access-list extended GUEST-IN", "15 permit icmp 192.168.20.0 0.0.0.255 host 192.168.30.100 echo"]);
        let shown = show(&mut t, sw, "show access-lists GUEST-IN");
        let order: Vec<&str> = shown.lines().skip(1).filter_map(|l| l.split_whitespace().next()).collect();
        assert_eq!(order, ["10", "15", "20", "30"], "{shown}");
        assert!(replies(&mut t, guest, "192.168.30.100") >= 4, "echo is allowed by line 15");
        config(&mut t, sw, &["ip access-list extended GUEST-IN", "no 15"]);
        assert_eq!(replies(&mut t, guest, "192.168.30.100"), 0);
        t.console_input(sw, "configure terminal");
        t.console_input(sw, "ip access-list extended GUEST-IN");
        assert_eq!(t.console_snapshot(sw).unwrap().prompt, "L3SW1(config-ext-nacl)#");
    }

    #[test]
    fn acl_commands_report_mistakes() {
        let mut t = acl_numbered_lab();
        let r1 = id(&t, "R1");
        let out = {
            config(&mut t, r1, &["access-list 101 permit igmp any any", "access-list 101 permit ip 10.0.0.0 any", "access-list 10 permit tcp any any", "ip access-list standard 5"]);
            show(&mut t, r1, "show access-lists")
        };
        assert_eq!(out.trim(), "", "nothing was added");
        let log = t.console_snapshot(r1).unwrap().text;
        assert!(log.contains("% Invalid input detected at 'igmp'"), "{log}");
        assert!(log.contains("% Named access lists cannot be numbers"), "{log}");
        // A name stays the kind it was created as.
        config(&mut t, r1, &["ip access-list standard ONLY-STD", "exit", "ip access-list extended ONLY-STD"]);
        assert!(t.console_snapshot(r1).unwrap().text.contains("is a standard list"));
    }

    #[test]
    fn acls_and_bindings_survive_save_and_load() {
        let mut t = acl_numbered_lab();
        run_for(&mut t, 3000);
        let (r1, guest) = (id(&t, "R1"), id(&t, "PC-Guest"));
        config(
            &mut t,
            r1,
            &[
                "access-list 10 permit 10.0.1.0 0.0.0.255",
                "access-list 101 permit tcp 10.0.3.0 0.0.0.255 host 10.0.2.100 eq www",
                "access-list 101 deny ip any any",
                "ip access-list standard TEAM",
                "permit host 10.0.1.10",
                "exit",
                "interface g0/0",
                "ip access-group TEAM out",
                "interface g0/2",
                "ip access-group 101 in",
            ],
        );
        let before = show(&mut t, r1, "show access-lists");
        let cfg_before = show(&mut t, r1, "show running-config");
        let mut loaded = reloaded(&mut t);
        assert_eq!(show(&mut loaded, r1, "show access-lists"), before);
        let cfg_after = show(&mut loaded, r1, "show running-config");
        // Compare the parts that hold the lists and bindings.
        for needle in ["access-list 10 permit 10.0.1.0 0.0.0.255", "access-list 101 deny ip any any", "ip access-list standard TEAM", " permit host 10.0.1.10", " ip access-group TEAM out", " ip access-group 101 in"] {
            assert!(cfg_before.contains(needle) && cfg_after.contains(needle), "{needle}\n{cfg_after}");
        }
        // And they still filter: the guest reaches only the web.
        assert_eq!(browse(&mut loaded, guest, "http://10.0.2.100").status, Some(200));
        assert_eq!(replies(&mut loaded, guest, "10.0.2.100"), 0);
    }

    #[test]
    fn every_security_lab_survives_save_and_load() {
        for build in [acl_numbered_lab, acl_named_lab, port_security_lab] {
            let mut t = build();
            run_for(&mut t, 3000);
            let loaded = reloaded(&mut t);
            assert_eq!(loaded.view().devices.len(), t.view().devices.len(), "{}", t.name);
            assert_eq!(loaded.view().notes.len(), 1);
        }
    }

    // ----- port security ----------------------------------------------

    fn state(t: &Topology, sw: &str, port: &str) -> (bool, bool) {
        let view = t.view();
        let d = view.devices.iter().find(|d| d.name == sw).unwrap();
        let i = d.interfaces.iter().find(|i| i.name == port).unwrap();
        (i.oper_up, i.err_disabled)
    }

    /// Moves a PC's cable to another switch port.
    fn replug(t: &mut Topology, pc: DeviceId, sw: DeviceId, port: usize) {
        let link = t.view().links.iter().find(|l| l.a.device == pc || l.b.device == pc).map(|l| l.id).unwrap();
        t.delete_link(link);
        t.connect(ep(pc, 0), ep(sw, port), crate::topology::CableChoice::Auto).unwrap();
        run_for(t, 1000);
    }

    #[test]
    fn sticky_port_goes_err_disabled_for_a_second_address_and_recovers() {
        let mut t = port_security_lab();
        run_for(&mut t, 3000);
        let (sw1, a, b, intruder) = (id(&t, "SW1"), id(&t, "PC-A"), id(&t, "PC-B"), id(&t, "Intruder"));
        let shown = show(&mut t, sw1, "show port-security");
        assert!(shown.contains("Fa0/1") && shown.contains("Shutdown") && shown.contains("Restrict") && shown.contains("Protect"), "{shown}");

        // PC-A is learned as the sticky address.
        assert!(replies(&mut t, a, "192.168.1.12") >= 4);
        let port = show(&mut t, sw1, "show port-security interface fa0/1");
        assert!(port.contains("Port Status                : Secure-up"), "{port}");
        assert!(port.contains("Sticky MAC Addresses       : 1"), "{port}");
        let cfg = show(&mut t, sw1, "show running-config");
        assert!(cfg.contains(" switchport port-security mac-address sticky 02"), "sticky address saved:\n{cfg}");

        // A different host on the port is a violation: the port shuts down.
        replug(&mut t, a, sw1, 20);
        replug(&mut t, intruder, sw1, 0);
        t.drain_events();
        assert_eq!(replies(&mut t, intruder, "192.168.1.12"), 0);
        assert_eq!(state(&t, "SW1", "FastEthernet0/1"), (false, true));
        let log = t.console_snapshot(sw1).unwrap().text;
        assert!(log.contains("%PM-4-ERR_DISABLE: psecure-violation error detected on Fa0/1"), "{log}");
        assert!(log.contains("%PORT_SECURITY-2-PSECURE_VIOLATION"), "{log}");
        assert!(show(&mut t, sw1, "show port-security interface fa0/1").contains("Secure-shutdown"));
        assert!(show(&mut t, sw1, "show interfaces status").contains("err-disabled"));
        assert!(show(&mut t, sw1, "show interface fa0/1").contains("(err-disabled)"));
        // The intruder's own port sees the link go dark too.
        let view = t.view();
        let end = view.links.iter().flat_map(|l| [&l.a, &l.b]).find(|e| e.device == intruder).unwrap();
        assert!(!end.up);

        // Still err-disabled after the intruder leaves; bouncing the port fixes it.
        replug(&mut t, intruder, sw1, 9);
        assert_eq!(state(&t, "SW1", "FastEthernet0/1"), (false, true));
        config(&mut t, sw1, &["interface fa0/1", "shutdown"]);
        assert_eq!(state(&t, "SW1", "FastEthernet0/1"), (false, false));
        config(&mut t, sw1, &["interface fa0/1", "no shutdown"]);
        assert_eq!(state(&t, "SW1", "FastEthernet0/1"), (false, false), "no cable yet");
        replug(&mut t, a, sw1, 0);
        assert_eq!(state(&t, "SW1", "FastEthernet0/1"), (true, false));
        assert!(replies(&mut t, a, "192.168.1.12") >= 4, "the sticky address still belongs to PC-A");
        // The violation was counted and the drop shown in the capture.
        let port = show(&mut t, sw1, "show port-security interface fa0/1");
        let count: u32 = port.lines().find(|l| l.starts_with("Security Violation Count")).unwrap().rsplit(' ').next().unwrap().parse().unwrap();
        assert!(count >= 1, "{port}");
        let _ = b;
    }

    #[test]
    fn violation_drops_show_in_the_capture() {
        let mut t = port_security_lab();
        run_for(&mut t, 3000);
        let (sw1, a, intruder) = (id(&t, "SW1"), id(&t, "PC-A"), id(&t, "Intruder"));
        assert!(replies(&mut t, a, "192.168.1.12") >= 4);
        replug(&mut t, a, sw1, 20);
        replug(&mut t, intruder, sw1, 0);
        let denied = drops(&capture(&mut t, intruder, "ping -n 1 192.168.1.12", 10_000));
        assert!(!denied.is_empty(), "violation frame is reported");
        assert!(denied[0].contains("Port security violation on Fa0/1 (shutdown)"), "{}", denied[0]);
    }

    #[test]
    fn protect_drops_silently_and_restrict_logs_and_counts() {
        let mut t = port_security_lab();
        run_for(&mut t, 3000);
        let (sw1, b, intruder, c, d) = (id(&t, "SW1"), id(&t, "PC-B"), id(&t, "Intruder"), id(&t, "PC-C"), id(&t, "PC-D"));
        // Fa0/2 accepts only PC-B (static), protect mode.
        assert!(replies(&mut t, b, "192.168.1.11") >= 4, "PC-B is the static address of Fa0/2");
        replug(&mut t, b, sw1, 21);
        replug(&mut t, intruder, sw1, 1);
        assert_eq!(replies(&mut t, intruder, "192.168.1.13"), 0);
        assert_eq!(state(&t, "SW1", "FastEthernet0/2"), (true, false), "protect keeps the port up");
        let port = show(&mut t, sw1, "show port-security interface fa0/2");
        assert!(port.contains("Security Violation Count   : 0"), "protect does not count:\n{port}");
        assert!(port.contains("Violation Mode             : Protect"), "{port}");
        assert!(!t.console_snapshot(sw1).unwrap().text.contains("PSECURE_VIOLATION"), "protect is silent");

        // Fa0/3: PC-C is learned first, PC-D behind the same port violates (restrict).
        replug(&mut t, intruder, sw1, 9);
        assert!(replies(&mut t, c, "192.168.1.11") >= 4);
        assert!(show(&mut t, sw1, "show port-security address").contains("SecureDynamic"));
        t.drain_events();
        let _ = replies(&mut t, d, "192.168.1.13");
        let log = t.console_snapshot(sw1).unwrap().text;
        assert!(log.contains("%PORT_SECURITY-4-PSECURE_VIOLATION: Security violation occurred, caused by MAC address"), "{log}");
        assert_eq!(state(&t, "SW1", "FastEthernet0/3"), (true, false), "restrict keeps the port up");
        let port = show(&mut t, sw1, "show port-security interface fa0/3");
        let count: u32 = port.lines().find(|l| l.starts_with("Security Violation Count")).unwrap().rsplit(' ').next().unwrap().parse().unwrap();
        assert!(count >= 1, "{port}");
        // Raising the maximum lets both hosts talk; learned addresses can be cleared.
        config(&mut t, sw1, &["interface fa0/3", "switchport port-security maximum 2"]);
        let _ = replies(&mut t, d, "192.168.1.14");
        let _ = show(&mut t, sw1, "clear port-security dynamic");
        assert!(!show(&mut t, sw1, "show port-security address").contains("SecureDynamic"));
    }

    #[test]
    fn port_security_configuration_is_checked_and_survives_save_and_load() {
        let mut t = port_security_lab();
        run_for(&mut t, 3000);
        let (sw1, a) = (id(&t, "SW1"), id(&t, "PC-A"));
        config(
            &mut t,
            sw1,
            &[
                "interface fa0/5",
                "switchport mode trunk",
                "switchport port-security",
                "switchport mode access",
                "switchport port-security mac-address 0001.6364.1c7d",
                "switchport port-security mac-address 0002.0002.0002",
                "switchport port-security mac-address nonsense",
                "switchport port-security maximum 3",
                "switchport port-security violation restrict",
            ],
        );
        let log = t.console_snapshot(sw1).unwrap().text;
        assert!(log.contains("Command rejected: FastEthernet0/5 is a trunk port."), "{log}");
        assert!(log.contains("has reached the maximum number of secure addresses"), "{log}");
        assert!(log.contains("% Invalid MAC address"), "{log}");

        // Learn PC-A's sticky address, then reload everything.
        assert!(replies(&mut t, a, "192.168.1.12") >= 4);
        let mut loaded = reloaded(&mut t);
        let cfg = show(&mut loaded, sw1, "show running-config");
        assert!(cfg.contains(" switchport port-security mac-address sticky 02"), "{cfg}");
        assert!(cfg.contains(" switchport port-security violation restrict"), "{cfg}");
        assert!(cfg.contains(" switchport port-security mac-address 0001.6364.1c7d"), "{cfg}");
        assert!(cfg.contains(" switchport port-security maximum 3"), "{cfg}");
        // An err-disabled port is still err-disabled after the reload.
        let intruder = id(&loaded, "Intruder");
        replug(&mut loaded, a, sw1, 20);
        replug(&mut loaded, intruder, sw1, 0);
        let _ = replies(&mut loaded, intruder, "192.168.1.12");
        assert_eq!(state(&loaded, "SW1", "FastEthernet0/1"), (false, true));
        let mut again = reloaded(&mut loaded);
        assert_eq!(state(&again, "SW1", "FastEthernet0/1"), (false, true));
        // `no switchport port-security` ends the feature.
        config(&mut again, sw1, &["interface fa0/1", "shutdown", "no shutdown", "no switchport port-security"]);
        assert!(show(&mut again, sw1, "show port-security interface fa0/1").contains("Port Security              : Disabled"));
    }
}
