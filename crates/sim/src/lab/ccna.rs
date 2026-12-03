//! A CCNA exam lab recreated as a workspace: trunk allowed VLANs, native
//! VLAN and an LACP EtherChannel between two switches.

use super::routing::{add_router, cable, ep, note};
use super::add_switch;
use crate::device::DeviceKind;
use crate::topology::Topology;

/// The simulator's switches have no `Ethernet0/x` ports, so the exam's
/// `e0/0, e0/1, e0/2` are `FastEthernet0/1, 0/2, 0/3` here (port index 0..2).
const E0_0: usize = 0;
const E0_1: usize = 1;
const E0_2: usize = 2;

/// VLANs 5, 6 and 77, and the given FastEthernet ports as trunks.
fn trunk_config(ports: &[&str]) -> Vec<String> {
    let mut lines: Vec<String> =
        ["vlan 5", "name VLAN5", "vlan 6", "name VLAN6", "vlan 77", "name NATIVE77"].iter().map(|s| s.to_string()).collect();
    for p in ports {
        lines.push(format!("interface FastEthernet0/{p}"));
        lines.push("switchport mode trunk".into());
    }
    lines
}

fn as_strs(lines: &[String]) -> Vec<&str> {
    lines.iter().map(String::as_str).collect()
}

/// CCNA lab "Trunk allowed VLAN / native VLAN / LACP": R1 and four switches.
///
/// ```text
///                     R1
///                     | e0/0
///                     | e0/0
///   SW-1 e0/1 ======= e0/1 SW-2          (all links are 802.1q trunks)
///   e0/2                     e0/2
///    |                         |
///   e0/2                     e0/2
///   SW-3 e0/0,e0/1 === e0/0,e0/1 SW-4    (to be bundled into Po34)
/// ```
///
/// The exam's `e0/N` ports are `FastEthernet0/(N+1)` here. Everything the
/// student must configure (allowed VLANs, native VLAN 77, the port channel)
/// is left out; VLANs 5, 6 and 77 exist on every switch.
pub fn ccna_trunk_lacp_lab() -> Topology {
    let mut t = Topology::new("CCNA 트렁크·LACP 실습");
    let r1 = add_router(
        &mut t,
        "R1",
        480.0,
        72.0,
        &[
            "interface GigabitEthernet0/0",
            "no shutdown",
            "interface GigabitEthernet0/0.5",
            "encapsulation dot1Q 5",
            "ip address 10.0.5.1 255.255.255.0",
            "interface GigabitEthernet0/0.6",
            "encapsulation dot1Q 6",
            "ip address 10.0.6.1 255.255.255.0",
        ],
    );
    let (c1, c2, c3, c4) = (trunk_config(&["1", "2", "3"]), trunk_config(&["2", "3"]), trunk_config(&["1", "2", "3"]), trunk_config(&["1", "2", "3"]));
    let sw1 = add_switch(&mut t, DeviceKind::Switch, "SW-1", 480.0, 240.0, &as_strs(&c1));
    let sw2 = add_switch(&mut t, DeviceKind::Switch, "SW-2", 800.0, 240.0, &as_strs(&c2));
    let sw3 = add_switch(&mut t, DeviceKind::Switch, "SW-3", 480.0, 432.0, &as_strs(&c3));
    let sw4 = add_switch(&mut t, DeviceKind::Switch, "SW-4", 800.0, 432.0, &as_strs(&c4));

    cable(&mut t, ep(r1, 0), ep(sw1, E0_0));
    cable(&mut t, ep(sw1, E0_1), ep(sw2, E0_1));
    cable(&mut t, ep(sw1, E0_2), ep(sw3, E0_2));
    cable(&mut t, ep(sw2, E0_2), ep(sw4, E0_2));
    cable(&mut t, ep(sw3, E0_0), ep(sw4, E0_0));
    cable(&mut t, ep(sw3, E0_1), ep(sw4, E0_1));

    note(
        &mut t,
        560.0,
        &[
            "CCNA 실습 문제 (Lab, Q1) — 아래 Task 1~4를 직접 설정해 보세요",
            "포트 이름: 시험의 e0/0, e0/1, e0/2 → 이 시뮬레이터에선 FastEthernet0/1, 0/2, 0/3 (R1 e0/0 = GigabitEthernet0/0)",
            "예) SW-1 e0/0 = Fa0/1, SW-1 e0/1 = Fa0/2, SW-1 e0/2 = Fa0/3 / 모든 스위치에 VLAN 5, 6, 77이 만들어져 있어요.",
            "",
            "시작 상태: 스위치끼리 연결한 포트와 SW-1 e0/0 은 모두 802.1q 트렁크, 포트 채널은 아직 없음",
            "",
            "Task 1",
            "  1. 관련 포트는 모두 802.1q 트렁크로 미리 설정되어 있다.",
            "  2. SW-1의 e0/0 포트가 VLAN 5와 6만 허용하도록 설정하라.",
            "Task 2",
            "  1. SW-1과 SW-2의 e0/1 포트에서 VLAN 77을 native VLAN으로 설정하라.",
            "Task 3",
            "  1. SW-2의 e0/2 포트가 VLAN 6만 허용하도록 설정하라.",
            "Task 4",
            "  LACP로 SW-3과 SW-4 사이에 포트 채널을 만들어라.",
            "  1. e0/0과 e0/1을 트렁크 설정을 유지한 채 포트 채널로 묶는다.",
            "  2. 번호는 34.",
            "  3. SW-3만 협상을 시작해야 한다 (SW-3 active, SW-4 passive).",
            "",
            "확인: show interfaces trunk / show running-config interface fa0/1 / show etherchannel summary / show lacp neighbor",
            "※ 정답은 이 캔버스 맨 아래(스크롤)에 있어요. 풀기 전에는 내려가지 마세요!",
        ],
    );

    note(
        &mut t,
        1300.0,
        &[
            "정답 (먼저 직접 풀어 보세요)",
            "",
            "SW-1:  interface fa0/1 → switchport trunk allowed vlan 5,6",
            "       interface fa0/2 → switchport trunk native vlan 77",
            "SW-2:  interface fa0/2 → switchport trunk native vlan 77",
            "       interface fa0/3 → switchport trunk allowed vlan 6",
            "SW-3:  interface range fa0/1 - 2 → channel-group 34 mode active",
            "SW-4:  interface range fa0/1 - 2 → channel-group 34 mode passive",
            "       (둘 다 interface port-channel 34 가 자동 생성, 트렁크 설정은 그대로 유지)",
            "",
            "검증: SW-3 show etherchannel summary → Po34(SU) Fa0/1(P) Fa0/2(P), show lacp neighbor → SW-4 passive",
        ],
    );
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lab::firewall::tests::{console, id};
    use crate::lab::run_for;

    fn conf(t: &mut Topology, dev: &str, lines: &[&str]) {
        let d = id(t, dev);
        for l in ["enable", "configure terminal"].iter().chain(lines) {
            t.console_input(d, l);
        }
        t.console_input(d, "end");
    }

    #[test]
    fn answer_key_works() {
        let mut t = ccna_trunk_lacp_lab();
        run_for(&mut t, 10_000);
        let sw1 = id(&t, "SW-1");
        let out = console(&mut t, sw1, "show interfaces trunk", 10);
        assert!(out.contains("Fa0/1") && out.contains("1-4094"), "{out}");

        conf(&mut t, "SW-1", &["interface fa0/1", "switchport trunk allowed vlan 5,6", "interface fa0/2", "switchport trunk native vlan 77"]);
        conf(&mut t, "SW-2", &["interface fa0/2", "switchport trunk native vlan 77", "interface fa0/3", "switchport trunk allowed vlan 6"]);
        conf(&mut t, "SW-3", &["interface range fa0/1 - 2", "channel-group 34 mode active"]);
        conf(&mut t, "SW-4", &["interface range fa0/1 - 2", "channel-group 34 mode passive"]);
        run_for(&mut t, 15_000);

        let out = console(&mut t, sw1, "show interfaces trunk", 10);
        println!("{out}");
        assert!(out.contains("5-6") && out.contains("77"), "{out}");
        let out = console(&mut t, sw1, "show running-config", 10);
        assert!(out.contains("switchport trunk allowed vlan 5,6"), "{out}");
        let sw3 = id(&t, "SW-3");
        let out = console(&mut t, sw3, "show etherchannel summary", 10);
        println!("{out}");
        assert!(out.contains("Po34(SU)") && out.contains("Fa0/1(P)") && out.contains("Fa0/2(P)"), "{out}");
        let out = console(&mut t, sw3, "show interfaces trunk", 10);
        println!("{out}");
        assert!(out.contains("Po34"), "trunk intact: {out}");
        let out = console(&mut t, sw3, "show lacp neighbor", 10);
        println!("{out}");
        let sw4 = id(&t, "SW-4");
        let out = console(&mut t, sw4, "show etherchannel summary", 10);
        assert!(out.contains("Po34(SU)"), "{out}");
    }

    #[test]
    fn show_interfaces_trunk_lists_up_trunks_and_bundles() {
        let mut t = ccna_trunk_lacp_lab();
        conf(&mut t, "SW-1", &["interface fa0/1", "switchport trunk allowed vlan 5,6", "interface fa0/2", "switchport trunk native vlan 77"]);
        // A trunk without a cable is not listed, like on IOS.
        conf(&mut t, "SW-1", &["interface fa0/10", "switchport mode trunk"]);
        conf(&mut t, "SW-3", &["interface range fa0/1 - 2", "channel-group 34 mode active"]);
        conf(&mut t, "SW-4", &["interface range fa0/1 - 2", "channel-group 34 mode passive"]);
        run_for(&mut t, 40_000);

        let sw1 = id(&t, "SW-1");
        let out = console(&mut t, sw1, "sh int trunk", 10);
        assert!(out.contains("Fa0/1       on           802.1q         trunking      1\n"), "{out}");
        assert!(out.contains("Fa0/2       on           802.1q         trunking      77\n"), "{out}");
        assert!(!out.contains("Fa0/10"), "{out}");
        // Allowed: 5-6 on Fa0/1, everything on Fa0/2; VLANs 1, 5, 6 and 77 exist.
        assert!(out.contains("Vlans allowed on trunk\nFa0/1       5-6\nFa0/2       1-4094\n"), "{out}");
        assert!(out.contains("management domain\nFa0/1       5-6\nFa0/2       1,5-6,77\n"), "{out}");

        // The bundle shows up once, as Po34, not as its member ports.
        let sw3 = id(&t, "SW-3");
        let out = console(&mut t, sw3, "show interface trunk", 10);
        assert!(out.contains("Po34        on           802.1q         trunking"), "{out}");
        assert!(!out.contains("\nFa0/1 ") && !out.contains("\nFa0/2 "), "{out}");

        // The topology has a loop, so spanning tree blocks some trunk in
        // some VLAN: that trunk is missing VLANs in the last table.
        let forwarding: Vec<String> = ["SW-1", "SW-2", "SW-3", "SW-4"]
            .iter()
            .map(|n| {
                let d = id(&t, n);
                let out = console(&mut t, d, "show interfaces trunk", 10);
                out.split("not pruned\n").nth(1).unwrap_or("").to_string()
            })
            .collect();
        assert!(forwarding.iter().any(|f| f.contains("none")), "{forwarding:?}");
    }
}
