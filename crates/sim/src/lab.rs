//! Ready-made practice topologies.

use crate::device::DeviceKind;
use crate::topology::{CableChoice, Endpoint, Topology};
use crate::DeviceId;

mod ccna;
mod firewall;
mod mgmt;
mod routing;
mod security;
mod servers;
mod vpn;
pub use ccna::ccna_trunk_lacp_lab;
pub use firewall::asa_firewall_lab;
pub use mgmt::{remote_access_lab, snmp_syslog_lab};
pub use routing::{nat_pat_lab, nat_pool_lab, ospf_lab, ospf_multiarea_lab, rip_lab};
pub use security::{acl_named_lab, acl_numbered_lab, port_security_lab};
pub use servers::{server_all_lab, server_dhcp_lab, server_dns_lab, server_ntp_lab, server_web_lab};
pub use vpn::{gre_over_ipsec_lab, gre_tunnel_lab, ipsec_vpn_lab, zone_firewall_lab};

/// Index of `GigabitEthernet0/1` on a switch (after the 24 Fast Ethernet ports).
const SWITCH_GI0_1: usize = crate::switch::FAST_PORT_COUNT;

/// Router-on-a-stick: three PCs in VLAN 10, 20 and 30 on one switch, a
/// trunk to a router that routes between the VLANs and hands out addresses
/// with DHCP.
///
/// ```text
///   PC0 (VLAN 10)  PC1 (VLAN 20)  PC2 (VLAN 30)
///        Fa0/1          Fa0/2          Fa0/3
///            \            |            /
///             +------ Switch0 -------+
///                       | Gi0/1 (trunk)
///                       | Gi0/0 (.10 .20 .30)
///                    Router0
/// ```
///
/// The PCs start asking for addresses as soon as their cables are up; run
/// the clock for a few seconds to let DHCP finish.
pub fn vlan_lab() -> Topology {
    let mut t = Topology::new("VLAN 실습");
    let router = t.add_device(DeviceKind::Router, 480.0, 120.0);
    let switch = t.add_device(DeviceKind::Switch, 480.0, 300.0);
    let pcs: Vec<DeviceId> =
        [260.0, 480.0, 700.0].iter().map(|&x| t.add_device(DeviceKind::Pc, x, 480.0)).collect();

    type_lines(
        &mut t,
        router,
        &[
            "enable",
            "configure terminal",
            "hostname R1",
            "interface GigabitEthernet0/0",
            "no shutdown",
            "interface GigabitEthernet0/0.10",
            "description VLAN10 gateway",
            "encapsulation dot1Q 10",
            "ip address 192.168.10.1 255.255.255.0",
            "interface GigabitEthernet0/0.20",
            "description VLAN20 gateway",
            "encapsulation dot1Q 20",
            "ip address 192.168.20.1 255.255.255.0",
            "interface GigabitEthernet0/0.30",
            "description VLAN30 gateway",
            "encapsulation dot1Q 30",
            "ip address 192.168.30.1 255.255.255.0",
            "exit",
            "ip dhcp excluded-address 192.168.10.1 192.168.10.9",
            "ip dhcp excluded-address 192.168.20.1 192.168.20.9",
            "ip dhcp excluded-address 192.168.30.1 192.168.30.9",
            "ip dhcp pool VLAN10",
            "network 192.168.10.0 255.255.255.0",
            "default-router 192.168.10.1",
            "ip dhcp pool VLAN20",
            "network 192.168.20.0 255.255.255.0",
            "default-router 192.168.20.1",
            "ip dhcp pool VLAN30",
            "network 192.168.30.0 255.255.255.0",
            "default-router 192.168.30.1",
            "end",
            "write memory",
        ],
    );
    type_lines(
        &mut t,
        switch,
        &[
            "enable",
            "configure terminal",
            "hostname SW1",
            "spanning-tree mode rapid-pvst",
            "vlan 10",
            "name SALES",
            "vlan 20",
            "name DEV",
            "vlan 30",
            "name GUEST",
            "interface FastEthernet0/1",
            "switchport mode access",
            "switchport access vlan 10",
            "interface FastEthernet0/2",
            "switchport mode access",
            "switchport access vlan 20",
            "interface FastEthernet0/3",
            "switchport mode access",
            "switchport access vlan 30",
            "interface GigabitEthernet0/1",
            "switchport mode trunk",
            "end",
            "write memory",
        ],
    );

    let ep = |device, iface| Endpoint { device, iface };
    t.connect(ep(switch, SWITCH_GI0_1), ep(router, 0), CableChoice::Auto).expect("trunk cable");
    for (n, &pc) in pcs.iter().enumerate() {
        t.set_pc_dhcp(pc).expect("pc");
        t.connect(ep(pc, 0), ep(switch, n), CableChoice::Auto).expect("access cable");
    }
    t
}

/// Spanning tree practice: three switches in a triangle (a loop), all in
/// RSTP mode, with a PC on each of the two lower switches.
///
/// ```text
///                 SW1 (root)
///          Gi0/1 /          \ Gi0/2
///         Gi0/1 /            \ Gi0/1
///            SW2 ------------ SW3
///              Gi0/2      Gi0/2 (blocked: alternate)
///          Fa0/1|              |Fa0/1
///             PC0              PC1
///         10.0.0.1          10.0.0.2
/// ```
///
/// SW1 was created first, so it has the lowest bridge address and becomes
/// root. Of the redundant SW2-SW3 link, SW3's end blocks. Shut down SW3's
/// root port (Gi0/1) or pull its cable and Gi0/2 takes over at once.
pub fn rstp_lab() -> Topology {
    let mut t = Topology::new("RSTP 실습");
    let sw1 = t.add_device(DeviceKind::Switch, 480.0, 110.0);
    let sw2 = t.add_device(DeviceKind::Switch, 280.0, 330.0);
    let sw3 = t.add_device(DeviceKind::Switch, 680.0, 330.0);
    let pc0 = t.add_device(DeviceKind::Pc, 280.0, 530.0);
    let pc1 = t.add_device(DeviceKind::Pc, 680.0, 530.0);

    for (sw, name) in [(sw1, "SW1"), (sw2, "SW2"), (sw3, "SW3")] {
        // Canvas label and hostname match, to keep the exercise readable.
        t.rename_device(sw, name);
        let hostname = format!("hostname {name}");
        type_lines(
            &mut t,
            sw,
            &["enable", "configure terminal", &hostname, "spanning-tree mode rapid-pvst", "end", "write memory"],
        );
    }
    for (pc, ip) in [(pc0, "10.0.0.1"), (pc1, "10.0.0.2")] {
        t.set_pc_ip(pc, ip.parse().ok(), "255.255.255.0".parse().ok(), None).expect("pc address");
    }

    let gi = |n: usize| SWITCH_GI0_1 + n - 1;
    let ep = |device, iface| Endpoint { device, iface };
    for (a, b) in [
        (ep(sw1, gi(1)), ep(sw2, gi(1))),
        (ep(sw1, gi(2)), ep(sw3, gi(1))),
        (ep(sw2, gi(2)), ep(sw3, gi(2))),
        (ep(pc0, 0), ep(sw2, 0)),
        (ep(pc1, 0), ep(sw3, 0)),
    ] {
        t.connect(a, b, CableChoice::Auto).expect("cable");
    }
    t
}

/// VLAN basics without a router: two switches joined by a trunk, two PCs
/// in VLAN 10 and two in VLAN 20, all in the same IP subnet.
///
/// ```text
///          SW1 Gi0/1 ===== trunk ===== Gi0/1 SW2
///     Fa0/1 |    | Fa0/2           Fa0/1 |    | Fa0/2
///      PC10-1   PC20-1              PC10-2   PC20-2
///      (.11)    (.21)               (.12)    (.22)      192.168.1.0/24
/// ```
///
/// PCs in the same VLAN reach each other, even across the trunk. A PC in
/// the other VLAN cannot be reached although its address is in the same
/// subnet: each VLAN is its own broadcast domain, so the ARP request never
/// arrives. Only a router (or layer 3 switch) could connect the VLANs, and
/// then each VLAN would get its own subnet.
pub fn vlan_basics_lab() -> Topology {
    let mut t = Topology::new("VLAN 기본 실습");
    let sw1 = t.add_device(DeviceKind::Switch, 312.0, 216.0);
    let sw2 = t.add_device(DeviceKind::Switch, 648.0, 216.0);
    let pcs = [
        ("PC10-1", 216.0, sw1, 0, "192.168.1.11"),
        ("PC20-1", 408.0, sw1, 1, "192.168.1.21"),
        ("PC10-2", 552.0, sw2, 0, "192.168.1.12"),
        ("PC20-2", 744.0, sw2, 1, "192.168.1.22"),
    ];

    for (sw, name) in [(sw1, "SW1"), (sw2, "SW2")] {
        t.rename_device(sw, name);
        let hostname = format!("hostname {name}");
        type_lines(
            &mut t,
            sw,
            &[
                "enable",
                "configure terminal",
                &hostname,
                "spanning-tree mode rapid-pvst",
                "vlan 10",
                "name VLAN10",
                "vlan 20",
                "name VLAN20",
                "interface FastEthernet0/1",
                "switchport mode access",
                "switchport access vlan 10",
                "interface FastEthernet0/2",
                "switchport mode access",
                "switchport access vlan 20",
                "interface GigabitEthernet0/1",
                "switchport mode trunk",
                "end",
                "write memory",
            ],
        );
    }

    let ep = |device, iface| Endpoint { device, iface };
    t.connect(ep(sw1, SWITCH_GI0_1), ep(sw2, SWITCH_GI0_1), CableChoice::Auto).expect("trunk cable");
    for (name, x, sw, port, ip) in pcs {
        let pc = t.add_device(DeviceKind::Pc, x, 408.0);
        t.rename_device(pc, name);
        t.set_pc_ip(pc, ip.parse().ok(), "255.255.255.0".parse().ok(), None).expect("pc address");
        t.connect(ep(pc, 0), ep(sw, port), CableChoice::Auto).expect("access cable");
    }

    let steps = [
        "VLAN 기본 실습 (라우터 없음, 모든 PC가 192.168.1.0/24)",
        "",
        "1. PC10-1을 더블클릭 → 명령 프롬프트에서 ping 192.168.1.12 (PC10-2)",
        "    → 성공: 같은 VLAN 10끼리는 트렁크를 건너서도 통신돼요.",
        "2. 같은 창에서 ping 192.168.1.21 (PC20-1)",
        "    → 실패: 주소는 같은 대역이지만 VLAN이 달라 ARP 요청이 닿지 않아요.",
        "3. 패킷 캡처를 켜고 다시 해 보면 ARP가 VLAN 10 포트로만 퍼지는 게 보여요.",
        "4. SW1 CLI에서 show vlan brief, show interfaces trunk로 설정을 확인해 보세요.",
        "",
        "VLAN끼리 통신하려면 라우터(또는 L3 스위치)가 필요해요.",
    ];
    t.add_note(72.0, 504.0, 816.0, 240.0, &steps.join("\n"));
    t
}

/// Index of `GigabitEthernet0/<n>` on a switch.
fn gi(n: usize) -> usize {
    SWITCH_GI0_1 + n - 1
}

/// Adds a PC with a fixed address, cabled to a switch port.
fn add_pc(t: &mut Topology, name: &str, x: f64, y: f64, ip: &str, gateway: Option<&str>, to: Endpoint) -> DeviceId {
    let pc = t.add_device(DeviceKind::Pc, x, y);
    t.rename_device(pc, name);
    t.set_pc_ip(pc, ip.parse().ok(), "255.255.255.0".parse().ok(), gateway.and_then(|g| g.parse().ok()))
        .expect("pc address");
    t.connect(Endpoint { device: pc, iface: 0 }, to, CableChoice::Auto).expect("pc cable");
    pc
}

/// Adds a switch (layer 2 or 3) whose canvas label is also its hostname,
/// and types its configuration.
fn add_switch(t: &mut Topology, kind: DeviceKind, name: &str, x: f64, y: f64, config: &[&str]) -> DeviceId {
    let sw = t.add_device(kind, x, y);
    t.rename_device(sw, name);
    let hostname = format!("hostname {name}");
    let mut lines = vec!["enable", "configure terminal", &hostname, "spanning-tree mode rapid-pvst"];
    lines.extend_from_slice(config);
    lines.extend_from_slice(&["end", "write memory"]);
    type_lines(t, sw, &lines);
    sw
}

/// EtherChannel between two layer 2 switches.
///
/// ```text
///   SW1 Gi0/1 ===== Gi0/1 SW2      Port-channel 1 (trunk)
///       Gi0/2 ===== Gi0/2          SW1 LACP active, SW2 passive
///   Fa0/1 |              | Fa0/1
///        PC1            PC2        VLAN 10, 192.168.10.0/24
/// ```
///
/// Without the bundle spanning tree would block one of the two links;
/// bundled, both carry traffic and losing one does not interrupt it.
pub fn lacp_l2_lab() -> Topology {
    let mut t = Topology::new("L2 LACP 실습");
    let common = |mode: &'static str| -> Vec<String> {
        vec![
            "vlan 10".into(),
            "name USERS".into(),
            "interface FastEthernet0/1".into(),
            "switchport mode access".into(),
            "switchport access vlan 10".into(),
            "interface GigabitEthernet0/1".into(),
            format!("channel-group 1 mode {mode}"),
            "interface GigabitEthernet0/2".into(),
            format!("channel-group 1 mode {mode}"),
            "interface port-channel 1".into(),
            "description to peer switch".into(),
            "switchport mode trunk".into(),
        ]
    };
    let sw1_cfg = common("active");
    let sw2_cfg = common("passive");
    let sw1 = add_switch(&mut t, DeviceKind::Switch, "SW1", 312.0, 192.0, &sw1_cfg.iter().map(String::as_str).collect::<Vec<_>>());
    let sw2 = add_switch(&mut t, DeviceKind::Switch, "SW2", 648.0, 192.0, &sw2_cfg.iter().map(String::as_str).collect::<Vec<_>>());
    let ep = |device, iface| Endpoint { device, iface };
    for n in [1, 2] {
        t.connect(ep(sw1, gi(n)), ep(sw2, gi(n)), CableChoice::Auto).expect("channel cable");
    }
    add_pc(&mut t, "PC1", 312.0, 360.0, "192.168.10.11", None, ep(sw1, 0));
    add_pc(&mut t, "PC2", 648.0, 360.0, "192.168.10.12", None, ep(sw2, 0));

    let steps = [
        "L2 LACP (EtherChannel) 실습",
        "SW1(active) ↔ SW2(passive): Gi0/1, Gi0/2 두 줄을 Port-channel 1(트렁크)로 묶었어요.",
        "PC1 192.168.10.11, PC2 192.168.10.12 (둘 다 VLAN 10)",
        "",
        "1. 패킷 캡처를 켜고 LACP만 보면 3초마다 LACPDU가 오가요.",
        "2. SW1 CLI: show etherchannel summary → Po1(SU), Gi0/1(P) Gi0/2(P) 이면 묶인 상태",
        "   show lacp neighbor → 상대 SW2가 passive(SP), bndl",
        "3. show spanning-tree → 두 포트 대신 Po1 하나만 보이고 막힌(BLK) 포트가 없어요.",
        "4. PC1에서 ping 192.168.10.12 → 성공",
        "5. 장애: SW1에서 conf t → interface g0/1 → shutdown 후 PC1에서 ping -t 192.168.10.12",
        "   → Gi0/2로 계속 통신. no shutdown으로 복구 (ping -t는 Ctrl+C로 멈춤)",
        "6. 협상: SW1의 g0/1, g0/2를 channel-group 1 mode passive로 바꾸면 passive끼리라",
        "   묶이지 않아요(I 표시). show spanning-tree에서 한 줄이 BLK. 다시 active로 복구",
    ];
    t.add_note(72.0, 456.0, 840.0, 300.0, &steps.join("\n"));
    t
}

/// Inter-VLAN routing on a layer 3 switch with SVIs.
///
/// ```text
///                 L3SW1 (ip routing)        Fa0/1 (VLAN 30)
///      SVIs Vlan10 .10.1  Vlan20 .20.1  ------------------- PC30 (DHCP)
///           Vlan30 .30.1  | Gi0/1 trunk
///                         | Gi0/1 trunk
///                        SW1 (layer 2)
///                 Fa0/1 /     \ Fa0/2
///                 PC10            PC20
///          192.168.10.11      192.168.20.11
/// ```
pub fn l3_svi_lab() -> Topology {
    let mut t = Topology::new("L3 스위치 SVI 실습");
    let l3 = add_switch(
        &mut t,
        DeviceKind::L3Switch,
        "L3SW1",
        480.0,
        120.0,
        &[
            "ip routing",
            "vlan 10",
            "name SALES",
            "vlan 20",
            "name DEV",
            "vlan 30",
            "name MGMT",
            "interface GigabitEthernet0/1",
            "switchport mode trunk",
            "interface FastEthernet0/1",
            "switchport mode access",
            "switchport access vlan 30",
            "interface vlan 10",
            "description SALES gateway",
            "ip address 192.168.10.1 255.255.255.0",
            "interface vlan 20",
            "description DEV gateway",
            "ip address 192.168.20.1 255.255.255.0",
            "interface vlan 30",
            "description MGMT gateway",
            "ip address 192.168.30.1 255.255.255.0",
            "exit",
            "ip dhcp excluded-address 192.168.30.1 192.168.30.9",
            "ip dhcp pool MGMT",
            "network 192.168.30.0 255.255.255.0",
            "default-router 192.168.30.1",
        ],
    );
    let sw1 = add_switch(
        &mut t,
        DeviceKind::Switch,
        "SW1",
        480.0,
        288.0,
        &[
            "vlan 10",
            "name SALES",
            "vlan 20",
            "name DEV",
            "interface FastEthernet0/1",
            "switchport mode access",
            "switchport access vlan 10",
            "interface FastEthernet0/2",
            "switchport mode access",
            "switchport access vlan 20",
            "interface GigabitEthernet0/1",
            "switchport mode trunk",
        ],
    );
    let ep = |device, iface| Endpoint { device, iface };
    t.connect(ep(l3, gi(1)), ep(sw1, gi(1)), CableChoice::Auto).expect("trunk cable");
    add_pc(&mut t, "PC10", 336.0, 432.0, "192.168.10.11", Some("192.168.10.1"), ep(sw1, 0));
    add_pc(&mut t, "PC20", 624.0, 432.0, "192.168.20.11", Some("192.168.20.1"), ep(sw1, 1));
    let pc30 = t.add_device(DeviceKind::Pc, 768.0, 120.0);
    t.rename_device(pc30, "PC30");
    t.set_pc_dhcp(pc30).expect("pc");
    t.connect(ep(pc30, 0), ep(l3, 0), CableChoice::Auto).expect("access cable");

    let steps = [
        "L3 스위치 SVI 실습 (VLAN 간 라우팅)",
        "L3SW1: ip routing + SVI(interface vlan)가 각 VLAN의 게이트웨이 .1 / SW1은 L2, Gi0/1 트렁크",
        "PC10 192.168.10.11, PC20 192.168.20.11 (고정 IP), PC30은 L3SW1의 DHCP로 주소를 받아요.",
        "",
        "1. L3SW1 CLI: show ip interface brief → Vlan10/20/30 up",
        "   show ip route → C 192.168.10.0/24 is directly connected, Vlan10 ...",
        "2. PC10에서 ping 192.168.20.11 → 성공 (L3SW1이 VLAN 10 → 20 라우팅)",
        "3. PC30에서 ipconfig로 받은 주소 확인 → PC10에서 tracert <그 주소> (첫 홉 192.168.10.1)",
        "4. L3SW1에서 show arp, show ip dhcp binding, show running-config로 설정 확인",
        "5. 실험: L3SW1 conf t → no ip routing → PC10→PC20 ping 실패, ip routing으로 복구",
        "6. 실험: interface vlan 20 → shutdown → PC20이 게이트웨이를 잃어요. no shutdown으로 복구",
    ];
    t.add_note(48.0, 528.0, 864.0, 264.0, &steps.join("\n"));
    t
}

/// HSRP between two layer 3 switches, with load sharing: DSW1 is active
/// for VLAN 10, DSW2 for VLAN 20, each the standby of the other.
///
/// ```text
///        DSW1 Gi0/2 ======= Gi0/2 DSW2        (all links trunks)
///     Gi0/1 \                     / Gi0/1
///      Gi0/1 \                   / Gi0/2
///               ASW1 (layer 2)
///          Fa0/1 /        \ Fa0/2
///             PC10          PC20
///  VLAN 10: .2 DSW1 (pri 110), .3 DSW2, virtual .1
///  VLAN 20: .2 DSW1, .3 DSW2 (pri 110), virtual .1
/// ```
pub fn l3_hsrp_lab() -> Topology {
    let mut t = Topology::new("L3 스위치 HSRP 실습");
    // STP root of each VLAN = its HSRP active switch, so frames to the
    // gateway take the direct path (VLAN 10 -> DSW1, VLAN 20 -> DSW2).
    let dist = |me: u8, pri10: u8, pri20: u8, root10: &str, root20: &str| -> Vec<String> {
        vec![
            "ip routing".into(),
            format!("spanning-tree vlan 10 root {root10}"),
            format!("spanning-tree vlan 20 root {root20}"),
            "vlan 10".into(),
            "name USERS".into(),
            "vlan 20".into(),
            "name SERVERS".into(),
            "interface GigabitEthernet0/1".into(),
            "switchport mode trunk".into(),
            "interface GigabitEthernet0/2".into(),
            "switchport mode trunk".into(),
            "interface vlan 10".into(),
            format!("ip address 192.168.10.{me} 255.255.255.0"),
            "standby 10 ip 192.168.10.1".into(),
            format!("standby 10 priority {pri10}"),
            "standby 10 preempt".into(),
            "interface vlan 20".into(),
            format!("ip address 192.168.20.{me} 255.255.255.0"),
            "standby 20 ip 192.168.20.1".into(),
            format!("standby 20 priority {pri20}"),
            "standby 20 preempt".into(),
        ]
    };
    let d1 = dist(2, 110, 100, "primary", "secondary");
    let d2 = dist(3, 100, 110, "secondary", "primary");
    let dsw1 = add_switch(&mut t, DeviceKind::L3Switch, "DSW1", 288.0, 120.0, &d1.iter().map(String::as_str).collect::<Vec<_>>());
    let dsw2 = add_switch(&mut t, DeviceKind::L3Switch, "DSW2", 672.0, 120.0, &d2.iter().map(String::as_str).collect::<Vec<_>>());
    let asw1 = add_switch(
        &mut t,
        DeviceKind::Switch,
        "ASW1",
        480.0,
        288.0,
        &[
            "vlan 10",
            "name USERS",
            "vlan 20",
            "name SERVERS",
            "interface FastEthernet0/1",
            "switchport mode access",
            "switchport access vlan 10",
            "interface FastEthernet0/2",
            "switchport mode access",
            "switchport access vlan 20",
            "interface GigabitEthernet0/1",
            "switchport mode trunk",
            "interface GigabitEthernet0/2",
            "switchport mode trunk",
        ],
    );
    let ep = |device, iface| Endpoint { device, iface };
    for (a, b) in [(ep(dsw1, gi(2)), ep(dsw2, gi(2))), (ep(dsw1, gi(1)), ep(asw1, gi(1))), (ep(dsw2, gi(1)), ep(asw1, gi(2)))] {
        t.connect(a, b, CableChoice::Auto).expect("trunk cable");
    }
    add_pc(&mut t, "PC10", 360.0, 432.0, "192.168.10.11", Some("192.168.10.1"), ep(asw1, 0));
    add_pc(&mut t, "PC20", 600.0, 432.0, "192.168.20.11", Some("192.168.20.1"), ep(asw1, 1));

    let steps = [
        "L3 스위치 HSRP 실습 (게이트웨이 이중화)",
        "DSW1·DSW2 = L3 스위치, ASW1 = L2 스위치. PC의 게이트웨이는 가상 IP .1",
        "VLAN 10은 DSW1이 Active(우선순위 110), VLAN 20은 DSW2가 Active(110) → 부하 분산",
        "스패닝 트리도 VLAN별로 맞춰 둠: VLAN 10 루트 = DSW1, VLAN 20 루트 = DSW2 (spanning-tree vlan N root primary)",
        "→ ASW1은 VLAN 10은 DSW2 쪽, VLAN 20은 DSW1 쪽 링크를 막아서(BLK) 게이트웨이로 가는 길이 우회 없이 직결돼요.",
        "※ 작업공간을 연 뒤 약 10초가 지나야 Active/Standby가 정해져요.",
        "",
        "1. DSW1 CLI: show standby brief → Vl10 Active / Vl20 Standby (DSW2는 반대)",
        "2. PC10에서 ping 192.168.20.11 → 성공 / arp -a → 192.168.10.1 = 0000.0c07.ac0a (가상 MAC)",
        "3. 패킷 캡처 → HSRP 필터: 3초마다 Hello, Active는 가상 MAC에서 보내요.",
        "4. 장애 전환: PC10에서 ping -t 192.168.20.11 실행해 두고",
        "   DSW1 conf t → interface vlan 10 → shutdown",
        "   → 약 10초 뒤 DSW2에 %HSRP-6-STATECHANGE: Vlan10 Grp 10 state Standby -> Active, ping 다시 성공",
        "5. 복구: DSW1 interface vlan 10 → no shutdown → preempt라 DSW1이 다시 Active (Coup 패킷)",
        "6. STP 확인: ASW1에서 show spanning-tree vlan 10 / vlan 20 → Gi0/1, Gi0/2 중 BLK(Altn)인 포트가 VLAN마다 달라요.",
        "   DSW1에서 show spanning-tree vlan 10 → This bridge is the root",
    ];
    t.add_note(48.0, 528.0, 864.0, 324.0, &steps.join("\n"));
    t
}

/// Three layer 2 switches in a triangle, with a different spanning tree
/// root per VLAN.
///
/// ```text
///               SW1 (root of VLAN 10)
///        Gi0/1 /     \ Gi0/2
///          Gi0/1     Gi0/2
///   SW2 (root of VLAN 20) Gi0/2 ---- Gi0/1 SW3
/// ```
///
/// With one tree for all VLANs the same link would be idle for both; with
/// PVST+ SW3 blocks the link to SW2 in VLAN 10 and the link to SW1 in
/// VLAN 20, so each uplink carries one VLAN.
pub fn pvst_lab() -> Topology {
    let mut t = Topology::new("VLAN별 스패닝 트리 실습");
    let base = |root10: &'static str, root20: &'static str| -> Vec<String> {
        let mut lines: Vec<String> = vec![
            "vlan 10".into(),
            "name SALES".into(),
            "vlan 20".into(),
            "name DEV".into(),
            "interface FastEthernet0/1".into(),
            "switchport mode access".into(),
            "interface GigabitEthernet0/1".into(),
            "switchport mode trunk".into(),
            "interface GigabitEthernet0/2".into(),
            "switchport mode trunk".into(),
            "exit".into(),
        ];
        for (vlan, root) in [(10, root10), (20, root20)] {
            if !root.is_empty() {
                lines.push(format!("spanning-tree vlan {vlan} root {root}"));
            }
        }
        lines
    };
    let with_access = |mut lines: Vec<String>, vlan: u16| {
        lines.insert(6, format!("switchport access vlan {vlan}"));
        lines
    };
    let sw1 = add_switch(&mut t, DeviceKind::Switch, "SW1", 480.0, 96.0, &with_access(base("primary", "secondary"), 20).iter().map(String::as_str).collect::<Vec<_>>());
    let sw2 = add_switch(&mut t, DeviceKind::Switch, "SW2", 240.0, 288.0, &with_access(base("secondary", "primary"), 10).iter().map(String::as_str).collect::<Vec<_>>());
    let sw3 = add_switch(&mut t, DeviceKind::Switch, "SW3", 720.0, 288.0, &with_access(base("", ""), 10).iter().map(String::as_str).collect::<Vec<_>>());
    let ep = |device, iface| Endpoint { device, iface };
    for (a, b) in [(ep(sw1, gi(1)), ep(sw2, gi(1))), (ep(sw2, gi(2)), ep(sw3, gi(1))), (ep(sw3, gi(2)), ep(sw1, gi(2)))] {
        t.connect(a, b, CableChoice::Auto).expect("trunk cable");
    }
    add_pc(&mut t, "PC20-1", 480.0, 0.0, "192.168.20.11", None, ep(sw1, 0));
    add_pc(&mut t, "PC10-2", 240.0, 432.0, "192.168.10.12", None, ep(sw2, 0));
    add_pc(&mut t, "PC10-3", 720.0, 432.0, "192.168.10.13", None, ep(sw3, 0));

    let steps = [
        "VLAN별 스패닝 트리 실습 (PVST+, Rapid-PVST+)",
        "VLAN 10 루트 = SW1 (root primary), VLAN 20 루트 = SW2 (root primary). SW3는 우선순위를 건드리지 않았어요.",
        "※ 작업공간을 연 직후 몇 초는 포트 상태가 정해지는 중이에요.",
        "",
        "1. SW3 CLI: show spanning-tree vlan 10 → Gi0/1 이 Altn BLK (SW2 쪽 링크가 막힘)",
        "   show spanning-tree vlan 20 → 이번엔 Gi0/2 가 Altn BLK (SW1 쪽 링크가 막힘)",
        "   → 같은 트렁크 포트라도 VLAN마다 역할이 달라요. show interfaces trunk 마지막 표로도 확인.",
        "2. SW1: show spanning-tree vlan 10 → This bridge is the root, Priority 24586 (24576 + VLAN 10)",
        "3. 루트 바꾸기: SW3 conf t → spanning-tree vlan 10 root primary → SW3가 VLAN 10 루트가 되고 BLK 포트가 바뀜",
        "   spanning-tree vlan 10 priority 4096 (4096 단위만 가능), no spanning-tree vlan 10 root 로 되돌림",
        "4. 장애: SW1 Gi0/1 에 shutdown → VLAN 10 은 SW3 를 거쳐 우회, VLAN 20 은 영향 없음 (RSTP는 즉시 전환)",
        "5. PC10-2 에서 ping 192.168.10.13 → 성공 (같은 VLAN 10), 패킷 캡처 STP 필터로 VLAN마다 BPDU가 따로 나가는 걸 볼 수 있어요.",
    ];
    t.add_note(48.0, 528.0, 912.0, 300.0, &steps.join("\n"));
    t
}

/// Two layer 3 switches joined by a routed port link running OSPF.
///
/// ```text
///   PC10 -- Fa0/1 [DSW1] Gi0/1 ===== Gi0/1 [DSW2] Fa0/1 -- PC20
///   VLAN 10 192.168.10.0/24   10.0.12.1/30  .2/30   VLAN 20 192.168.20.0/24
///                 `no switchport` on both Gi0/1 (routed ports)
/// ```
///
/// The link between the switches is a plain routed port with an IP
/// address, not a VLAN trunk: no spanning tree, no SVI. OSPF area 0 runs
/// over it and the two user VLANs.
pub fn l3_routed_port_lab() -> Topology {
    let mut t = Topology::new("L3 스위치 routed port 실습");
    let dist = |me: u8, vlan: u8, vlan_name: &str| -> Vec<String> {
        vec![
            "ip routing".into(),
            format!("vlan {vlan}0"),
            format!("name {vlan_name}"),
            "interface FastEthernet0/1".into(),
            "switchport mode access".into(),
            format!("switchport access vlan {vlan}0"),
            "interface GigabitEthernet0/1".into(),
            "no switchport".into(),
            "description routed link".into(),
            format!("ip address 10.0.12.{me} 255.255.255.252"),
            "no shutdown".into(),
            format!("interface vlan {vlan}0"),
            format!("ip address 192.168.{vlan}0.1 255.255.255.0"),
            "exit".into(),
            "router ospf 1".into(),
            "network 10.0.12.0 0.0.0.3 area 0".into(),
            format!("network 192.168.{vlan}0.0 0.0.0.255 area 0"),
            "exit".into(),
        ]
    };
    let d1 = dist(1, 1, "USERS10");
    let d2 = dist(2, 2, "USERS20");
    let dsw1 = add_switch(&mut t, DeviceKind::L3Switch, "DSW1", 288.0, 168.0, &d1.iter().map(String::as_str).collect::<Vec<_>>());
    let dsw2 = add_switch(&mut t, DeviceKind::L3Switch, "DSW2", 672.0, 168.0, &d2.iter().map(String::as_str).collect::<Vec<_>>());
    let ep = |device, iface| Endpoint { device, iface };
    t.connect(ep(dsw1, gi(1)), ep(dsw2, gi(1)), CableChoice::Auto).expect("routed link");
    add_pc(&mut t, "PC10", 288.0, 336.0, "192.168.10.11", Some("192.168.10.1"), ep(dsw1, 0));
    add_pc(&mut t, "PC20", 672.0, 336.0, "192.168.20.11", Some("192.168.20.1"), ep(dsw2, 0));

    let steps = [
        "L3 스위치 routed port 실습 (no switchport)",
        "DSW1·DSW2의 Gi0/1은 `no switchport`로 만든 라우티드 포트이고 IP(10.0.12.0/30)가 직접 붙어 있어요.",
        "VLAN·SVI·트렁크 없이 포인트-투-포인트 링크로 쓰고, OSPF area 0이 이 링크와 두 사용자 VLAN 위에서 돌아요.",
        "※ OSPF 이웃이 맺어지기까지 약 40초 걸려요.",
        "",
        "1. DSW1 CLI: show ip interface brief → GigabitEthernet0/1 이 10.0.12.1 로 표시",
        "   show interfaces status → Gi0/1 의 Vlan 열이 routed",
        "   show running-config → interface GigabitEthernet0/1 에 no switchport + ip address",
        "2. show ip ospf neighbor → DSW2 와 FULL, show ip route → O 192.168.20.0/24 via 10.0.12.2",
        "3. PC10에서 ping 192.168.20.11 → 성공 (첫 ARP 때 1~2개 손실 가능)",
        "4. 패킷 캡처를 켜면 routed 포트에는 VLAN 태그도 STP BPDU도 없이 OSPF Hello 만 오가요.",
        "5. ACL: DSW1 conf t → ip access-list extended NO20 → deny ip 192.168.10.0 0.0.0.255 192.168.20.0 0.0.0.255 → permit ip any any",
        "   interface GigabitEthernet0/1 → ip access-group NO20 out → PC10 의 ping 이 막힘 (no ip access-group NO20 out 로 해제)",
        "6. 되돌리기: interface GigabitEthernet0/1 → switchport → 다시 스위치 포트(ip 설정은 사라짐)",
    ];
    t.add_note(48.0, 480.0, 864.0, 300.0, &steps.join("\n"));
    t
}

/// Two layer 3 switches joined by an LACP EtherChannel trunk, routing to
/// each other over a transit VLAN.
///
/// ```text
///   DSW1 Gi0/1 ===== Gi0/1 DSW2       Port-channel 1, LACP active/active,
///        Gi0/2 ===== Gi0/2            trunk; VLAN 99 10.0.99.0/24 SVIs
///   Fa0/1 |               | Fa0/1
///        PC1             PC2
///   VLAN 10 .10.11    VLAN 20 .20.11
/// ```
pub fn l3_lacp_lab() -> Topology {
    let mut t = Topology::new("L3 스위치 LACP 실습");
    let dist = |vlan: u8, me: u8, peer: u8, remote: u8| -> Vec<String> {
        vec![
            "ip routing".into(),
            format!("vlan {vlan}"),
            "vlan 99".into(),
            "name TRANSIT".into(),
            "interface FastEthernet0/1".into(),
            "switchport mode access".into(),
            format!("switchport access vlan {vlan}"),
            "interface GigabitEthernet0/1".into(),
            "channel-group 1 mode active".into(),
            "interface GigabitEthernet0/2".into(),
            "channel-group 1 mode active".into(),
            "interface port-channel 1".into(),
            "switchport mode trunk".into(),
            format!("interface vlan {vlan}"),
            format!("ip address 192.168.{vlan}.1 255.255.255.0"),
            "interface vlan 99".into(),
            format!("ip address 10.0.99.{me} 255.255.255.0"),
            "exit".into(),
            format!("ip route 192.168.{remote}.0 255.255.255.0 10.0.99.{peer}"),
        ]
    };
    let d1 = dist(10, 1, 2, 20);
    let d2 = dist(20, 2, 1, 10);
    let dsw1 = add_switch(&mut t, DeviceKind::L3Switch, "DSW1", 312.0, 168.0, &d1.iter().map(String::as_str).collect::<Vec<_>>());
    let dsw2 = add_switch(&mut t, DeviceKind::L3Switch, "DSW2", 648.0, 168.0, &d2.iter().map(String::as_str).collect::<Vec<_>>());
    let ep = |device, iface| Endpoint { device, iface };
    for n in [1, 2] {
        t.connect(ep(dsw1, gi(n)), ep(dsw2, gi(n)), CableChoice::Auto).expect("channel cable");
    }
    add_pc(&mut t, "PC1", 312.0, 336.0, "192.168.10.11", Some("192.168.10.1"), ep(dsw1, 0));
    add_pc(&mut t, "PC2", 648.0, 336.0, "192.168.20.11", Some("192.168.20.1"), ep(dsw2, 0));

    let steps = [
        "L3 스위치 LACP 실습 (L3 스위치 사이 EtherChannel + 라우팅)",
        "DSW1 ↔ DSW2: Gi0/1, Gi0/2를 Port-channel 1(LACP active↔active, 트렁크)로 묶고",
        "VLAN 99 SVI(10.0.99.1 / .2)와 정적 경로로 서로 라우팅. PC1은 VLAN 10, PC2는 VLAN 20",
        "",
        "1. DSW1 CLI: show etherchannel summary → Po1(SU) Gi0/1(P) Gi0/2(P)",
        "   show lacp neighbor → 상대 DSW2가 active(SA), bndl",
        "2. show ip route → S 192.168.20.0/24 [1/0] via 10.0.99.2",
        "3. PC1에서 ping 192.168.20.11 → 성공 (PC1 → DSW1 → Po1 → DSW2 → PC2)",
        "4. PC1에서 tracert 192.168.20.11 → 192.168.10.1 → 10.0.99.2 → 192.168.20.11",
        "5. 장애: PC1에서 ping -t 192.168.20.11 실행해 두고 DSW1 interface g0/2 → shutdown",
        "   → ping 계속 성공 (Po1은 Gi0/1로 유지), show etherchannel summary에 Gi0/2(D)",
        "6. 두 포트 모두 shutdown하면 Vlan99가 down되고 경로가 사라져요. no shutdown으로 복구",
    ];
    t.add_note(72.0, 456.0, 840.0, 288.0, &steps.join("\n"));
    t
}

fn type_lines(t: &mut Topology, device: DeviceId, lines: &[&str]) {
    for line in lines {
        t.console_input(device, line);
    }
}

/// Runs the simulated clock forward in 10 ms steps.
pub fn run_for(t: &mut Topology, ms: u64) {
    let end = t.now_ms() + ms;
    while t.now_ms() < end {
        let step = t.now_ms() + 10;
        t.advance_to(step);
    }
}
