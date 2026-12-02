//! Ready-made practice topologies.

use crate::device::DeviceKind;
use crate::topology::{CableChoice, Endpoint, Topology};
use crate::DeviceId;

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
