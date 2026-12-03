//! Practice labs for device management: Telnet and SSH (VTY lines, local
//! users, access-class), the console cable, SNMP and syslog.

use super::routing::{add_router, cable, ep, note};
use super::{add_switch, gi};
use crate::device::DeviceKind;
use crate::services::Services;
use crate::topology::{CableChoice, Endpoint, Topology, CONSOLE_PORT};
use crate::DeviceId;
use std::net::Ipv4Addr;

fn ip(text: &str) -> Ipv4Addr {
    text.parse().expect("lab address")
}

fn add_host(t: &mut Topology, kind: DeviceKind, name: &str, x: f64, y: f64, addr: &str, to: Endpoint) -> DeviceId {
    let pc = t.add_device(kind, x, y);
    t.rename_device(pc, name);
    t.set_host_ip(pc, Some(ip(addr)), Some(ip("255.255.255.0")), Some(ip("192.168.1.1")), None).expect("address");
    t.connect(ep(pc, 0), to, CableChoice::Auto).expect("cable");
    pc
}

fn console_cable(t: &mut Topology, pc: DeviceId, device: DeviceId) {
    t.connect(ep(pc, CONSOLE_PORT), ep(device, CONSOLE_PORT), CableChoice::Console).expect("console cable");
}

/// Remote access: R1 with SSH only, SW1 managed over Telnet on VLAN 1,
/// and a console cable from ADMIN to R1.
///
/// ```text
///                R1 Gi0/0 192.168.1.1   (SSH, login local, access-class 10)
///                 |
///  ADMIN .10 ── SW1 ── GUEST .50          SW1 Vlan1 192.168.1.2 (Telnet)
///    └── console cable ──> R1
/// ```
pub fn remote_access_lab() -> Topology {
    let mut t = Topology::new("원격 접속(Telnet/SSH/콘솔) 실습");
    let r1 = add_router(
        &mut t,
        "R1",
        480.0,
        72.0,
        &[
            "interface GigabitEthernet0/0",
            "ip address 192.168.1.1 255.255.255.0",
            "no shutdown",
            "exit",
            "enable secret class",
            "username admin privilege 15 secret cisco123",
            "username user secret user123",
            "ip domain-name topolio.lab",
            "crypto key generate rsa modulus 2048",
            "ip ssh version 2",
            "access-list 10 permit 192.168.1.10",
            "banner motd #R1 - authorized access only#",
            "line con 0",
            "password console",
            "login",
            "exit",
            "line vty 0 4",
            "login local",
            "transport input ssh",
            "access-class 10 in",
            "exec-timeout 10 0",
            "exit",
        ],
    );
    let sw = add_switch(
        &mut t,
        DeviceKind::Switch,
        "SW1",
        480.0,
        216.0,
        &[
            "interface vlan 1",
            "ip address 192.168.1.2 255.255.255.0",
            "no shutdown",
            "exit",
            "ip default-gateway 192.168.1.1",
            "enable secret class",
            "line vty 0 4",
            "password telnet",
            "login",
            "transport input telnet",
            "exit",
        ],
    );
    cable(&mut t, ep(r1, 0), ep(sw, gi(1)));
    let admin = add_host(&mut t, DeviceKind::Pc, "ADMIN", 240.0, 216.0, "192.168.1.10", ep(sw, 0));
    add_host(&mut t, DeviceKind::Pc, "GUEST", 720.0, 216.0, "192.168.1.50", ep(sw, 1));
    console_cable(&mut t, admin, r1);
    note(
        &mut t,
        312.0,
        &[
            "원격 접속 실습 - Telnet, SSH, 콘솔 케이블 (모두 시뮬레이션 안에서만 동작)",
            "R1: SSH만 허용 (transport input ssh, login local, access-class 10 = ADMIN만). 사용자 admin/cisco123 (privilege 15), user/user123",
            "SW1: 관리 주소 Vlan1 192.168.1.2, Telnet 비밀번호 telnet, enable secret class",
            "",
            "1. ADMIN 명령 프롬프트: ssh -l admin 192.168.1.1 → Password: cisco123 → 바로 R1# (privilege 15)",
            "   show users, show ssh, exit. 이벤트 목록에서 SSH 패킷은 'Encrypted packet'으로만 보여요",
            "2. ADMIN: telnet 192.168.1.1 → % Connection refused (R1은 SSH만 허용)",
            "3. ADMIN: telnet 192.168.1.2 → Password: telnet → SW1> enable (class) → show running-config",
            "   캡처 필터 TELNET: 입력한 비밀번호가 Telnet Data에 그대로 보여요 (평문 전송)",
            "4. GUEST: ssh -l admin 192.168.1.1 → 거부 (access-class 10). R1 show logging에 %SEC_LOGIN-4-REFUSED",
            "5. ADMIN을 열고 Terminal 탭 → 콘솔 케이블로 R1 CLI. exit 후 Enter → line con 0 비밀번호 console",
            "6. ssh -l user 192.168.1.1 → R1> (privilege 1) → enable → class",
        ],
    );
    t
}

/// SNMP and syslog: R1 and SW1 send logs to SRV (syslog + NTP) and
/// answer SNMP from the NMS PC's MIB browser.
///
/// ```text
///                R1 Gi0/0 192.168.1.1  (snmp public RO / private RW, logging host .100)
///                 |
///   NMS .10 ── SW1 (Vlan1 .2) ── SRV .100 (Syslog, NTP)
/// ```
pub fn snmp_syslog_lab() -> Topology {
    let mut t = Topology::new("SNMP와 Syslog 실습");
    let r1 = add_router(
        &mut t,
        "R1",
        480.0,
        72.0,
        &[
            "interface GigabitEthernet0/0",
            "ip address 192.168.1.1 255.255.255.0",
            "no shutdown",
            "interface GigabitEthernet0/1",
            "description unused uplink",
            "exit",
            "ntp server 192.168.1.100",
            "clock timezone KST 9",
            "service timestamps log datetime msec",
            "logging host 192.168.1.100",
            "logging trap informational",
            "snmp-server community public RO",
            "snmp-server community private RW",
            "snmp-server location Seoul-Lab-Rack1",
            "snmp-server contact netadmin@topolio.lab",
        ],
    );
    let sw = add_switch(
        &mut t,
        DeviceKind::Switch,
        "SW1",
        480.0,
        216.0,
        &[
            "interface vlan 1",
            "ip address 192.168.1.2 255.255.255.0",
            "no shutdown",
            "exit",
            "ip default-gateway 192.168.1.1",
            "logging host 192.168.1.100",
            "snmp-server community public RO",
        ],
    );
    cable(&mut t, ep(r1, 0), ep(sw, gi(1)));
    add_host(&mut t, DeviceKind::Pc, "NMS", 240.0, 216.0, "192.168.1.10", ep(sw, 0));
    let srv = add_host(&mut t, DeviceKind::Server, "SRV", 720.0, 216.0, "192.168.1.100", ep(sw, 1));
    let mut services = Services::new_server();
    services.http.enabled = false;
    services.ntp.enabled = true;
    services.syslog.enabled = true;
    t.set_services(srv, services).expect("services");
    note(
        &mut t,
        312.0,
        &[
            "SNMP와 Syslog 실습 (UDP 161 / 514, 모두 시뮬레이션 안에서만 동작)",
            "R1: snmp-server community public RO, private RW, logging host 192.168.1.100, ntp server 192.168.1.100",
            "SW1: 관리 주소 Vlan1 192.168.1.2, community public RO, logging host 192.168.1.100",
            "",
            "1. NMS를 열고 MIB 브라우저 탭: 대상 192.168.1.1, 커뮤니티 public, sysName.0 Get → R1",
            "2. ifTable Walk → 인터페이스 이름, 상태(up(1)/down(2)), MAC. ipAddrTable Walk → 주소 목록",
            "3. Set: sysName.0 = CORE-R1 을 public으로 → noAccess 오류(RO). private로 하면 R1의 hostname이 바뀌어요",
            "4. 커뮤니티를 틀리게 → 응답 없음(timeout). R1 show snmp의 Unknown community name 증가",
            "5. SRV를 열고 Services → SYSLOG: R1에서 conf t → end 하면 %SYS-5-CONFIG_I가 NTP 시각과 함께 쌓여요",
            "6. R1 interface g0/1 → no shutdown / shutdown → %LINK-3-UPDOWN, %LINEPROTO 메시지 전송",
            "7. logging trap warnings로 바꾸면 5(notifications) 이하만... 즉 CONFIG_I(5)는 더 이상 전송되지 않아요",
            "8. 캡처 필터 SNMP / SYSLOG: 커뮤니티 문자열과 로그 내용이 평문으로 보여요",
        ],
    );
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lab::firewall::{add_firewall, FW1_CONFIG};
    use crate::lab::firewall::tests::{console, id};
    use crate::lab::run_for;
    use crate::pc::{SnmpOp, SnmpRequest, SnmpResult};
    use crate::{PacketKind, SimEvent};

    /// Types a line on a PC and returns what its console printed.
    fn pc(t: &mut Topology, dev: DeviceId, line: &str) -> String {
        console(t, dev, line, 6000)
    }

    fn prompt(t: &Topology, dev: DeviceId) -> String {
        t.console_snapshot(dev).unwrap().prompt
    }

    #[test]
    fn ssh_logs_in_with_a_local_user_and_telnet_is_refused() {
        let mut t = remote_access_lab();
        run_for(&mut t, 3000);
        let admin = id(&t, "ADMIN");
        t.drain_events();
        t.console_input(admin, "ssh -l admin 192.168.1.1");
        run_for(&mut t, 8000);
        assert_eq!(prompt(&t, admin), "Password: ");
        assert!(t.console_snapshot(admin).unwrap().hidden);
        let packets: Vec<_> = t.drain_events().into_iter().filter_map(|e| match e {
            SimEvent::Packet(p) => Some(p),
            _ => None,
        }).collect();
        assert!(packets.iter().any(|p| p.kind == PacketKind::Ssh && p.summary.contains("Key Exchange Init")));
        let out = pc(&mut t, admin, "cisco123");
        assert!(out.contains("authorized access only"), "{out}");
        assert_eq!(prompt(&t, admin), "R1#");
        let users = pc(&mut t, admin, "show users");
        assert!(users.contains("admin") && users.contains("192.168.1.10"), "{users}");
        let run = pc(&mut t, admin, "show running-config");
        assert!(run.contains("transport input ssh") && run.contains("username admin privilege 15 secret 5 $1$"), "{run}");
        let out = pc(&mut t, admin, "exit");
        assert!(out.contains("closed by foreign host"), "{out}");
        assert_eq!(prompt(&t, admin), "C:\\>");

        // Wrong password three times.
        pc(&mut t, admin, "ssh -l admin 192.168.1.1");
        for _ in 0..3 {
            pc(&mut t, admin, "nope");
        }
        assert_eq!(prompt(&t, admin), "C:\\>");
        let r1 = id(&t, "R1");
        let log = console(&mut t, r1, "show logging", 10);
        assert!(log.contains("LOGIN_FAILED") && log.contains("LOGIN_SUCCESS"), "{log}");

        let out = pc(&mut t, admin, "telnet 192.168.1.1");
        assert!(out.contains("Connection refused"), "{out}");
        let guest = id(&t, "GUEST");
        let out = pc(&mut t, guest, "ssh -l admin 192.168.1.1");
        assert!(out.contains("Connection refused"), "access-class: {out}");
    }

    #[test]
    fn telnet_to_a_layer2_switch_and_plaintext_on_the_wire() {
        let mut t = remote_access_lab();
        run_for(&mut t, 3000);
        let admin = id(&t, "ADMIN");
        let out = pc(&mut t, admin, "telnet 192.168.1.2");
        assert!(out.contains("Trying 192.168.1.2 ...Open") && out.contains("User Access Verification"), "{out}");
        t.drain_events();
        t.console_input(admin, "telnet");
        run_for(&mut t, 6000);
        let wire = t.drain_events().into_iter().any(|e| matches!(e, SimEvent::Packet(p) if p.kind == PacketKind::Telnet && p.summary.contains("telnet\\r\\n")));
        assert!(wire, "the password is visible in Telnet packets");
        assert_eq!(prompt(&t, admin), "SW1>");
        pc(&mut t, admin, "enable");
        pc(&mut t, admin, "class");
        assert_eq!(prompt(&t, admin), "SW1#");
        let brief = pc(&mut t, admin, "show ip interface brief");
        assert!(brief.contains("Vlan1") && brief.contains("192.168.1.2"), "{brief}");
        pc(&mut t, admin, "conf t");
        pc(&mut t, admin, "hostname ACCESS-SW");
        pc(&mut t, admin, "end");
        assert_eq!(prompt(&t, admin), "ACCESS-SW#");
        // The switch pings through its default gateway... and its own console stays idle.
        let sw = id(&t, "SW1");
        assert_eq!(prompt(&t, sw), "ACCESS-SW#");
        let out = pc(&mut t, admin, "exit");
        assert!(out.contains("closed by foreign host"), "{out}");
    }

    #[test]
    fn console_cable_reaches_the_router_and_line_con_asks_for_a_password() {
        let mut t = remote_access_lab();
        run_for(&mut t, 1000);
        let (admin, r1) = (id(&t, "ADMIN"), id(&t, "R1"));
        assert_eq!(t.terminal_target(admin), Some(r1));
        let view = t.view();
        assert!(view.links.iter().any(|l| l.cable == crate::CableType::Console && l.up));
        console(&mut t, r1, "end", 10);
        console(&mut t, r1, "exit", 10);
        let out = console(&mut t, r1, "", 10);
        assert!(out.contains("User Access Verification") || prompt(&t, r1) == "Password: ", "{out}");
        assert_eq!(prompt(&t, r1), "Password: ");
        console(&mut t, r1, "wrong", 10);
        console(&mut t, r1, "console", 10);
        assert_eq!(prompt(&t, r1), "R1>");
        // Saved and loaded, the console cable is still there.
        let mut loaded: Topology = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        loaded.after_load();
        assert_eq!(loaded.terminal_target(admin), Some(r1));
        // A console cable cannot join two routers or an Ethernet port.
        let r2 = loaded.add_device(DeviceKind::Router, 0.0, 0.0);
        assert!(loaded.connect(ep(r1, 1), ep(r2, CONSOLE_PORT), CableChoice::Console).is_err());
    }

    #[test]
    fn firewall_accepts_ssh_only_from_its_host_list() {
        let mut t = Topology::new("fw ssh");
        let mut config = FW1_CONFIG.to_vec();
        config.extend_from_slice(&[
            "username admin password fwpass privilege 15",
            "aaa authentication ssh console LOCAL",
            "domain-name topolio.lab",
            "crypto key generate rsa modulus 2048",
            "ssh 192.168.1.0 255.255.255.0 inside",
        ]);
        let fw = add_firewall(&mut t, "FW1", 0.0, 0.0, &config);
        let sw = add_switch(&mut t, DeviceKind::Switch, "SW", 0.0, 0.0, &[]);
        cable(&mut t, ep(fw, 0), ep(sw, gi(1)));
        let pc1 = add_host(&mut t, DeviceKind::Pc, "PC1", 0.0, 0.0, "192.168.1.10", ep(sw, 0));
        run_for(&mut t, 3000);
        let out = pc(&mut t, pc1, "telnet 192.168.1.1");
        assert!(out.contains("refused"), "{out}");
        pc(&mut t, pc1, "ssh -l admin 192.168.1.1");
        pc(&mut t, pc1, "fwpass");
        assert_eq!(prompt(&t, pc1), "FW1#");
        let conn = pc(&mut t, pc1, "show nameif");
        assert!(conn.contains("inside"), "{conn}");
        pc(&mut t, pc1, "exit");
        assert_eq!(prompt(&t, pc1), "C:\\>");
    }

    fn snmp(t: &mut Topology, dev: DeviceId, op: SnmpOp, target: &str, community: &str, oid: &str, value: Option<&str>) -> SnmpResult {
        t.drain_events();
        let request = SnmpRequest {
            target: ip(target),
            community: community.into(),
            op,
            oid: oid.into(),
            value: value.map(str::to_string),
        };
        t.snmp_request(dev, request).unwrap();
        for _ in 0..3000 {
            run_for(t, 10);
            for e in t.drain_events() {
                if let SimEvent::Snmp { device, result } = e {
                    if device == dev {
                        return result;
                    }
                }
            }
        }
        panic!("no SNMP result");
    }

    #[test]
    fn mib_browser_gets_walks_and_sets() {
        let mut t = snmp_syslog_lab();
        run_for(&mut t, 3000);
        let (nms, r1) = (id(&t, "NMS"), id(&t, "R1"));
        let r = snmp(&mut t, nms, SnmpOp::Get, "192.168.1.1", "public", "sysName.0", None);
        assert_eq!(r.error, None);
        assert_eq!(r.rows[0].value, "STRING: \"R1\"");
        assert_eq!(r.rows[0].name, "sysName.0");

        let r = snmp(&mut t, nms, SnmpOp::Walk, "192.168.1.1", "public", "ifDescr", None);
        assert!(r.rows.iter().any(|row| row.value.contains("GigabitEthernet0/0")), "{:?}", r.rows);
        assert!(r.rows.iter().all(|row| row.name.starts_with("ifDescr.")), "{:?}", r.rows);
        let r = snmp(&mut t, nms, SnmpOp::Walk, "192.168.1.1", "public", "system", None);
        assert!(r.rows.iter().any(|row| row.value.contains("Seoul-Lab-Rack1")), "{:?}", r.rows);

        let r = snmp(&mut t, nms, SnmpOp::Set, "192.168.1.1", "public", "sysName.0", Some("CORE-R1"));
        assert!(r.error.as_deref().unwrap_or("").contains("noAccess"), "{r:?}");
        let r = snmp(&mut t, nms, SnmpOp::Set, "192.168.1.1", "private", "sysName.0", Some("CORE-R1"));
        assert_eq!(r.error, None);
        assert!(prompt(&t, r1).starts_with("CORE-R1"));

        let r = snmp(&mut t, nms, SnmpOp::Get, "192.168.1.1", "wrong", "sysName.0", None);
        assert!(r.error.as_deref().unwrap_or("").contains("timeout"), "{r:?}");
        let stats = console(&mut t, r1, "show snmp", 10);
        assert!(stats.contains("Unknown community name") && !stats.contains(" 0 Unknown community name"), "{stats}");

        // The layer 2 switch answers on its management address.
        let r = snmp(&mut t, nms, SnmpOp::Get, "192.168.1.2", "public", "1.3.6.1.2.1.1.5.0", None);
        assert_eq!(r.rows[0].value, "STRING: \"SW1\"", "{r:?}");
    }

    #[test]
    fn syslog_server_collects_messages_with_ntp_time() {
        let mut t = snmp_syslog_lab();
        run_for(&mut t, 20_000);
        let (r1, srv) = (id(&t, "R1"), id(&t, "SRV"));
        t.drain_events();
        console(&mut t, r1, "conf t", 10);
        console(&mut t, r1, "interface g0/1", 10);
        console(&mut t, r1, "no shutdown", 10);
        console(&mut t, r1, "end", 5000);
        let entries = |t: &Topology| {
            t.view().devices.iter().find(|d| d.id == srv).unwrap().services.as_ref().unwrap().syslog.entries.clone()
        };
        let list = entries(&t);
        assert!(list.iter().any(|e| e.message.contains("%SYS-5-CONFIG_I") && e.host == ip("192.168.1.1")), "{list:?}");
        let year = crate::ntp::format_log_stamp(crate::ntp::wall_clock_ms(), false);
        let month = &year[..3];
        assert!(list.iter().any(|e| e.message.contains(&format!(": {month}")) && !e.message.contains(": *")), "NTP time: {list:?}");
        t.console_input(r1, "conf t");
        t.console_input(r1, "end");
        run_for(&mut t, 3000);
        let syslog = t.drain_events().into_iter().any(|e| matches!(e, SimEvent::Packet(p) if p.kind == PacketKind::Syslog && p.summary.contains("CONFIG_I")));
        assert!(syslog, "a syslog packet on the wire");

        // logging trap warnings: notifications (5) are no longer sent.
        console(&mut t, r1, "conf t", 10);
        console(&mut t, r1, "logging trap warnings", 10);
        let before = entries(&t).len();
        console(&mut t, r1, "end", 5000);
        assert_eq!(entries(&t).len(), before);
        let buffer = console(&mut t, r1, "show logging", 10);
        assert!(buffer.contains("Trap logging: level warnings") && buffer.contains("Logging to 192.168.1.100"), "{buffer}");

        // no logging console: the message leaves the console but still goes to the buffer.
        console(&mut t, r1, "conf t", 10);
        console(&mut t, r1, "no logging console", 10);
        let out = console(&mut t, r1, "end", 10);
        assert!(!out.contains("%SYS-5-CONFIG_I"), "{out}");
    }

    #[test]
    fn management_labs_survive_save_and_load() {
        for build in [remote_access_lab, snmp_syslog_lab] {
            let mut t = build();
            run_for(&mut t, 2000);
            let r1 = id(&t, "R1");
            let before = console(&mut t, r1, "show running-config", 10);
            let mut loaded: Topology = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
            loaded.after_load();
            console(&mut loaded, r1, "enable", 10);
            console(&mut loaded, r1, "class", 10);
            let after = console(&mut loaded, r1, "show running-config", 10);
            assert_eq!(before, after, "{}", t.name);
            let sw = id(&t, "SW1");
            let a = console(&mut t, sw, "show running-config", 10);
            console(&mut loaded, sw, "enable", 10);
            console(&mut loaded, sw, "class", 10);
            let b = console(&mut loaded, sw, "show running-config", 10);
            assert_eq!(a, b);
        }
    }
}
