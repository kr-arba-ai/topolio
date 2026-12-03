//! `show ...` outputs every IOS device has, formatted like IOS.

use super::IosDevice;
use crate::interface::Interface;
use std::collections::VecDeque;
use std::fmt::Write;

pub fn interfaces(ports: &[Interface], only: Option<usize>) -> String {
    let mut out = String::new();
    for (i, ifc) in ports.iter().enumerate() {
        if only.is_some_and(|o| o != i) {
            continue;
        }
        let state = if !ifc.admin_up {
            "administratively down, line protocol is down (disabled)"
        } else if ifc.err_disabled {
            "down, line protocol is down (err-disabled)"
        } else if ifc.oper_up {
            "up, line protocol is up (connected)"
        } else {
            "down, line protocol is down (notconnect)"
        };
        if let Some(tunnel) = &ifc.tunnel {
            let state = if !ifc.admin_up {
                "administratively down, line protocol is down"
            } else if ifc.oper_up {
                "up, line protocol is up"
            } else {
                "up, line protocol is down"
            };
            let _ = writeln!(out, "{} is {state}", ifc.name);
            out.push_str("  Hardware is Tunnel\n");
            if let Some(d) = &ifc.description {
                let _ = writeln!(out, "  Description: {d}");
            }
            if let Some(a) = ifc.addr {
                let _ = writeln!(out, "  Internet address is {}/{}", a.ip, a.prefix_len());
            }
            out.push_str("  MTU 17916 bytes, BW 100 Kbit/sec, DLY 50000 usec,\n  Encapsulation TUNNEL, loopback not set\n");
            out.push_str(&tunnel.show_lines());
            continue;
        }
        let (hardware, bw, speed) = if ifc.is_gigabit() {
            ("Gigabit Ethernet", 1_000_000, 1000)
        } else {
            ("Fast Ethernet", 100_000, 100)
        };
        let _ = writeln!(out, "{} is {}", ifc.name, state);
        let _ = writeln!(out, "  Hardware is Topolio {hardware}, address is {} (bia {})", ifc.mac, ifc.mac);
        if let Some(d) = &ifc.description {
            let _ = writeln!(out, "  Description: {d}");
        }
        if let Some(a) = ifc.addr {
            let _ = writeln!(out, "  Internet address is {}/{}", a.ip, a.prefix_len());
        }
        let _ = writeln!(out, "  MTU 1500 bytes, BW {bw} Kbit, DLY 10 usec,");
        out.push_str("  Encapsulation ARPA, loopback not set\n");
        let _ = writeln!(out, "  Full-duplex, {speed}Mb/s, media type is RJ45");
    }
    out
}

pub fn running_config<D: IosDevice>(dev: &D) -> String {
    let m = &dev.shell().mgmt;
    let stamp = if m.logging.timestamps { "service" } else { "no service" };
    let encrypt = if m.password_encryption { "service" } else { "no service" };
    let mut body = format!(
        "!\nversion 1.0\n{stamp} timestamps log datetime msec\n{stamp} timestamps debug datetime msec\n{encrypt} password-encryption\n!\n"
    );
    let _ = writeln!(body, "hostname {}\n!", dev.shell().hostname);
    super::mgmt::config_head_lines(m, &mut body);
    body.push_str("!\n");
    for (i, ifc) in dev.ports().iter().enumerate() {
        let _ = writeln!(body, "interface {}", ifc.name);
        if let Some(d) = &ifc.description {
            let _ = writeln!(body, " description {d}");
        }
        dev.config_iface_lines(i, &mut body);
        if !ifc.admin_up {
            body.push_str(" shutdown\n");
        }
        body.push_str("!\n");
    }
    dev.config_extra_interfaces(&mut body);
    dev.config_global_lines(&mut body);
    super::mgmt::config_tail_lines(&dev.shell().mgmt, &mut body);
    body.push_str("end\n");
    format!("Building configuration...\n\nCurrent configuration : {} bytes\n{body}\n", body.len())
}

/// Like IOS, lists the most recent commands (the last 10 by default).
pub fn history(history: &VecDeque<String>) -> String {
    let skip = history.len().saturating_sub(10);
    history.iter().skip(skip).map(|l| format!("  {l}\n")).collect()
}
