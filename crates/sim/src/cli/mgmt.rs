//! Management commands every IOS device has: `enable secret`, `username`,
//! `ip domain-name`, `crypto key generate rsa`, `ip ssh version`, `line
//! con 0` / `line vty 0 4` settings, SNMP communities and logging. The
//! behaviour behind them lives in `mgmt.rs`, `snmp.rs` and `syslog.rs`.

use super::commands::{ip_arg, line_arg, num_arg, word_arg};
use super::parser::{Arg, Cmd};
use super::{CliMode, IosDevice};
use crate::device::Action;
use crate::mgmt::{type5, Community, LineConfig, Login, LocalUser, MgmtConfig, Transport, SEVERITIES};
use std::fmt::Write;

/// Runs a management command; false when `cmd` is not one.
pub fn run<D: IosDevice>(dev: &mut D, cmd: Cmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) -> bool {
    let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
    let mode = dev.shell().mode;
    let hostname = dev.shell().hostname.clone();
    let default_host = hostname == D::DEFAULT_HOSTNAME;
    let shell = dev.shell_mut();
    let m = &mut shell.mgmt;
    fn line_of(m: &mut MgmtConfig, mode: CliMode) -> Option<&mut LineConfig> {
        match mode {
            CliMode::LineConfig(true) => Some(&mut m.vty),
            CliMode::LineConfig(false) => Some(&mut m.con),
            _ => None,
        }
    }
    match cmd {
        Cmd::EnableSecret => m.enable_secret = Some(line_arg(args, 0)),
        Cmd::EnablePassword => m.enable_password = Some(line_arg(args, 0)),
        Cmd::NoEnableSecret => m.enable_secret = None,
        Cmd::NoEnablePassword => m.enable_password = None,
        Cmd::UsernameSecret | Cmd::UsernamePassword | Cmd::UsernamePrivSecret | Cmd::UsernamePrivPassword => {
            let name = word_arg(args, 0);
            let (privilege, password) = match cmd {
                Cmd::UsernamePrivSecret | Cmd::UsernamePrivPassword => (num_arg(args, 1) as u8, line_arg(args, 2)),
                _ => (1, line_arg(args, 1)),
            };
            let secret = matches!(cmd, Cmd::UsernameSecret | Cmd::UsernamePrivSecret);
            m.users.retain(|u| u.name != name);
            m.users.push(LocalUser { name, privilege, password, secret });
        }
        Cmd::NoUsername => {
            let name = word_arg(args, 0);
            m.users.retain(|u| u.name != name);
        }
        Cmd::IpDomainName => m.domain_name = Some(word_arg(args, 0)),
        Cmd::NoIpDomainName => m.domain_name = None,
        Cmd::CryptoKeyGenerateRsa | Cmd::CryptoKeyGenerateRsaModulus => {
            if default_host {
                say(actions, format!("% Please define a hostname other than {}.\n", D::DEFAULT_HOSTNAME));
                return true;
            }
            let Some(domain) = m.domain_name.clone() else {
                say(actions, "% Please define a domain-name first.\n".into());
                return true;
            };
            let bits = if cmd == Cmd::CryptoKeyGenerateRsaModulus { num_arg(args, 0) as u16 } else { 1024 };
            let replace = if m.rsa_modulus.is_some() {
                format!("% You already have RSA keys defined named {hostname}.{domain}.\n% They will be replaced.\n\n")
            } else {
                String::new()
            };
            m.rsa_modulus = Some(bits);
            say(
                actions,
                format!(
                    "{replace}The name for the keys will be: {hostname}.{domain}\n\
                     % The key modulus size is {bits} bits\n\
                     % Generating {bits} bit RSA keys, keys will be non-exportable...[OK]\n"
                ),
            );
            let version = if m.ssh_version == Some(2) { "2.0" } else { "1.99" };
            actions.push(Action::Log(format!("%SSH-5-ENABLED: SSH {version} has been enabled")));
            if bits < 768 && m.ssh_version == Some(2) {
                say(actions, "% SSH version 2 needs a key of at least 768 bits.\n".into());
            }
        }
        Cmd::CryptoKeyZeroizeRsa => {
            if m.rsa_modulus.take().is_some() {
                actions.push(Action::Log("%SSH-5-DISABLED: SSH 1.99 has been disabled".into()));
            } else {
                say(actions, "% No Signature RSA Keys found in configuration.\n".into());
            }
        }
        Cmd::IpSshVersion => {
            let v = num_arg(args, 0) as u8;
            if v == 2 && m.rsa_modulus.is_some_and(|b| b < 768) {
                say(actions, "Please create RSA keys (of atleast 768 bits size) to enable SSH v2.\n".into());
            }
            m.ssh_version = Some(v);
        }
        Cmd::NoIpSshVersion => m.ssh_version = None,
        Cmd::LineCon => shell.mode = CliMode::LineConfig(false),
        Cmd::LineVty => shell.mode = CliMode::LineConfig(true),
        Cmd::BannerMotd => {
            // `banner motd # text #`: the first character delimits the text.
            let text = line_arg(args, 0);
            let mut chars = text.chars();
            let banner = match chars.next() {
                Some(d) => {
                    let rest: String = chars.collect();
                    rest.split(d).next().unwrap_or("").trim().to_string()
                }
                None => String::new(),
            };
            m.banner_motd = (!banner.is_empty()).then_some(banner);
        }
        Cmd::NoBannerMotd => m.banner_motd = None,
        Cmd::ServicePasswordEncryption => m.password_encryption = true,
        Cmd::NoServicePasswordEncryption => m.password_encryption = false,
        Cmd::ServiceTimestamps => m.logging.timestamps = true,
        Cmd::NoServiceTimestamps => m.logging.timestamps = false,

        Cmd::LinePassword | Cmd::NoLinePassword | Cmd::Login | Cmd::NoLogin | Cmd::LoginLocal | Cmd::TransportInput
        | Cmd::AccessClassIn | Cmd::NoAccessClassIn | Cmd::ExecTimeout | Cmd::ExecTimeoutMinutes | Cmd::NoExecTimeout
        | Cmd::LoggingSynchronous => {
            let vty = mode == CliMode::LineConfig(true);
            let Some(line) = line_of(m, mode) else { return true };
            match cmd {
                Cmd::LinePassword => line.password = Some(line_arg(args, 0)),
                Cmd::NoLinePassword => line.password = None,
                Cmd::Login => {
                    if line.password.is_none() {
                        say(actions, "% Login disabled on line 0, until 'password' is set\n".into());
                    }
                    line.login = Login::Line
                }
                Cmd::LoginLocal => line.login = Login::Local,
                Cmd::NoLogin => line.login = Login::None,
                Cmd::TransportInput if !vty => say(actions, "% Transport input is set on VTY lines\n".into()),
                Cmd::TransportInput => {
                    let words: Vec<String> = line_arg(args, 0).split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
                    let has = |w: &str| words.iter().any(|x| x == w);
                    line.transport = match (has("telnet"), has("ssh"), has("all"), has("none")) {
                        (_, _, true, _) | (true, true, _, _) => Transport::All,
                        (true, false, _, _) => Transport::Telnet,
                        (false, true, _, _) => Transport::Ssh,
                        (false, false, false, true) => Transport::None,
                        _ => {
                            say(actions, "% Invalid input: use telnet, ssh, all or none\n".into());
                            return true;
                        }
                    };
                }
                Cmd::AccessClassIn => line.access_class = Some(word_arg(args, 0)),
                Cmd::NoAccessClassIn => line.access_class = None,
                Cmd::ExecTimeout => line.exec_timeout_s = Some(num_arg(args, 0) * 60 + num_arg(args, 1)),
                Cmd::ExecTimeoutMinutes => line.exec_timeout_s = Some(num_arg(args, 0) * 60),
                Cmd::NoExecTimeout => line.exec_timeout_s = None,
                _ => {}
            }
        }

        Cmd::SnmpCommunity | Cmd::SnmpCommunityAcl => {
            let name = word_arg(args, 0);
            let rw = match word_arg(args, 1).to_ascii_lowercase().as_str() {
                "ro" => false,
                "rw" => true,
                _ => {
                    say(actions, "% Invalid input: community access must be RO or RW\n".into());
                    return true;
                }
            };
            let acl = (cmd == Cmd::SnmpCommunityAcl).then(|| word_arg(args, 2));
            m.snmp.communities.retain(|c| c.name != name);
            m.snmp.communities.push(Community { name, rw, acl });
        }
        Cmd::NoSnmpCommunity => {
            let name = word_arg(args, 0);
            m.snmp.communities.retain(|c| c.name != name);
        }
        Cmd::SnmpLocation => m.snmp.location = Some(line_arg(args, 0)),
        Cmd::SnmpContact => m.snmp.contact = Some(line_arg(args, 0)),
        Cmd::NoSnmpLocation => m.snmp.location = None,
        Cmd::NoSnmpContact => m.snmp.contact = None,
        Cmd::ShowSnmpCommunity => say(actions, show_snmp_community(m)),
        Cmd::ShowSnmp => say(actions, crate::snmp::show_snmp(dev.shell())),

        Cmd::LoggingHost => {
            let ip = ip_arg(args, 0);
            if !m.logging.hosts.contains(&ip) {
                m.logging.hosts.push(ip);
            }
        }
        Cmd::NoLoggingHost => {
            let ip = ip_arg(args, 0);
            m.logging.hosts.retain(|h| *h != ip);
        }
        Cmd::LoggingTrap => match parse_severity(&word_arg(args, 0)) {
            Some(level) => m.logging.trap = level,
            None => say(actions, "% Invalid level: use 0-7 or a name (informational, warnings, ...)\n".into()),
        },
        Cmd::NoLoggingTrap => m.logging.trap = 6,
        Cmd::LoggingConsole => m.logging.console = true,
        Cmd::NoLoggingConsole => m.logging.console = false,
        Cmd::ShowLogging => say(actions, show_logging(dev.shell(), &hostname)),
        Cmd::ClearLogging => shell.mgmt_rt.log.clear(),

        Cmd::ShowUsers => say(actions, crate::mgmt::show_users(dev.shell(), now)),
        Cmd::ShowIpSsh => say(actions, crate::mgmt::show_ssh(dev.shell(), false)),
        Cmd::ShowSsh => say(actions, crate::mgmt::show_ssh(dev.shell(), true)),
        _ => return false,
    }
    true
}

/// `informational` or `6` -> 6.
pub fn parse_severity(word: &str) -> Option<u8> {
    if let Ok(n) = word.parse::<u8>() {
        return (n <= 7).then_some(n);
    }
    let w = word.to_ascii_lowercase();
    SEVERITIES.iter().position(|s| s.starts_with(&w) && !w.is_empty()).map(|i| i as u8)
}

fn show_snmp_community(m: &MgmtConfig) -> String {
    let mut out = String::new();
    for c in &m.snmp.communities {
        let _ = writeln!(out, "\nCommunity name: {}\nCommunity Index: {}\nCommunity SecurityName: {}\nstorage-type: nonvolatile        active", c.name, c.name, c.name);
        let _ = writeln!(out, "Access: {}{}", if c.rw { "read-write" } else { "read-only" }, c.acl.as_ref().map(|a| format!(", access-list {a}")).unwrap_or_default());
    }
    if out.is_empty() {
        out = "% SNMP agent not enabled\n".into();
    }
    out
}

fn show_logging(shell: &super::IosShell, _hostname: &str) -> String {
    let m = &shell.mgmt;
    let mut out = String::from("Syslog logging: enabled (0 messages dropped, 0 flushes, 0 overruns)\n");
    let _ = writeln!(out, "    Console logging: {}", if m.logging.console { "level debugging" } else { "disabled" });
    let _ = writeln!(out, "    Buffer logging: level debugging, {} messages logged", shell.mgmt_rt.log.len());
    let _ = writeln!(out, "    Trap logging: level {}, {} message lines logged", SEVERITIES[m.logging.trap as usize], shell.mgmt_rt.log_seq);
    for h in &m.logging.hosts {
        let _ = writeln!(out, "        Logging to {h}  (udp port 514)");
    }
    let _ = writeln!(out, "\nLog Buffer (4096 bytes):\n");
    for line in &shell.mgmt_rt.log {
        let _ = writeln!(out, "{line}");
    }
    out
}

/// Global management lines of `show running-config` after `hostname`.
pub fn config_head_lines(m: &MgmtConfig, out: &mut String) {
    if let Some(s) = &m.enable_secret {
        let _ = writeln!(out, "enable secret 5 {}", type5(s));
    }
    if let Some(p) = &m.enable_password {
        let _ = writeln!(out, "enable password {}", m.shown_password(p));
    }
    out.push_str("!\n");
    for u in &m.users {
        let privilege = if u.privilege != 1 { format!(" privilege {}", u.privilege) } else { String::new() };
        if u.secret {
            let _ = writeln!(out, "username {}{privilege} secret 5 {}", u.name, type5(&u.password));
        } else {
            let _ = writeln!(out, "username {}{privilege} password {}", u.name, m.shown_password(&u.password));
        }
    }
    if let Some(d) = &m.domain_name {
        let _ = writeln!(out, "ip domain-name {d}");
    }
    if let Some(v) = m.ssh_version {
        let _ = writeln!(out, "ip ssh version {v}");
    }
    if !m.users.is_empty() || m.domain_name.is_some() || m.ssh_version.is_some() {
        out.push_str("!\n");
    }
}

/// Logging, SNMP, banner and line blocks at the end of `show running-config`.
pub fn config_tail_lines(m: &MgmtConfig, out: &mut String) {
    if !m.logging.console {
        out.push_str("no logging console\n");
    }
    if m.logging.trap != 6 {
        let _ = writeln!(out, "logging trap {}", SEVERITIES[m.logging.trap as usize]);
    }
    for h in &m.logging.hosts {
        let _ = writeln!(out, "logging host {h}");
    }
    for c in &m.snmp.communities {
        let acl = c.acl.as_ref().map(|a| format!(" {a}")).unwrap_or_default();
        let _ = writeln!(out, "snmp-server community {} {}{acl}", c.name, if c.rw { "RW" } else { "RO" });
    }
    if let Some(l) = &m.snmp.location {
        let _ = writeln!(out, "snmp-server location {l}");
    }
    if let Some(c) = &m.snmp.contact {
        let _ = writeln!(out, "snmp-server contact {c}");
    }
    if let Some(b) = &m.banner_motd {
        let _ = writeln!(out, "!\nbanner motd ^C{b}^C");
    }
    out.push_str("!\n!\n!\nline con 0\n");
    line_lines(m, &m.con, false, out);
    out.push_str("!\nline aux 0\n!\nline vty 0 4\n");
    line_lines(m, &m.vty, true, out);
    out.push_str("!\n");
}

fn line_lines(m: &MgmtConfig, line: &crate::mgmt::LineConfig, vty: bool, out: &mut String) {
    if let Some(s) = line.exec_timeout_s {
        let _ = writeln!(out, " exec-timeout {} {}", s / 60, s % 60);
    }
    if let Some(a) = &line.access_class {
        let _ = writeln!(out, " access-class {a} in");
    }
    if let Some(p) = &line.password {
        let _ = writeln!(out, " password {}", m.shown_password(p));
    }
    match (line.login, vty) {
        (Login::Line, _) => out.push_str(" login\n"),
        (Login::Local, _) => out.push_str(" login local\n"),
        (Login::None, true) => out.push_str(" no login\n"),
        (Login::None, false) => {}
    }
    if vty && line.transport != Transport::All {
        let t = match line.transport {
            Transport::Telnet => "telnet",
            Transport::Ssh => "ssh",
            Transport::None => "none",
            Transport::All => "all",
        };
        let _ = writeln!(out, " transport input {t}");
    }
}
