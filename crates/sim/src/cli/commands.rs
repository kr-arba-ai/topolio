//! Running the commands every IOS device has.

use super::parser::{self, Arg, Cmd, ParseError, Parsed, Token};
use super::{show, CliMode, IosDevice, Platform};
use crate::mgmt::{Login, Origin, Pending};
use crate::device::{remember, Action, ConsoleOutcome};

const CONFIG_DONE: &str = "%SYS-5-CONFIG_I: Configured from console by console\n";

pub fn prompt<D: IosDevice>(dev: &D) -> String {
    if let Some(p) = dev.shell().cli.pending.prompt() {
        return p.to_string();
    }
    let h = &dev.shell().hostname;
    match dev.shell().mode {
        CliMode::UserExec => format!("{h}>"),
        CliMode::PrivExec => format!("{h}#"),
        CliMode::GlobalConfig => format!("{h}(config)#"),
        CliMode::InterfaceConfig(i) if dev.ports()[i].is_subinterface() => format!("{h}(config-subif)#"),
        CliMode::InterfaceConfig(_) | CliMode::SviConfig(_) | CliMode::PortChannelConfig(_) => {
            format!("{h}(config-if)#")
        }
        CliMode::InterfaceRange => format!("{h}(config-if-range)#"),
        CliMode::VlanConfig(_) => format!("{h}(config-vlan)#"),
        CliMode::DhcpConfig(_) => format!("{h}(dhcp-config)#"),
        CliMode::RouterOspf | CliMode::RouterRip => format!("{h}(config-router)#"),
        CliMode::AclConfig(_, true) => format!("{h}(config-ext-nacl)#"),
        CliMode::AclConfig(_, false) => format!("{h}(config-std-nacl)#"),
        CliMode::IsakmpPolicy(_) => format!("{h}(config-isakmp)#"),
        CliMode::TransformSet(_) => format!("{h}(cfg-crypto-trans)#"),
        CliMode::CryptoMap(_) => format!("{h}(config-crypto-map)#"),
        CliMode::IpsecProfile(_) => format!("{h}(ipsec-profile)#"),
        CliMode::ZoneConfig(_) => format!("{h}(config-sec-zone)#"),
        CliMode::ClassMapConfig(_) => format!("{h}(config-cmap)#"),
        CliMode::PolicyMapConfig(_) => format!("{h}(config-pmap)#"),
        CliMode::PolicyClassConfig(..) => format!("{h}(config-pmap-c)#"),
        CliMode::ZonePairConfig(_) => format!("{h}(config-sec-zone-pair)#"),
        CliMode::LineConfig(_) => format!("{h}(config-line)#"),
        CliMode::NetworkObject(_) => format!("{h}(config-network-object)#"),
        CliMode::AsaPolicyMap => format!("{h}(config-pmap)#"),
        CliMode::AsaPolicyClass => format!("{h}(config-pmap-c)#"),
    }
}

/// Handles one line typed at the console (Enter or `?`).
pub fn console_input<D: IosDevice>(dev: &mut D, line: &str, now: u64) -> ConsoleOutcome {
    let mut actions = Vec::new();
    if dev.is_busy() {
        return ConsoleOutcome { actions, refill: None };
    }
    let prompt = prompt(dev);
    if !dev.shell().cli.pending.is_none() {
        // A password is not echoed.
        let shown = if dev.shell().cli.pending.hidden() { "" } else { line };
        actions.push(Action::Console(format!("{prompt}{shown}\n")));
        answer_pending(dev, line, &mut actions);
        actions.push(Action::ConsoleStateChanged);
        return ConsoleOutcome { actions, refill: None };
    }
    actions.push(Action::Console(format!("{prompt}{line}\n")));

    if let Some(input) = line.strip_suffix('?') {
        actions.push(Action::Console(help_text(dev, input)));
        return ConsoleOutcome { actions, refill: Some(input.to_string()) };
    }

    if !line.trim().is_empty() {
        remember(&mut dev.shell_mut().history, line.trim());
        execute(dev, line, prompt.len(), now, &mut actions);
    }
    actions.push(Action::ConsoleStateChanged);
    ConsoleOutcome { actions, refill: None }
}

/// Tab completion; `None` when nothing unique matches.
pub fn console_complete<D: IosDevice>(dev: &D, line: &str) -> Option<String> {
    let specs = parser::specs_for(dev.platform(), dev.shell().mode);
    parser::complete(&specs, line, dev.ports())
}

fn parse_in_mode<D: IosDevice>(dev: &D, mode: CliMode, tokens: &[Token], line: &str) -> Result<Parsed, ParseError> {
    let specs = parser::specs_for(dev.platform(), mode);
    parser::parse(&specs, tokens, line, dev.ports())
}

fn help_text<D: IosDevice>(dev: &D, input: &str) -> String {
    let specs = parser::specs_for(dev.platform(), dev.shell().mode);
    match parser::help(&specs, input, dev.ports()) {
        Ok(entries) => {
            let width = entries.iter().map(|e| e.0.len()).max().unwrap_or(0);
            let mut out: String = entries
                .iter()
                .map(|(name, help)| format!("  {name:<width$}  {help}\n"))
                .collect();
            out.push('\n');
            out
        }
        Err(ParseError::Ambiguous) => format!("% Ambiguous command: \"{}\"\n", input.trim()),
        Err(_) => "% Unrecognized command\n".to_string(),
    }
}

fn execute<D: IosDevice>(dev: &mut D, line: &str, caret_base: usize, now: u64, actions: &mut Vec<Action>) {
    let mode = dev.shell().mode;
    let tokens = parser::tokenize(line);
    let mut result = parse_in_mode(dev, mode, &tokens, line);

    // IOS lets you type global commands (hostname, ip route, ...) in
    // interface, VLAN or pool mode; it drops back to global config to run them.
    if D::is_submode(mode) && matches!(result, Err(ParseError::Invalid { .. } | ParseError::Incomplete)) {
        if let Ok(parsed) = parse_in_mode(dev, CliMode::GlobalConfig, &tokens, line) {
            dev.shell_mut().mode = CliMode::GlobalConfig;
            result = Ok(parsed);
        }
    }

    match result {
        Ok(parsed) => run(dev, parsed, caret_base, now, actions),
        Err(ParseError::Ambiguous) => {
            actions.push(Action::Console(format!("% Ambiguous command: \"{}\"\n", line.trim())))
        }
        Err(ParseError::Incomplete) => actions.push(Action::Console("% Incomplete command.\n\n".into())),
        Err(ParseError::Invalid { token: 0, .. }) if matches!(mode, CliMode::UserExec | CliMode::PrivExec) => {
            // An unknown word in EXEC is treated as a host name to telnet to.
            let word = &tokens[0].text;
            actions.push(Action::Console(format!(
                "Translating \"{word}\"...domain server (255.255.255.255)\n\
                 % Unknown command or computer name, or unable to find computer address\n"
            )));
        }
        Err(ParseError::Invalid { offset, .. }) => actions.push(Action::Console(format!(
            "{}^\n% Invalid input detected at '^' marker.\n\n",
            " ".repeat(caret_base + offset)
        ))),
    }
}

fn run<D: IosDevice>(dev: &mut D, parsed: Parsed, caret_base: usize, now: u64, actions: &mut Vec<Action>) {
    let Parsed { cmd, args } = parsed;
    let mode = dev.shell().mode;

    // `interface range`: run an interface command once for every port.
    if mode == CliMode::InterfaceRange && !matches!(cmd, Cmd::Exit | Cmd::End | Cmd::Interface | Cmd::InterfaceRange | Cmd::Do) {
        let ports = dev.shell().range.clone();
        for port in ports {
            dev.shell_mut().mode = CliMode::InterfaceConfig(port);
            run(dev, Parsed { cmd, args: args.clone() }, caret_base, now, actions);
            if dev.shell().mode != CliMode::InterfaceConfig(port) {
                // The command left interface mode; stop there.
                return;
            }
        }
        dev.shell_mut().mode = CliMode::InterfaceRange;
        return;
    }

    let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));

    match cmd {
        Cmd::Enable => {
            let needs_password = dev.shell().mgmt.enable_pass().is_some() || dev.platform() == Platform::Asa;
            if needs_password {
                dev.shell_mut().cli.pending = Pending::Enable { tries: 0 };
            } else if dev.shell().cli.origin.is_vty() {
                say(actions, "% No password set\n".into());
            } else {
                dev.shell_mut().mode = CliMode::PrivExec;
            }
        }
        Cmd::Disable => dev.shell_mut().mode = CliMode::UserExec,
        Cmd::Exit => match mode {
            CliMode::UserExec | CliMode::PrivExec => logout(dev, actions),
            CliMode::GlobalConfig => {
                dev.shell_mut().mode = CliMode::PrivExec;
                config_done(dev, actions);
            }
            CliMode::InterfaceConfig(_)
            | CliMode::VlanConfig(_)
            | CliMode::DhcpConfig(_)
            | CliMode::SviConfig(_)
            | CliMode::PortChannelConfig(_)
            | CliMode::InterfaceRange
            | CliMode::RouterOspf
            | CliMode::RouterRip
            | CliMode::AclConfig(..)
            | CliMode::IsakmpPolicy(_)
            | CliMode::TransformSet(_)
            | CliMode::CryptoMap(_)
            | CliMode::IpsecProfile(_)
            | CliMode::ZoneConfig(_)
            | CliMode::ClassMapConfig(_)
            | CliMode::PolicyMapConfig(_)
            | CliMode::ZonePairConfig(_)
            | CliMode::LineConfig(_)
            | CliMode::NetworkObject(_)
            | CliMode::AsaPolicyMap => dev.shell_mut().mode = CliMode::GlobalConfig,
            CliMode::AsaPolicyClass => dev.shell_mut().mode = CliMode::AsaPolicyMap,
            // A class inside a policy map goes back to the policy map.
            CliMode::PolicyClassConfig(policy, _) => dev.shell_mut().mode = CliMode::PolicyMapConfig(policy),
        },
        Cmd::Logout => logout(dev, actions),
        Cmd::End => {
            dev.shell_mut().mode = CliMode::PrivExec;
            config_done(dev, actions);
        }
        Cmd::ConfigureTerminal => {
            say(actions, "Enter configuration commands, one per line.  End with CNTL/Z.\n".into());
            dev.shell_mut().mode = CliMode::GlobalConfig;
        }

        Cmd::ShowInterfaces => say(actions, show::interfaces(dev.ports(), None)),
        Cmd::ShowInterface => say(actions, show::interfaces(dev.ports(), Some(iface_arg(&args, 0)))),
        Cmd::ShowRunningConfig => say(actions, dev.own_running_config().unwrap_or_else(|| show::running_config(dev))),
        Cmd::ShowStartupConfig => say(
            actions,
            match &dev.shell().startup_config {
                Some(cfg) => cfg.clone(),
                None => "startup-config is not present\n".into(),
            },
        ),
        Cmd::ShowVersion => say(actions, dev.show_version()),
        Cmd::ShowHistory => say(actions, show::history(&dev.shell().history)),
        Cmd::CopyRunStart => {
            say(actions, "Destination filename [startup-config]? \n".into());
            write_memory(dev, actions);
        }
        Cmd::WriteMemory => write_memory(dev, actions),

        Cmd::Hostname => {
            let name = word_arg(&args, 0);
            if !name.starts_with(|c: char| c.is_ascii_alphabetic())
                || name.len() > 63
                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                say(actions, "% Hostname contains one or more illegal characters.\n".into());
                return;
            }
            dev.shell_mut().hostname = name;
            actions.push(Action::ConfigChanged);
        }
        Cmd::NoHostname => {
            dev.shell_mut().hostname = D::DEFAULT_HOSTNAME.into();
            actions.push(Action::ConfigChanged);
        }
        Cmd::Interface => dev.shell_mut().mode = CliMode::InterfaceConfig(iface_arg(&args, 0)),
        Cmd::InterfaceRange => match parse_range(dev.ports(), &line_arg(&args, 0)) {
            Some(ports) => {
                dev.shell_mut().range = ports;
                dev.shell_mut().mode = CliMode::InterfaceRange;
            }
            None => say(actions, "% Invalid interface range\n".into()),
        },
        Cmd::Do => {
            // Run an EXEC command without leaving configuration mode.
            let saved = dev.shell().mode;
            dev.shell_mut().mode = CliMode::PrivExec;
            let exec_line = line_arg(&args, 0);
            execute(dev, &exec_line, caret_base + 3, now, actions);
            dev.shell_mut().mode = saved;
        }

        Cmd::Shutdown | Cmd::NoShutdown | Cmd::Description | Cmd::NoDescription => {
            // SVIs and port channels are handled by the device.
            let CliMode::InterfaceConfig(i) = mode else { return dev.run_own(cmd, &args, now, actions) };
            let port = &mut dev.ports_mut()[i];
            match cmd {
                Cmd::Shutdown => port.admin_up = false,
                Cmd::NoShutdown => port.admin_up = true,
                Cmd::Description => port.description = Some(line_arg(&args, 0).chars().take(240).collect()),
                _ => port.description = None,
            }
            dev.port_config_changed(i);
            actions.push(Action::ConfigChanged);
        }

        _ if super::mgmt::run(dev, cmd, &args, now, actions) => {}
        _ => dev.run_own(cmd, &args, now, actions),
    }
}

/// `%SYS-5-CONFIG_I`: printed on the console, or logged when the
/// configuration came from a VTY session.
fn config_done<D: IosDevice>(dev: &mut D, actions: &mut Vec<Action>) {
    if dev.platform() == Platform::Asa {
        return;
    }
    match &dev.shell().cli.origin {
        Origin::Console => actions.push(Action::Console(CONFIG_DONE.into())),
        origin => actions.push(Action::Log(format!("%SYS-5-CONFIG_I: Configured from console by {}", origin.label()))),
    }
}

/// A line typed while a login or enable password prompt is showing.
fn answer_pending<D: IosDevice>(dev: &mut D, line: &str, actions: &mut Vec<Action>) {
    let m = dev.shell().mgmt.clone();
    let vty = dev.shell().cli.origin.is_vty();
    let asa = dev.platform() == Platform::Asa;
    let line_cfg = if vty { &m.vty } else { &m.con };
    let say = |actions: &mut Vec<Action>, text: &str| actions.push(Action::Console(text.to_string()));
    match dev.shell().cli.pending.clone() {
        Pending::None => {}
        Pending::Username { tries } => {
            dev.shell_mut().cli.pending = Pending::Password { user: Some(line.trim().to_string()), tries };
        }
        Pending::Password { user, tries } => {
            let ok = match &user {
                Some(u) => m.user(u).is_some_and(|x| x.password == line),
                None => line_cfg.password.as_deref() == Some(line),
            };
            if ok {
                let privilege = user.as_deref().and_then(|u| m.user(u)).map(|u| u.privilege).unwrap_or(1);
                let shell = dev.shell_mut();
                shell.cli.pending = Pending::None;
                shell.mode = if privilege >= 15 { CliMode::PrivExec } else { CliMode::UserExec };
                if let Origin::Vty { user: who, peer, .. } = &mut shell.cli.origin {
                    *who = user.clone();
                    let name = user.clone().unwrap_or_default();
                    let peer = *peer;
                    actions.push(Action::Log(format!(
                        "%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: {name}] [Source: {peer}] [localport: 23]"
                    )));
                }
                return;
            }
            let tries = tries + 1;
            if let Origin::Vty { peer, .. } = &dev.shell().cli.origin {
                let peer = *peer;
                let name = user.clone().unwrap_or_default();
                actions.push(Action::Log(format!(
                    "%SEC_LOGIN-4-LOGIN_FAILED: Login Failed [user: {name}] [Source: {peer}] [localport: 23] [Reason: Login Authentication Failed]"
                )));
            }
            let local = user.is_some();
            if tries >= 3 {
                say(actions, if local { "% Login invalid\n\n% Bad passwords\n" } else { "% Bad passwords\n" });
                if vty {
                    dev.shell_mut().cli.close = true;
                    dev.shell_mut().cli.pending = Pending::None;
                } else {
                    dev.shell_mut().cli.pending = login_prompt(line_cfg.login, 0);
                }
                return;
            }
            if local {
                say(actions, "% Login invalid\n\n");
                dev.shell_mut().cli.pending = Pending::Username { tries };
            } else {
                dev.shell_mut().cli.pending = Pending::Password { user: None, tries };
            }
        }
        Pending::Enable { tries } => {
            let ok = match m.enable_pass() {
                Some(p) => p == line,
                None => asa && line.is_empty(),
            };
            if ok {
                dev.shell_mut().cli.pending = Pending::None;
                dev.shell_mut().mode = CliMode::PrivExec;
                return;
            }
            let tries = tries + 1;
            if tries >= 3 {
                dev.shell_mut().cli.pending = Pending::None;
                say(actions, if asa { "Invalid password\n" } else { "% Bad secrets\n\n" });
            } else {
                if asa {
                    say(actions, "Invalid password\n");
                }
                dev.shell_mut().cli.pending = Pending::Enable { tries };
            }
        }
    }
}

/// The first prompt of a login on a line with `login` / `login local`.
pub(crate) fn login_prompt(login: Login, tries: u8) -> Pending {
    match login {
        Login::None => Pending::None,
        Login::Line => Pending::Password { user: None, tries },
        Login::Local => Pending::Username { tries },
    }
}

/// Parses `fa0/1 - 4 , fa0/6`, `g0/1-2`, `fa0/1 - fa0/4`: a comma
/// separated list of ports or ranges where the last number varies.
/// Returns the ports in order, or `None` if any part is wrong.
pub(crate) fn parse_range(ports: &[crate::interface::Interface], text: &str) -> Option<Vec<usize>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = Vec::new();
    for item in compact.split(',') {
        let (first, last) = match item.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (item, None),
        };
        let start = crate::interface::find_interface(ports, first).filter(|&i| !ports[i].is_subinterface())?;
        let name = &ports[start].name;
        let (base, from) = name.rsplit_once('/')?;
        let from: u32 = from.parse().ok()?;
        let to: u32 = match last {
            None => from,
            Some(b) if b.chars().all(|c| c.is_ascii_digit()) => b.parse().ok()?,
            Some(b) => {
                let end = crate::interface::find_interface(ports, b)?;
                let (end_base, end_num) = ports[end].name.rsplit_once('/')?;
                if end_base != base {
                    return None;
                }
                end_num.parse().ok()?
            }
        };
        if to < from {
            return None;
        }
        for n in from..=to {
            let port = ports.iter().position(|p| p.name == format!("{base}/{n}"))?;
            if !out.contains(&port) {
                out.push(port);
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

fn logout<D: IosDevice>(dev: &mut D, actions: &mut Vec<Action>) {
    dev.shell_mut().mode = CliMode::UserExec;
    if dev.shell().cli.origin.is_vty() {
        // The session ends; the client prints that the host closed it.
        dev.shell_mut().cli.close = true;
        return;
    }
    if dev.platform() == Platform::Asa {
        actions.push(Action::Console("\nLogoff\n\n".into()));
    } else {
        actions.push(Action::Console(format!(
            "\n\n{} con0 is now available\n\n\nPress RETURN to get started.\n\n",
            dev.shell().hostname
        )));
    }
    // `line con 0` with `login`: the next user must log in.
    let con = dev.shell().mgmt.con.clone();
    let needed = match con.login {
        Login::None => false,
        Login::Line => con.password.is_some(),
        Login::Local => true,
    };
    if needed {
        actions.push(Action::Console("User Access Verification\n\n".into()));
        dev.shell_mut().cli.pending = login_prompt(con.login, 0);
    }
}

fn write_memory<D: IosDevice>(dev: &mut D, actions: &mut Vec<Action>) {
    dev.shell_mut().startup_config = Some(show::running_config(dev));
    actions.push(Action::Console("Building configuration...\n[OK]\n".into()));
}

// The parser guarantees argument types, so these only unwrap what the
// grammar already checked.
pub(super) fn ip_arg(args: &[Arg], n: usize) -> std::net::Ipv4Addr {
    match args.get(n) {
        Some(Arg::Ip(ip)) => *ip,
        _ => std::net::Ipv4Addr::UNSPECIFIED,
    }
}

pub(super) fn num_arg(args: &[Arg], n: usize) -> u32 {
    match args.get(n) {
        Some(Arg::Num(v)) => *v,
        _ => 0,
    }
}

pub(super) fn iface_arg(args: &[Arg], n: usize) -> usize {
    match args.get(n) {
        Some(Arg::Iface(i)) => *i,
        _ => 0,
    }
}

pub(super) fn word_arg(args: &[Arg], n: usize) -> String {
    match args.get(n) {
        Some(Arg::Word(w)) => w.clone(),
        _ => String::new(),
    }
}

pub(super) fn line_arg(args: &[Arg], n: usize) -> String {
    match args.get(n) {
        Some(Arg::Line(l)) => l.clone(),
        _ => String::new(),
    }
}
