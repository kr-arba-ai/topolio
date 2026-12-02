//! Running parsed commands on a router.

use super::parser::{self, Arg, Cmd, ParseError, Parsed, Token};
use super::CliMode;
use crate::addr;
use crate::router::{Action, IfaceAddr, Router, RouteTarget, StaticRoute, DEFAULT_HOSTNAME, HISTORY_LIMIT};
use std::net::Ipv4Addr;

const CONFIG_DONE: &str = "%SYS-5-CONFIG_I: Configured from console by console\n";

/// Result of one line of console input.
pub struct ConsoleOutcome {
    pub actions: Vec<Action>,
    /// After `?` help IOS re-types the line so the user can continue it.
    pub refill: Option<String>,
}

impl Router {
    pub fn prompt(&self) -> String {
        let h = &self.hostname;
        match self.rt.cli.mode {
            CliMode::UserExec => format!("{h}>"),
            CliMode::PrivExec => format!("{h}#"),
            CliMode::GlobalConfig => format!("{h}(config)#"),
            CliMode::InterfaceConfig(_) => format!("{h}(config-if)#"),
        }
    }

    /// Handles one line typed at the console (Enter or `?`).
    pub fn console_input(&mut self, line: &str, now: u64) -> ConsoleOutcome {
        let mut actions = Vec::new();
        if self.is_busy() {
            return ConsoleOutcome { actions, refill: None };
        }
        let prompt = self.prompt();
        actions.push(Action::Console(format!("{prompt}{line}\n")));

        if let Some(input) = line.strip_suffix('?') {
            actions.push(Action::Console(self.help_text(input)));
            return ConsoleOutcome { actions, refill: Some(input.to_string()) };
        }

        if !line.trim().is_empty() {
            self.remember(line.trim());
            self.execute(line, prompt.len(), now, &mut actions);
        }
        actions.push(Action::ConsoleStateChanged);
        ConsoleOutcome { actions, refill: None }
    }

    /// Adds a command to the history, skipping immediate repeats.
    fn remember(&mut self, line: &str) {
        if self.history.back().map(String::as_str) == Some(line) {
            return;
        }
        self.history.push_back(line.to_string());
        while self.history.len() > HISTORY_LIMIT {
            self.history.pop_front();
        }
    }

    /// Tab completion; `None` when nothing unique matches.
    pub fn console_complete(&self, line: &str) -> Option<String> {
        let specs = parser::specs_for(self.rt.cli.mode);
        parser::complete(&specs, line, &|s| self.find_interface(s))
    }

    fn parse_in_mode(&self, mode: CliMode, tokens: &[Token], line: &str) -> Result<Parsed, ParseError> {
        let specs = parser::specs_for(mode);
        parser::parse(&specs, tokens, line, &|s| self.find_interface(s))
    }

    fn help_text(&self, input: &str) -> String {
        let specs = parser::specs_for(self.rt.cli.mode);
        match parser::help(&specs, input, &|s| self.find_interface(s)) {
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

    fn execute(&mut self, line: &str, caret_base: usize, now: u64, actions: &mut Vec<Action>) {
        let mode = self.rt.cli.mode;
        let tokens = parser::tokenize(line);
        let mut result = self.parse_in_mode(mode, &tokens, line);

        // IOS lets you type global commands (hostname, ip route, ...) in
        // interface mode; it drops back to global config to run them.
        if let (CliMode::InterfaceConfig(_), Err(ParseError::Invalid { .. } | ParseError::Incomplete)) =
            (mode, &result)
        {
            if let Ok(parsed) = self.parse_in_mode(CliMode::GlobalConfig, &tokens, line) {
                self.rt.cli.mode = CliMode::GlobalConfig;
                result = Ok(parsed);
            }
        }

        match result {
            Ok(parsed) => self.run(parsed, caret_base, now, actions),
            Err(ParseError::Ambiguous) => {
                actions.push(Action::Console(format!("% Ambiguous command: \"{}\"\n", line.trim())))
            }
            Err(ParseError::Incomplete) => actions.push(Action::Console("% Incomplete command.\n\n".into())),
            Err(ParseError::Invalid { token: 0, .. })
                if matches!(mode, CliMode::UserExec | CliMode::PrivExec) =>
            {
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

    fn run(&mut self, parsed: Parsed, caret_base: usize, now: u64, actions: &mut Vec<Action>) {
        let Parsed { cmd, args } = parsed;
        let mode = self.rt.cli.mode;
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));

        match cmd {
            Cmd::Enable => self.rt.cli.mode = CliMode::PrivExec,
            Cmd::Disable => self.rt.cli.mode = CliMode::UserExec,
            Cmd::Exit => match mode {
                CliMode::UserExec | CliMode::PrivExec => self.logout(actions),
                CliMode::GlobalConfig => {
                    self.rt.cli.mode = CliMode::PrivExec;
                    say(actions, CONFIG_DONE.into());
                }
                CliMode::InterfaceConfig(_) => self.rt.cli.mode = CliMode::GlobalConfig,
            },
            Cmd::Logout => self.logout(actions),
            Cmd::End => {
                self.rt.cli.mode = CliMode::PrivExec;
                say(actions, CONFIG_DONE.into());
            }
            Cmd::ConfigureTerminal => {
                say(actions, "Enter configuration commands, one per line.  End with CNTL/Z.\n".into());
                self.rt.cli.mode = CliMode::GlobalConfig;
            }
            Cmd::Ping => self.start_ping(ip_arg(&args, 0), actions),

            Cmd::ShowArp => say(actions, self.show_arp(now)),
            Cmd::ShowInterfaces => say(actions, self.show_interfaces(None)),
            Cmd::ShowInterface => say(actions, self.show_interfaces(Some(iface_arg(&args, 0)))),
            Cmd::ShowIpInterfaceBrief => say(actions, self.show_ip_interface_brief()),
            Cmd::ShowIpRoute => say(actions, self.show_ip_route()),
            Cmd::ShowRunningConfig => say(actions, self.show_running_config()),
            Cmd::ShowStartupConfig => say(
                actions,
                match &self.startup_config {
                    Some(cfg) => cfg.clone(),
                    None => "startup-config is not present\n".into(),
                },
            ),
            Cmd::ShowVersion => say(actions, self.show_version()),
            Cmd::ShowHistory => say(actions, self.show_history()),
            Cmd::CopyRunStart => {
                say(actions, "Destination filename [startup-config]? \n".into());
                self.write_memory(actions);
            }
            Cmd::WriteMemory => self.write_memory(actions),
            Cmd::ClearArp => self.rt.arp.clear(),

            Cmd::Hostname => {
                let name = word_arg(&args, 0);
                if !name.starts_with(|c: char| c.is_ascii_alphabetic())
                    || name.len() > 63
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    say(actions, "% Hostname contains one or more illegal characters.\n".into());
                    return;
                }
                self.hostname = name;
                actions.push(Action::ConfigChanged);
            }
            Cmd::NoHostname => {
                self.hostname = DEFAULT_HOSTNAME.into();
                actions.push(Action::ConfigChanged);
            }
            Cmd::Interface => self.rt.cli.mode = CliMode::InterfaceConfig(iface_arg(&args, 0)),
            Cmd::IpRoute | Cmd::NoIpRoute => self.configure_static_route(cmd == Cmd::IpRoute, &args, actions),
            Cmd::Do => {
                // Run an EXEC command without leaving configuration mode.
                let saved = self.rt.cli.mode;
                self.rt.cli.mode = CliMode::PrivExec;
                let exec_line = line_arg(&args, 0);
                self.execute(&exec_line, caret_base + 3, now, actions);
                self.rt.cli.mode = saved;
            }

            Cmd::IpAddress | Cmd::NoIpAddress | Cmd::Shutdown | Cmd::NoShutdown | Cmd::Description
            | Cmd::NoDescription => {
                let CliMode::InterfaceConfig(i) = mode else { return };
                self.configure_interface(i, cmd, &args, actions);
            }
        }
    }

    fn logout(&mut self, actions: &mut Vec<Action>) {
        self.rt.cli.mode = CliMode::UserExec;
        actions.push(Action::Console(format!(
            "\n\n{} con0 is now available\n\n\nPress RETURN to get started.\n\n",
            self.hostname
        )));
    }

    fn write_memory(&mut self, actions: &mut Vec<Action>) {
        self.startup_config = Some(self.show_running_config());
        actions.push(Action::Console("Building configuration...\n[OK]\n".into()));
    }

    fn configure_interface(&mut self, i: usize, cmd: Cmd, args: &[Arg], actions: &mut Vec<Action>) {
        match cmd {
            Cmd::IpAddress => {
                let (ip, mask) = (ip_arg(args, 0), ip_arg(args, 1));
                if let Err(message) = self.validate_iface_addr(i, ip, mask) {
                    actions.push(Action::Console(message));
                    return;
                }
                self.interfaces[i].addr = Some(IfaceAddr { ip, mask });
                self.forget_arp_on(i);
            }
            Cmd::NoIpAddress => {
                self.interfaces[i].addr = None;
                self.forget_arp_on(i);
            }
            Cmd::Shutdown => self.interfaces[i].admin_up = false,
            Cmd::NoShutdown => self.interfaces[i].admin_up = true,
            Cmd::Description => {
                let text: String = line_arg(args, 0).chars().take(240).collect();
                self.interfaces[i].description = Some(text);
            }
            Cmd::NoDescription => self.interfaces[i].description = None,
            _ => return,
        }
        actions.push(Action::ConfigChanged);
    }

    fn validate_iface_addr(&self, i: usize, ip: Ipv4Addr, mask: Ipv4Addr) -> Result<(), String> {
        let prefix = match addr::mask_to_prefix(mask) {
            Some(p) if p > 0 => p,
            _ => return Err(format!("Bad mask 0x{:X} for address {ip}\n", u32::from(mask))),
        };
        let candidate = IfaceAddr { ip, mask };
        if prefix < 31 && (ip == candidate.network() || ip == addr::broadcast(ip, mask)) {
            return Err(format!("Bad mask /{prefix} for address {ip}\n"));
        }
        for (j, other) in self.interfaces.iter().enumerate() {
            if j == i {
                continue;
            }
            if let Some(b) = other.addr {
                if b.contains(ip) || candidate.contains(b.ip) {
                    return Err(format!("% {} overlaps with {}\n", candidate.network(), other.name));
                }
            }
        }
        Ok(())
    }

    fn configure_static_route(&mut self, add: bool, args: &[Arg], actions: &mut Vec<Action>) {
        let (network, mask) = (ip_arg(args, 0), ip_arg(args, 1));
        if addr::mask_to_prefix(mask).is_none() || addr::network(network, mask) != network {
            actions.push(Action::Console("%Inconsistent address and mask\n".into()));
            return;
        }
        let target = match args.get(2) {
            Some(Arg::Ip(nh)) => RouteTarget::NextHop(*nh),
            Some(Arg::Iface(i)) => RouteTarget::Interface(*i),
            _ => return,
        };
        let route = StaticRoute { network, mask, target };
        let existing = self.static_routes.iter().position(|r| *r == route);
        match (add, existing) {
            (true, None) => self.static_routes.push(route),
            (true, Some(_)) => return,
            (false, Some(pos)) => {
                self.static_routes.remove(pos);
            }
            (false, None) => {
                actions.push(Action::Console("%No matching route to delete\n".into()));
                return;
            }
        }
        actions.push(Action::ConfigChanged);
    }
}

// The parser guarantees argument types, so these only unwrap what the
// grammar already checked.
fn ip_arg(args: &[Arg], n: usize) -> Ipv4Addr {
    match args.get(n) {
        Some(Arg::Ip(ip)) => *ip,
        _ => Ipv4Addr::UNSPECIFIED,
    }
}

fn iface_arg(args: &[Arg], n: usize) -> usize {
    match args.get(n) {
        Some(Arg::Iface(i)) => *i,
        _ => 0,
    }
}

fn word_arg(args: &[Arg], n: usize) -> String {
    match args.get(n) {
        Some(Arg::Word(w)) => w.clone(),
        _ => String::new(),
    }
}

fn line_arg(args: &[Arg], n: usize) -> String {
    match args.get(n) {
        Some(Arg::Line(l)) => l.clone(),
        _ => String::new(),
    }
}
