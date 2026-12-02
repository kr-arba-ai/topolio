//! Command grammar and matcher.
//!
//! Every command is a [`Spec`]: a list of tokens, either fixed keywords or
//! typed arguments. Input is matched token by token like IOS does:
//! keywords may be abbreviated as long as the abbreviation is unique, an
//! unmatched token produces an error caret at its position, and running out
//! of tokens early yields "% Incomplete command."

use super::CliMode;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmd {
    // EXEC
    Enable,
    Disable,
    Exit,
    Logout,
    End,
    ConfigureTerminal,
    Ping,
    ShowArp,
    ShowInterfaces,
    ShowInterface,
    ShowIpInterfaceBrief,
    ShowIpRoute,
    ShowRunningConfig,
    ShowStartupConfig,
    ShowVersion,
    ShowHistory,
    CopyRunStart,
    WriteMemory,
    ClearArp,
    // global configuration
    Hostname,
    NoHostname,
    Interface,
    IpRoute,
    NoIpRoute,
    Do,
    // interface configuration
    IpAddress,
    NoIpAddress,
    Shutdown,
    NoShutdown,
    Description,
    NoDescription,
}

/// One token of a command pattern. The `&str`s are `?` help texts.
#[derive(Clone, Copy, Debug)]
pub enum Tok {
    Kw(&'static str, &'static str),
    Ip(&'static str),
    Word(&'static str),
    Iface,
    /// Swallows the rest of the line (e.g. `description`).
    Line(&'static str),
}

impl Tok {
    fn help_entry(&self) -> (String, String) {
        let (name, help) = match *self {
            Tok::Kw(k, h) => (k, h),
            Tok::Ip(h) => ("A.B.C.D", h),
            Tok::Word(h) => ("WORD", h),
            Tok::Iface => ("GigabitEthernet", "GigabitEthernet IEEE 802.3z"),
            Tok::Line(h) => ("LINE", h),
        };
        (name.to_string(), help.to_string())
    }
}

#[derive(Debug)]
pub struct Spec {
    pub cmd: Cmd,
    pub toks: &'static [Tok],
}

const fn spec(cmd: Cmd, toks: &'static [Tok]) -> Spec {
    Spec { cmd, toks }
}

use Tok::*;

const SHOW: Tok = Kw("show", "Show running system information");
const NO: Tok = Kw("no", "Negate a command or set its defaults");
const INTERFACES: Tok = Kw("interfaces", "Interface status and configuration");
const SHOW_IP: Tok = Kw("ip", "IP information");
const CONFIG_EXIT: Tok = Kw("exit", "Exit from configure mode");
const CONFIG_END: Tok = Kw("end", "Exit from configure mode");
const DO: Tok = Kw("do", "To run exec commands in config mode");
const SELECT_IFACE: Tok = Kw("interface", "Select an interface to configure");
const IP_ROUTE: [Tok; 2] = [
    Kw("ip", "Global IP configuration subcommands"),
    Kw("route", "Establish static routes"),
];
const IF_IP_ADDRESS: [Tok; 2] = [
    Kw("ip", "Interface Internet Protocol config commands"),
    Kw("address", "Set the IP address of an interface"),
];

/// Available in user and privileged EXEC.
static EXEC_COMMON: &[Spec] = &[
    spec(Cmd::Enable, &[Kw("enable", "Turn on privileged commands")]),
    spec(Cmd::Exit, &[Kw("exit", "Exit from the EXEC")]),
    spec(Cmd::Logout, &[Kw("logout", "Exit from the EXEC")]),
    spec(Cmd::Ping, &[Kw("ping", "Send echo messages"), Ip("Ping destination address")]),
    spec(Cmd::ShowArp, &[SHOW, Kw("arp", "Arp table")]),
    spec(Cmd::ShowInterfaces, &[SHOW, INTERFACES]),
    spec(Cmd::ShowInterface, &[SHOW, INTERFACES, Iface]),
    spec(
        Cmd::ShowIpInterfaceBrief,
        &[
            SHOW,
            SHOW_IP,
            Kw("interface", "IP interface status and configuration"),
            Kw("brief", "Brief summary of IP status and configuration"),
        ],
    ),
    spec(Cmd::ShowIpRoute, &[SHOW, SHOW_IP, Kw("route", "IP routing table")]),
    spec(Cmd::ShowVersion, &[SHOW, Kw("version", "System hardware and software status")]),
    spec(Cmd::ShowHistory, &[SHOW, Kw("history", "Display the session command history")]),
];

/// Privileged EXEC only.
static PRIV_ONLY: &[Spec] = &[
    spec(Cmd::Disable, &[Kw("disable", "Turn off privileged commands")]),
    spec(
        Cmd::ConfigureTerminal,
        &[
            Kw("configure", "Enter configuration mode"),
            Kw("terminal", "Configure from the terminal"),
        ],
    ),
    spec(Cmd::ShowRunningConfig, &[SHOW, Kw("running-config", "Current operating configuration")]),
    spec(Cmd::ShowStartupConfig, &[SHOW, Kw("startup-config", "Contents of startup configuration")]),
    spec(
        Cmd::CopyRunStart,
        &[
            Kw("copy", "Copy from one file to another"),
            Kw("running-config", "Copy from current system configuration"),
            Kw("startup-config", "Copy to startup configuration"),
        ],
    ),
    spec(Cmd::WriteMemory, &[Kw("write", "Write running configuration to memory")]),
    spec(
        Cmd::WriteMemory,
        &[Kw("write", "Write running configuration to memory"), Kw("memory", "Write to NV memory")],
    ),
    spec(
        Cmd::ClearArp,
        &[Kw("clear", "Reset functions"), Kw("arp-cache", "Clear the entire ARP cache")],
    ),
];

static GLOBAL_CONFIG: &[Spec] = &[
    spec(Cmd::Hostname, &[Kw("hostname", "Set system's network name"), Word("This system's network name")]),
    spec(Cmd::NoHostname, &[NO, Kw("hostname", "Set system's network name")]),
    spec(Cmd::Interface, &[SELECT_IFACE, Iface]),
    spec(
        Cmd::IpRoute,
        &[IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Ip("Forwarding router's address")],
    ),
    spec(
        Cmd::IpRoute,
        &[IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Iface],
    ),
    spec(
        Cmd::NoIpRoute,
        &[NO, IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Ip("Forwarding router's address")],
    ),
    spec(
        Cmd::NoIpRoute,
        &[NO, IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Iface],
    ),
    spec(Cmd::Exit, &[CONFIG_EXIT]),
    spec(Cmd::End, &[CONFIG_END]),
    spec(Cmd::Do, &[DO, Line("Exec Command")]),
];

static INTERFACE_CONFIG: &[Spec] = &[
    spec(Cmd::IpAddress, &[IF_IP_ADDRESS[0], IF_IP_ADDRESS[1], Ip("IP address"), Ip("IP subnet mask")]),
    spec(Cmd::NoIpAddress, &[NO, IF_IP_ADDRESS[0], IF_IP_ADDRESS[1]]),
    spec(Cmd::Shutdown, &[Kw("shutdown", "Shutdown the selected interface")]),
    spec(Cmd::NoShutdown, &[NO, Kw("shutdown", "Shutdown the selected interface")]),
    spec(
        Cmd::Description,
        &[Kw("description", "Interface specific description"), Line("Up to 240 characters describing this interface")],
    ),
    spec(Cmd::NoDescription, &[NO, Kw("description", "Interface specific description")]),
    spec(Cmd::Interface, &[SELECT_IFACE, Iface]),
    spec(Cmd::Exit, &[CONFIG_EXIT]),
    spec(Cmd::End, &[CONFIG_END]),
    spec(Cmd::Do, &[DO, Line("Exec Command")]),
];

pub fn specs_for(mode: CliMode) -> Vec<&'static Spec> {
    let groups: &[&'static [Spec]] = match mode {
        CliMode::UserExec => &[EXEC_COMMON],
        CliMode::PrivExec => &[EXEC_COMMON, PRIV_ONLY],
        CliMode::GlobalConfig => &[GLOBAL_CONFIG],
        CliMode::InterfaceConfig(_) => &[INTERFACE_CONFIG],
    };
    groups.iter().flat_map(|g| g.iter()).collect()
}

// ----- tokens ------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub text: String,
    /// Byte offset in the input line (used for the error caret).
    pub start: usize,
}

pub fn tokenize(line: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut start = None;
    for (i, c) in line.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = start.take() {
                tokens.push(Token { text: line[s..i].to_string(), start: s });
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        tokens.push(Token { text: line[s..].to_string(), start: s });
    }
    merge_split_interface_names(tokens)
}

/// IOS accepts `interface GigabitEthernet 0/0` as well as `interface g0/0`.
/// Join an interface-type word with the port number that follows it.
fn merge_split_interface_names(tokens: Vec<Token>) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    for token in tokens {
        if let Some(prev) = out.last_mut() {
            let prev_is_type = prev.text.chars().all(|c| c.is_ascii_alphabetic())
                && "gigabitethernet".starts_with(&prev.text.to_ascii_lowercase());
            let is_port = token.text.starts_with(|c: char| c.is_ascii_digit()) && token.text.contains('/');
            if prev_is_type && is_port {
                prev.text.push_str(&token.text);
                continue;
            }
        }
        out.push(token);
    }
    out
}

// ----- matching ----------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum Arg {
    Ip(Ipv4Addr),
    Word(String),
    Iface(usize),
    Line(String),
}

#[derive(Debug, PartialEq)]
pub struct Parsed {
    pub cmd: Cmd,
    pub args: Vec<Arg>,
}

#[derive(Debug, PartialEq)]
pub enum ParseError {
    Ambiguous,
    /// `offset` is the byte position of the bad token; `token` its index.
    Invalid { offset: usize, token: usize },
    Incomplete,
}

/// Resolves interface names for the device being configured.
pub type IfaceResolver<'a> = &'a dyn Fn(&str) -> Option<usize>;

struct Candidate {
    spec: &'static Spec,
    args: Vec<Arg>,
    /// A `Line` token consumed the rest of the input.
    finished: bool,
}

fn accept(tok: &Tok, text: &str, rest_of_line: &str, resolve: IfaceResolver) -> Option<Arg> {
    match tok {
        Tok::Kw(..) => None,
        Tok::Ip(_) => text.parse().ok().map(Arg::Ip),
        Tok::Word(_) => Some(Arg::Word(text.to_string())),
        Tok::Iface => resolve(text).map(Arg::Iface),
        Tok::Line(_) => Some(Arg::Line(rest_of_line.trim_end().to_string())),
    }
}

/// Feeds `tokens` through every spec and returns the specs still matching.
fn advance(
    specs: &[&'static Spec],
    tokens: &[Token],
    line: &str,
    resolve: IfaceResolver,
) -> Result<Vec<Candidate>, ParseError> {
    let mut alive: Vec<Candidate> = specs
        .iter()
        .map(|s| Candidate { spec: s, args: Vec::new(), finished: false })
        .collect();

    for (i, token) in tokens.iter().enumerate() {
        let word = token.text.to_ascii_lowercase();

        let mut keywords: Vec<&'static str> = alive
            .iter()
            .filter(|c| !c.finished)
            .filter_map(|c| match c.spec.toks.get(i) {
                Some(Tok::Kw(k, _)) if k.starts_with(&word) => Some(*k),
                _ => None,
            })
            .collect();
        keywords.sort_unstable();
        keywords.dedup();

        // Keywords take precedence over free-form arguments.
        let next: Vec<Candidate> = if !keywords.is_empty() {
            let chosen = match keywords.iter().find(|k| **k == word) {
                Some(exact) => *exact,
                None if keywords.len() == 1 => keywords[0],
                None => return Err(ParseError::Ambiguous),
            };
            alive
                .into_iter()
                .filter(|c| c.finished || matches!(c.spec.toks.get(i), Some(Tok::Kw(k, _)) if *k == chosen))
                .collect()
        } else {
            alive
                .into_iter()
                .filter_map(|mut c| {
                    if c.finished {
                        return Some(c);
                    }
                    let tok = c.spec.toks.get(i)?;
                    let arg = accept(tok, &token.text, &line[token.start..], resolve)?;
                    c.finished = matches!(tok, Tok::Line(_));
                    c.args.push(arg);
                    Some(c)
                })
                .collect()
        };

        if next.is_empty() {
            return Err(ParseError::Invalid { offset: token.start, token: i });
        }
        alive = next;
    }
    Ok(alive)
}

pub fn parse(
    specs: &[&'static Spec],
    tokens: &[Token],
    line: &str,
    resolve: IfaceResolver,
) -> Result<Parsed, ParseError> {
    let n = tokens.len();
    advance(specs, tokens, line, resolve)?
        .into_iter()
        .find(|c| c.finished || c.spec.toks.len() == n)
        .map(|c| Parsed { cmd: c.spec.cmd, args: c.args })
        .ok_or(ParseError::Incomplete)
}

/// Context help for `input?`. `show ?` lists what can follow `show`;
/// `sh?` lists the keywords starting with `sh`.
pub fn help(
    specs: &[&'static Spec],
    input: &str,
    resolve: IfaceResolver,
) -> Result<Vec<(String, String)>, ParseError> {
    let tokens = tokenize(input);
    let partial = !input.is_empty() && !input.ends_with(char::is_whitespace);
    let mut out: Vec<(String, String)> = Vec::new();

    if partial {
        let Some((last, before)) = tokens.split_last() else { return Ok(out) };
        let alive = advance(specs, before, input, resolve)?;
        let word = last.text.to_ascii_lowercase();
        for c in alive.iter().filter(|c| !c.finished) {
            if let Some(Tok::Kw(k, h)) = c.spec.toks.get(before.len()) {
                if k.starts_with(&word) && !out.iter().any(|(o, _)| o == k) {
                    out.push((k.to_string(), h.to_string()));
                }
            }
        }
        if out.is_empty() {
            return Err(ParseError::Invalid { offset: last.start, token: before.len() });
        }
    } else {
        let n = tokens.len();
        for c in advance(specs, &tokens, input, resolve)? {
            let entry = if c.finished || c.spec.toks.len() == n {
                ("<cr>".to_string(), String::new())
            } else {
                c.spec.toks[n].help_entry()
            };
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    // Alphabetical, with <cr> last, like IOS.
    out.sort_by(|a, b| (a.0 == "<cr>", &a.0).cmp(&(b.0 == "<cr>", &b.0)));
    Ok(out)
}

/// Tab completion of the last keyword, e.g. `conf` -> `configure `.
pub fn complete(specs: &[&'static Spec], input: &str, resolve: IfaceResolver) -> Option<String> {
    if input.is_empty() || input.ends_with(char::is_whitespace) {
        return None;
    }
    let tokens = tokenize(input);
    let (last, before) = tokens.split_last()?;
    let alive = advance(specs, before, input, resolve).ok()?;
    let word = last.text.to_ascii_lowercase();
    let mut keywords: Vec<&str> = alive
        .iter()
        .filter(|c| !c.finished)
        .filter_map(|c| match c.spec.toks.get(before.len()) {
            Some(Tok::Kw(k, _)) if k.starts_with(&word) => Some(*k),
            _ => None,
        })
        .collect();
    keywords.sort_unstable();
    keywords.dedup();
    let keyword = match keywords.as_slice() {
        [only] => *only,
        many => *many.iter().find(|k| **k == word)?,
    };
    Some(format!("{}{} ", &input[..last.start], keyword))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_ifaces(_: &str) -> Option<usize> {
        None
    }

    fn one_iface(s: &str) -> Option<usize> {
        (s.eq_ignore_ascii_case("g0/0") || s.eq_ignore_ascii_case("gigabitethernet0/0")).then_some(0)
    }

    fn run(mode: CliMode, line: &str) -> Result<Parsed, ParseError> {
        parse(&specs_for(mode), &tokenize(line), line, &one_iface)
    }

    #[test]
    fn abbreviations() {
        assert_eq!(run(CliMode::PrivExec, "sh ip int br").unwrap().cmd, Cmd::ShowIpInterfaceBrief);
        assert_eq!(run(CliMode::PrivExec, "conf t").unwrap().cmd, Cmd::ConfigureTerminal);
        assert_eq!(run(CliMode::InterfaceConfig(0), "no sh").unwrap().cmd, Cmd::NoShutdown);
        assert_eq!(
            run(CliMode::GlobalConfig, "int GigabitEthernet 0/0").unwrap().args,
            vec![Arg::Iface(0)]
        );
    }

    #[test]
    fn errors() {
        assert_eq!(run(CliMode::PrivExec, "co t"), Err(ParseError::Ambiguous));
        assert_eq!(run(CliMode::PrivExec, "show"), Err(ParseError::Incomplete));
        assert_eq!(
            run(CliMode::PrivExec, "show ipx"),
            Err(ParseError::Invalid { offset: 5, token: 1 })
        );
        assert_eq!(run(CliMode::UserExec, "conf t"), Err(ParseError::Invalid { offset: 0, token: 0 }));
    }

    #[test]
    fn help_and_complete() {
        let specs = specs_for(CliMode::PrivExec);
        let h = help(&specs, "show ip ", &no_ifaces).unwrap();
        assert_eq!(h.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(), ["interface", "route"]);
        assert_eq!(complete(&specs, "conf", &no_ifaces).as_deref(), Some("configure "));
        assert_eq!(complete(&specs, "c", &no_ifaces), None);
    }
}
