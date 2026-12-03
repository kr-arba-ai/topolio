//! Command line of the firewall appliance. Its syntax differs from IOS:
//! `nameif` / `security-level` on interfaces, `route IF NET MASK GW`,
//! `object network`, `access-list NAME extended ...`, `access-group`,
//! `dhcpd`, `telnet|ssh HOST MASK IF`, `show conn`, `show xlate`, ...
//! Show commands also work in configuration mode, as on the appliance.

use super::commands::{iface_arg, ip_arg, line_arg, num_arg, word_arg};
use super::mgmt::parse_severity;
use super::parser::{spec, Arg, AsaCmd, Cmd, Spec, Tok, Tok::*, CLEAR, CONFIG_END, CONFIG_EXIT, NO, SELECT_IFACE, SHOW};
use super::CliMode;
use crate::addr;
use crate::asa::{parse_ace, AsaAcl, AsaIface, DhcpdScope, MgmtHost, NatKind, ObjectNat, FIREWALL_MODEL, INSPECTIONS};
use crate::device::Action;
use crate::interface::IfaceAddr;
use crate::mgmt::{type5, LocalUser, Login, SEVERITIES};
use crate::router::{RouteTarget, Router, StaticRoute};
use std::fmt::Write;
use std::net::Ipv4Addr;

const fn a(cmd: AsaCmd, toks: &'static [Tok]) -> Spec {
    spec(Cmd::Asa(cmd), toks)
}

const IFNAME: Tok = Word("Name of interface");
const LOGGING: Tok = Kw("logging", "Configure logging levels, recipients and other options");
const SNMP: Tok = Kw("snmp-server", "Configure the SNMP options");
const DHCPD: Tok = Kw("dhcpd", "Configure DHCP Server");
const OBJECT: Tok = Kw("object", "Configure an object");
const NETWORK: Tok = Kw("network", "Specifies a host, subnet or range IP addresses");
const ACCESS_LIST: Tok = Kw("access-list", "Configure an access control element");
const EXTENDED: Tok = Kw("extended", "Configure an access policy for IP traffic through the system");
const ACCESS_GROUP: Tok = Kw("access-group", "Bind an access-list to an interface to filter traffic");
const CRYPTO_KEY_GEN: [Tok; 4] = [
    Kw("crypto", "Configure IPSec, ISAKMP, Certification authority, key"),
    Kw("key", "Long term key operations"),
    Kw("generate", "Generate new keys"),
    Kw("rsa", "Generate RSA keys"),
];
const AAA_AUTH: [Tok; 2] = [Kw("aaa", "Enable, disable, or view user authentication"), Kw("authentication", "Enable or disable user authentication")];
const CONSOLE: Tok = Kw("console", "Specify this keyword to identify console access");
const LOCAL: Tok = Kw("LOCAL", "Use the local user database");

/// Shows, in EXEC and configuration modes.
static ASA_SHOW: &[Spec] = &[
    spec(Cmd::ShowVersion, &[SHOW, Kw("version", "Display the system software version")]),
    spec(Cmd::ShowHistory, &[SHOW, Kw("history", "Display the session command history")]),
    a(AsaCmd::ShowConn, &[SHOW, Kw("conn", "Display connection information")]),
    a(AsaCmd::ShowXlate, &[SHOW, Kw("xlate", "Show current translation information")]),
    a(AsaCmd::ShowRoute, &[SHOW, Kw("route", "Show the routing table")]),
    a(AsaCmd::ShowNameif, &[SHOW, Kw("nameif", "Show interface names and security levels")]),
    a(AsaCmd::ShowInterfaceIpBrief, &[SHOW, Kw("interface", "Display interface information"), Kw("ip", "Display IP information"), Kw("brief", "Brief summary")]),
    spec(Cmd::ShowInterfaces, &[SHOW, Kw("interface", "Display interface information")]),
    a(AsaCmd::ShowAccessList, &[SHOW, Kw("access-list", "Show hit counters of access lists")]),
    a(AsaCmd::ShowNat, &[SHOW, Kw("nat", "Show NAT policy")]),
    a(AsaCmd::ShowDhcpdBinding, &[SHOW, Kw("dhcpd", "Show DHCP server information"), Kw("binding", "Show DHCP leases")]),
    a(AsaCmd::ShowArp, &[SHOW, Kw("arp", "Show the ARP table")]),
    spec(Cmd::ShowLogging, &[SHOW, Kw("logging", "Show the logging buffer")]),
    spec(Cmd::ShowUsers, &[SHOW, Kw("users", "Show logged-in users")]),
    a(AsaCmd::ShowSshSessions, &[SHOW, Kw("ssh", "Show SSH information"), Kw("sessions", "Show active SSH sessions")]),
    spec(Cmd::ShowRunningConfig, &[SHOW, Kw("running-config", "Show the current operating configuration")]),
    spec(Cmd::ShowStartupConfig, &[SHOW, Kw("startup-config", "Show the startup configuration")]),
    spec(Cmd::ShowSnmp, &[SHOW, Kw("snmp-server", "Show SNMP statistics"), Kw("statistics", "SNMP statistics")]),
    a(AsaCmd::Ping, &[Kw("ping", "Send echo messages"), Ip("Destination address")]),
    a(AsaCmd::Ping, &[Kw("ping", "Send echo messages"), IFNAME, Ip("Destination address")]),
];

static ASA_USER: &[Spec] = &[
    spec(Cmd::Enable, &[Kw("enable", "Turn on privileged mode")]),
    spec(Cmd::Exit, &[Kw("exit", "Exit from the EXEC")]),
    spec(Cmd::Logout, &[Kw("logout", "Exit from the EXEC")]),
    spec(Cmd::Logout, &[Kw("quit", "Exit from the EXEC")]),
];

static ASA_PRIV: &[Spec] = &[
    spec(Cmd::Disable, &[Kw("disable", "Turn off privileged mode")]),
    spec(Cmd::ConfigureTerminal, &[Kw("configure", "Configuration commands"), Kw("terminal", "Configure using terminal/console")]),
    spec(Cmd::CopyRunStart, &[Kw("copy", "Copy from one file to another"), Kw("running-config", "Copy from the running configuration"), Kw("startup-config", "Copy to the startup configuration")]),
    spec(Cmd::WriteMemory, &[Kw("write", "Write config to memory"), Kw("memory", "Save the active configuration")]),
    spec(Cmd::WriteMemory, &[Kw("write", "Write config to memory")]),
    a(AsaCmd::ClearConn, &[CLEAR, Kw("conn", "Clear connections")]),
    a(AsaCmd::ClearXlate, &[CLEAR, Kw("xlate", "Clear translations")]),
    a(AsaCmd::ClearAccessListCounters, &[CLEAR, Kw("access-list", "Clear access list counters"), Word("Access list name"), Kw("counters", "Clear hit counters")]),
    spec(Cmd::ClearLogging, &[CLEAR, Kw("logging", "Clear logging buffer"), Kw("buffer", "Clear the logging buffer")]),
];

static ASA_CONFIG_COMMON: &[Spec] = &[spec(Cmd::Exit, &[CONFIG_EXIT]), spec(Cmd::End, &[CONFIG_END])];

static ASA_GLOBAL: &[Spec] = &[
    spec(Cmd::Hostname, &[Kw("hostname", "Change host name of the system"), Word("New name for this host")]),
    spec(Cmd::Interface, &[SELECT_IFACE, Iface]),
    a(AsaCmd::Route, &[Kw("route", "Configure a static route for an interface"), IFNAME, Ip("Destination network"), Ip("Netmask"), Ip("Gateway address")]),
    a(AsaCmd::Route, &[Kw("route", "Configure a static route for an interface"), IFNAME, Ip("Destination network"), Ip("Netmask"), Ip("Gateway address"), Num(1, 255, "Distance metric")]),
    a(AsaCmd::NoRoute, &[NO, Kw("route", "Configure a static route for an interface"), IFNAME, Ip("Destination network"), Ip("Netmask"), Ip("Gateway address")]),
    a(AsaCmd::ObjectNetwork, &[OBJECT, NETWORK, Word("Object name")]),
    a(AsaCmd::NoObjectNetwork, &[NO, OBJECT, NETWORK, Word("Object name")]),
    a(AsaCmd::AccessList, &[ACCESS_LIST, Word("Access list identifier"), EXTENDED, Line("permit|deny PROTOCOL SOURCE DESTINATION [eq PORT | ICMP-TYPE]")]),
    a(AsaCmd::NoAccessList, &[NO, ACCESS_LIST, Word("Access list identifier"), EXTENDED, Line("The line to remove")]),
    a(AsaCmd::NoAccessList, &[NO, ACCESS_LIST, Word("Access list identifier")]),
    a(AsaCmd::AccessGroup, &[ACCESS_GROUP, Word("Access list identifier"), Kw("in", "Filter incoming traffic"), Kw("interface", "Name of the interface"), IFNAME]),
    a(AsaCmd::NoAccessGroup, &[NO, ACCESS_GROUP, Word("Access list identifier"), Kw("in", "Filter incoming traffic"), Kw("interface", "Name of the interface"), IFNAME]),
    a(AsaCmd::SameSecurity, &[Kw("same-security-traffic", "Enable same security level interfaces to communicate"), Kw("permit", "Permit communication"), Kw("inter-interface", "Between interfaces with the same security level")]),
    a(AsaCmd::NoSameSecurity, &[NO, Kw("same-security-traffic", "Enable same security level interfaces to communicate"), Kw("permit", "Permit communication"), Kw("inter-interface", "Between interfaces with the same security level")]),
    a(AsaCmd::PolicyMap, &[Kw("policy-map", "Configure MPF Policy Map"), Word("Policy map name (global_policy)")]),
    a(AsaCmd::DhcpdAddress, &[DHCPD, Kw("address", "Configure the IP pool address range"), Word("Start-End address, e.g. 192.168.1.10-192.168.1.50"), IFNAME]),
    a(AsaCmd::NoDhcpdAddress, &[NO, DHCPD, Kw("address", "Configure the IP pool address range"), Word("Start-End address"), IFNAME]),
    a(AsaCmd::DhcpdDns, &[DHCPD, Kw("dns", "Configure the IP addresses of the DNS servers"), Ip("DNS server address")]),
    a(AsaCmd::NoDhcpdDns, &[NO, DHCPD, Kw("dns", "Configure the IP addresses of the DNS servers")]),
    a(AsaCmd::DhcpdEnable, &[DHCPD, Kw("enable", "Enable the DHCP server"), IFNAME]),
    a(AsaCmd::NoDhcpdEnable, &[NO, DHCPD, Kw("enable", "Enable the DHCP server"), IFNAME]),
    a(AsaCmd::TelnetHost, &[Kw("telnet", "Add telnet access to system console"), Ip("IP address of a host or network"), Ip("Netmask"), IFNAME]),
    a(AsaCmd::NoTelnetHost, &[NO, Kw("telnet", "Add telnet access to system console"), Ip("IP address"), Ip("Netmask"), IFNAME]),
    a(AsaCmd::SshHost, &[Kw("ssh", "Configure SSH options"), Ip("IP address of a host or network"), Ip("Netmask"), IFNAME]),
    a(AsaCmd::NoSshHost, &[NO, Kw("ssh", "Configure SSH options"), Ip("IP address"), Ip("Netmask"), IFNAME]),
    a(AsaCmd::SshVersion, &[Kw("ssh", "Configure SSH options"), Kw("version", "Specify SSH version"), Num(1, 2, "SSH version")]),
    a(AsaCmd::Passwd, &[Kw("passwd", "Change Telnet console access password"), Line("The password")]),
    a(AsaCmd::AaaSshLocal, &[AAA_AUTH[0], AAA_AUTH[1], Kw("ssh", "SSH"), CONSOLE, LOCAL]),
    a(AsaCmd::AaaTelnetLocal, &[AAA_AUTH[0], AAA_AUTH[1], Kw("telnet", "Telnet"), CONSOLE, LOCAL]),
    a(AsaCmd::NoAaaTelnetLocal, &[NO, AAA_AUTH[0], AAA_AUTH[1], Kw("telnet", "Telnet"), CONSOLE, LOCAL]),
    a(AsaCmd::UsernamePassword, &[Kw("username", "Configure user authentication local database"), Word("User name"), Kw("password", "Set the password"), Word("The password")]),
    a(AsaCmd::UsernamePasswordPriv, &[Kw("username", "Configure user authentication local database"), Word("User name"), Kw("password", "Set the password"), Word("The password"), Kw("privilege", "Set the privilege level"), Num(0, 15, "Privilege level")]),
    a(AsaCmd::NoUsername, &[NO, Kw("username", "Configure user authentication local database"), Word("User name")]),
    a(AsaCmd::EnablePassword, &[Kw("enable", "Configure the password for the enable command"), Kw("password", "Assign the privileged level password"), Word("The password")]),
    a(AsaCmd::NoEnablePassword, &[NO, Kw("enable", "Configure the password for the enable command"), Kw("password", "Assign the privileged level password")]),
    a(AsaCmd::DomainName, &[Kw("domain-name", "Change domain name"), Word("Domain name")]),
    a(AsaCmd::CryptoKeyRsa, &[CRYPTO_KEY_GEN[0], CRYPTO_KEY_GEN[1], CRYPTO_KEY_GEN[2], CRYPTO_KEY_GEN[3]]),
    a(AsaCmd::CryptoKeyRsaModulus, &[CRYPTO_KEY_GEN[0], CRYPTO_KEY_GEN[1], CRYPTO_KEY_GEN[2], CRYPTO_KEY_GEN[3], Kw("modulus", "Key size"), Num(512, 4096, "Modulus size in bits")]),
    a(AsaCmd::LoggingEnable, &[LOGGING, Kw("enable", "Enable logging")]),
    a(AsaCmd::NoLoggingEnable, &[NO, LOGGING, Kw("enable", "Enable logging")]),
    a(AsaCmd::LoggingHost, &[LOGGING, Kw("host", "Set syslog server IP address"), IFNAME, Ip("IP address of the syslog server")]),
    a(AsaCmd::NoLoggingHost, &[NO, LOGGING, Kw("host", "Set syslog server IP address"), IFNAME, Ip("IP address of the syslog server")]),
    a(AsaCmd::LoggingTrap, &[LOGGING, Kw("trap", "Set the syslog server logging level"), Word("Level (0-7 or a name)")]),
    a(AsaCmd::LoggingConsole, &[LOGGING, Kw("console", "Set the console logging level"), Word("Level (0-7 or a name)")]),
    a(AsaCmd::NoLoggingConsole, &[NO, LOGGING, Kw("console", "Set the console logging level")]),
    a(AsaCmd::LoggingTimestamp, &[LOGGING, Kw("timestamp", "Add timestamps to syslog messages")]),
    a(AsaCmd::SnmpCommunity, &[SNMP, Kw("community", "Set the community string"), Word("Community string")]),
    a(AsaCmd::NoSnmpCommunity, &[NO, SNMP, Kw("community", "Set the community string"), Word("Community string")]),
    a(AsaCmd::SnmpLocation, &[SNMP, Kw("location", "Text for sysLocation"), Line("Location")]),
    a(AsaCmd::SnmpContact, &[SNMP, Kw("contact", "Text for sysContact"), Line("Contact")]),
];

static ASA_INTERFACE: &[Spec] = &[
    a(AsaCmd::Nameif, &[Kw("nameif", "Assign name to interface"), Word("Name for the interface")]),
    a(AsaCmd::NoNameif, &[NO, Kw("nameif", "Assign name to interface")]),
    a(AsaCmd::SecurityLevel, &[Kw("security-level", "Specify the security level of this interface"), Num(0, 100, "Security level")]),
    a(AsaCmd::NoSecurityLevel, &[NO, Kw("security-level", "Specify the security level of this interface")]),
    a(AsaCmd::IpAddress, &[Kw("ip", "Configure the IP address"), Kw("address", "Set the IP address"), Ip("IP address"), Ip("Netmask")]),
    a(AsaCmd::NoIpAddress, &[NO, Kw("ip", "Configure the IP address"), Kw("address", "Set the IP address")]),
    spec(Cmd::Shutdown, &[Kw("shutdown", "Shutdown the selected interface")]),
    spec(Cmd::NoShutdown, &[NO, Kw("shutdown", "Shutdown the selected interface")]),
    spec(Cmd::Description, &[Kw("description", "Interface specific description"), Line("Description")]),
    spec(Cmd::NoDescription, &[NO, Kw("description", "Interface specific description")]),
    spec(Cmd::Interface, &[SELECT_IFACE, Iface]),
];

static ASA_OBJECT: &[Spec] = &[
    a(AsaCmd::ObjSubnet, &[Kw("subnet", "Enter an IP subnet"), Ip("Network address"), Ip("Netmask")]),
    a(AsaCmd::ObjHost, &[Kw("host", "Enter a host IP address"), Ip("Host address")]),
    a(AsaCmd::ObjNat, &[Kw("nat", "Enable NAT on this object"), Line("(real_ifc,mapped_ifc) dynamic interface | static MAPPED_IP")]),
    a(AsaCmd::NoObjNat, &[NO, Kw("nat", "Disable NAT on this object")]),
];

static ASA_PMAP: &[Spec] = &[a(AsaCmd::PolicyClass, &[Kw("class", "Policy criteria"), Word("Class map name (inspection_default)")])];

static ASA_PCLASS: &[Spec] = &[
    a(AsaCmd::Inspect, &[Kw("inspect", "Protocol inspection services"), Word("Protocol: dns, ftp, http, icmp, ...")]),
    a(AsaCmd::NoInspect, &[NO, Kw("inspect", "Protocol inspection services"), Word("Protocol")]),
];

/// The firewall's command set in `mode`.
pub fn specs(mode: CliMode) -> Vec<&'static Spec> {
    let groups: &[&'static [Spec]] = match mode {
        CliMode::UserExec => &[ASA_USER, ASA_SHOW],
        CliMode::PrivExec => &[ASA_USER, ASA_PRIV, ASA_SHOW],
        CliMode::GlobalConfig => &[ASA_GLOBAL, ASA_SHOW, ASA_CONFIG_COMMON],
        CliMode::InterfaceConfig(_) => &[ASA_INTERFACE, ASA_SHOW, ASA_CONFIG_COMMON],
        CliMode::NetworkObject(_) => &[ASA_OBJECT, ASA_CONFIG_COMMON],
        CliMode::AsaPolicyMap => &[ASA_PMAP, ASA_CONFIG_COMMON],
        CliMode::AsaPolicyClass => &[ASA_PCLASS, ASA_CONFIG_COMMON],
        _ => &[],
    };
    groups.iter().flat_map(|g| g.iter()).collect()
}

fn mgmt_host(args: &[Arg]) -> MgmtHost {
    let (ip, mask) = (ip_arg(args, 0), ip_arg(args, 1));
    MgmtHost { network: addr::network(ip, mask), mask, iface: word_arg(args, 2) }
}

impl Router {
    /// Runs a firewall command.
    pub(crate) fn run_asa(&mut self, cmd: AsaCmd, args: &[Arg], now: u64, actions: &mut Vec<Action>) {
        let say = |actions: &mut Vec<Action>, text: String| actions.push(Action::Console(text));
        let mode = self.shell.mode;
        match cmd {
            AsaCmd::ShowConn => return say(actions, self.show_conn(now)),
            AsaCmd::ClearConn => return self.clear_conn(),
            AsaCmd::ShowXlate => return say(actions, self.show_xlate(now)),
            AsaCmd::ClearXlate => return self.clear_xlate(),
            AsaCmd::ShowRoute => return say(actions, self.show_route()),
            AsaCmd::ShowNameif => return say(actions, self.show_nameif()),
            AsaCmd::ShowInterfaceIpBrief => return say(actions, self.show_interface_ip_brief()),
            AsaCmd::ShowAccessList => return say(actions, self.show_asa_access_list()),
            AsaCmd::ClearAccessListCounters => {
                let name = word_arg(args, 0);
                self.rt.asa.hits.retain(|(n, _), _| *n != name);
                return;
            }
            AsaCmd::ShowNat => return say(actions, self.show_nat()),
            AsaCmd::ShowDhcpdBinding => return say(actions, self.show_dhcpd_binding()),
            AsaCmd::ShowArp => {
                let mut out = String::new();
                for (ip, e) in &self.rt.arp {
                    let name = self.nameif(e.iface).unwrap_or("?");
                    let _ = writeln!(out, "\t{name} {ip} {} {}", e.mac, now.saturating_sub(e.learned_at_ms) / 1000);
                }
                return say(actions, out);
            }
            AsaCmd::ShowSshSessions => return say(actions, crate::mgmt::show_ssh(&self.shell, true)),
            AsaCmd::Ping => {
                let ip = args.iter().find_map(|a| if let Arg::Ip(ip) = a { Some(*ip) } else { None }).unwrap_or(Ipv4Addr::UNSPECIFIED);
                return self.start_ping(ip, actions);
            }
            _ => {}
        }
        let Some(asa) = self.asa.as_mut() else { return };
        let iface = match mode {
            CliMode::InterfaceConfig(i) => Some(i),
            _ => None,
        };
        let iface_name = iface.map(|i| self.interfaces[i].name.clone()).unwrap_or_default();
        match cmd {
            AsaCmd::Nameif => {
                let name = word_arg(args, 0);
                let entry = asa.ifaces.entry(iface_name.clone()).or_default();
                let level = if name.eq_ignore_ascii_case("inside") { 100 } else { 0 };
                if entry.security.is_none() {
                    say(actions, format!("INFO: Security level for \"{name}\" set to {level} by default.\n"));
                    entry.security = Some(level);
                }
                entry.nameif = Some(name);
            }
            AsaCmd::NoNameif => {
                if let Some(e) = asa.ifaces.get_mut(&iface_name) {
                    e.nameif = None;
                }
            }
            AsaCmd::SecurityLevel => asa.ifaces.entry(iface_name).or_insert_with(AsaIface::default).security = Some(num_arg(args, 0) as u8),
            AsaCmd::NoSecurityLevel => {
                if let Some(e) = asa.ifaces.get_mut(&iface_name) {
                    e.security = None;
                }
            }
            AsaCmd::IpAddress | AsaCmd::NoIpAddress => {
                let Some(i) = iface else { return };
                if cmd == AsaCmd::IpAddress {
                    let (ip, mask) = (ip_arg(args, 0), ip_arg(args, 1));
                    if addr::mask_to_prefix(mask).is_none() {
                        return say(actions, format!("ERROR: {mask} is not a valid netmask\n"));
                    }
                    let clash = self.interfaces.iter().enumerate().any(|(j, o)| j != i && o.addr.is_some_and(|x| x.contains(ip) || IfaceAddr { ip, mask }.contains(x.ip)));
                    if clash {
                        return say(actions, "ERROR: This address conflicts with another interface's network\n".into());
                    }
                    self.interfaces[i].addr = Some(IfaceAddr { ip, mask });
                } else {
                    self.interfaces[i].addr = None;
                }
                self.forget_arp_on(i);
            }
            AsaCmd::Route | AsaCmd::NoRoute => {
                let (network, mask, gw) = (ip_arg(args, 1), ip_arg(args, 2), ip_arg(args, 3));
                let route = StaticRoute { network: addr::network(network, mask), mask, target: RouteTarget::NextHop(gw) };
                self.static_routes.retain(|r| *r != route);
                if cmd == AsaCmd::Route {
                    if self.iface_by_nameif(&word_arg(args, 0)).is_none() {
                        return say(actions, format!("ERROR: Interface name {} does not exist\n", word_arg(args, 0)));
                    }
                    self.static_routes.push(route);
                }
            }
            AsaCmd::ObjectNetwork => {
                let i = asa.object_mut(&word_arg(args, 0));
                self.shell.mode = CliMode::NetworkObject(i);
            }
            AsaCmd::NoObjectNetwork => {
                let name = word_arg(args, 0);
                asa.objects.retain(|o| o.name != name);
            }
            AsaCmd::ObjSubnet | AsaCmd::ObjHost => {
                let CliMode::NetworkObject(o) = mode else { return };
                let (ip, mask) = if cmd == AsaCmd::ObjHost { (ip_arg(args, 0), Ipv4Addr::BROADCAST) } else { (ip_arg(args, 0), ip_arg(args, 1)) };
                if addr::mask_to_prefix(mask).is_none() || addr::network(ip, mask) != ip {
                    return say(actions, "ERROR: IP address,mask doesn't pair\n".into());
                }
                if let Some(obj) = asa.objects.get_mut(o) {
                    obj.subnet = Some((ip, mask));
                }
            }
            AsaCmd::ObjNat => {
                let CliMode::NetworkObject(o) = mode else { return };
                match parse_object_nat(&line_arg(args, 0)) {
                    Ok(nat) => {
                        if let Some(obj) = asa.objects.get_mut(o) {
                            obj.nat = Some(nat);
                        }
                    }
                    Err(e) => say(actions, format!("{e}\n")),
                }
            }
            AsaCmd::NoObjNat => {
                let CliMode::NetworkObject(o) = mode else { return };
                if let Some(obj) = asa.objects.get_mut(o) {
                    obj.nat = None;
                }
            }
            AsaCmd::AccessList => {
                let name = word_arg(args, 0);
                match parse_ace(&line_arg(args, 1), asa) {
                    Ok(ace) => {
                        match asa.acls.iter_mut().find(|a| a.name == name) {
                            Some(acl) => acl.lines.push(ace),
                            None => asa.acls.push(AsaAcl { name, lines: vec![ace] }),
                        }
                    }
                    Err(e) => say(actions, format!("{e}\n")),
                }
            }
            AsaCmd::NoAccessList => {
                let name = word_arg(args, 0);
                if args.len() > 1 {
                    let Ok(ace) = parse_ace(&line_arg(args, 1), asa) else { return };
                    if let Some(acl) = asa.acls.iter_mut().find(|a| a.name == name) {
                        acl.lines.retain(|l| *l != ace);
                    }
                    asa.acls.retain(|a| !a.lines.is_empty());
                } else {
                    asa.acls.retain(|a| a.name != name);
                    asa.access_groups.retain(|_, acl| *acl != name);
                }
                self.rt.asa.hits.clear();
            }
            AsaCmd::AccessGroup => {
                let (acl, ifname) = (word_arg(args, 0), word_arg(args, 1));
                if asa.acl(&acl).is_none() {
                    return say(actions, format!("ERROR: access-list <{acl}> does not exist\n"));
                }
                if !asa.ifaces.values().any(|i| i.nameif.as_deref() == Some(ifname.as_str())) {
                    return say(actions, format!("ERROR: Interface {ifname} does not exist\n"));
                }
                asa.access_groups.insert(ifname, acl);
            }
            AsaCmd::NoAccessGroup => {
                asa.access_groups.remove(&word_arg(args, 1));
            }
            AsaCmd::SameSecurity => asa.same_security = true,
            AsaCmd::NoSameSecurity => asa.same_security = false,
            AsaCmd::PolicyMap => self.shell.mode = CliMode::AsaPolicyMap,
            AsaCmd::PolicyClass => self.shell.mode = CliMode::AsaPolicyClass,
            AsaCmd::Inspect | AsaCmd::NoInspect => {
                let what = word_arg(args, 0).to_ascii_lowercase();
                if !INSPECTIONS.contains(&what.as_str()) {
                    return say(actions, format!("ERROR: % Invalid input detected at '{what}'\n"));
                }
                asa.inspect.retain(|i| *i != what);
                if cmd == AsaCmd::Inspect {
                    asa.inspect.push(what);
                }
            }
            AsaCmd::DhcpdAddress | AsaCmd::NoDhcpdAddress => {
                let (range, ifname) = (word_arg(args, 0), word_arg(args, 1));
                let parsed = range.split_once('-').and_then(|(a, b)| Some((a.parse::<Ipv4Addr>().ok()?, b.parse::<Ipv4Addr>().ok()?)));
                let Some((start, end)) = parsed.filter(|(a, b)| u32::from(*a) <= u32::from(*b)) else {
                    return say(actions, "ERROR: Invalid address range, use START-END\n".into());
                };
                let enabled = asa.dhcpd.iter().any(|s| s.iface == ifname && s.enabled);
                asa.dhcpd.retain(|s| s.iface != ifname);
                if cmd == AsaCmd::DhcpdAddress {
                    asa.dhcpd.push(DhcpdScope { iface: ifname, start, end, enabled });
                }
            }
            AsaCmd::DhcpdDns => asa.dhcpd_dns = Some(ip_arg(args, 0)),
            AsaCmd::NoDhcpdDns => asa.dhcpd_dns = None,
            AsaCmd::DhcpdEnable | AsaCmd::NoDhcpdEnable => {
                let ifname = word_arg(args, 0);
                match asa.dhcpd.iter_mut().find(|s| s.iface == ifname) {
                    Some(scope) => scope.enabled = cmd == AsaCmd::DhcpdEnable,
                    None if cmd == AsaCmd::DhcpdEnable => {
                        return say(actions, "ERROR: DHCPD address range not configured for this interface\n".into())
                    }
                    None => {}
                }
            }
            AsaCmd::TelnetHost => {
                let host = mgmt_host(args);
                if !asa.telnet_hosts.contains(&host) {
                    asa.telnet_hosts.push(host);
                }
            }
            AsaCmd::NoTelnetHost => {
                let host = mgmt_host(args);
                asa.telnet_hosts.retain(|h| *h != host);
            }
            AsaCmd::SshHost => {
                let host = mgmt_host(args);
                if !asa.ssh_hosts.contains(&host) {
                    asa.ssh_hosts.push(host);
                }
            }
            AsaCmd::NoSshHost => {
                let host = mgmt_host(args);
                asa.ssh_hosts.retain(|h| *h != host);
            }
            AsaCmd::SshVersion => self.shell.mgmt.ssh_version = Some(num_arg(args, 0) as u8),
            AsaCmd::Passwd => {
                let m = &mut self.shell.mgmt;
                m.vty.password = Some(line_arg(args, 0));
                if m.vty.login != Login::Local {
                    m.vty.login = Login::Line;
                }
            }
            AsaCmd::AaaSshLocal => {}
            AsaCmd::AaaTelnetLocal => self.shell.mgmt.vty.login = Login::Local,
            AsaCmd::NoAaaTelnetLocal => self.shell.mgmt.vty.login = Login::Line,
            AsaCmd::UsernamePassword | AsaCmd::UsernamePasswordPriv => {
                let name = word_arg(args, 0);
                let privilege = if cmd == AsaCmd::UsernamePasswordPriv { num_arg(args, 2) as u8 } else { 2 };
                let m = &mut self.shell.mgmt;
                m.users.retain(|u| u.name != name);
                m.users.push(LocalUser { name, privilege, password: word_arg(args, 1), secret: true });
            }
            AsaCmd::NoUsername => {
                let name = word_arg(args, 0);
                self.shell.mgmt.users.retain(|u| u.name != name);
            }
            AsaCmd::EnablePassword => self.shell.mgmt.enable_password = Some(word_arg(args, 0)),
            AsaCmd::NoEnablePassword => self.shell.mgmt.enable_password = None,
            AsaCmd::DomainName => self.shell.mgmt.domain_name = Some(word_arg(args, 0)),
            AsaCmd::CryptoKeyRsa | AsaCmd::CryptoKeyRsaModulus => {
                let bits = if cmd == AsaCmd::CryptoKeyRsaModulus { num_arg(args, 0) as u16 } else { 2048 };
                if self.shell.mgmt.rsa_modulus.is_some() {
                    say(actions, "WARNING: You have a RSA keypair already defined named <Default-RSA-Key>.\n\nDo you really want to replace them? [yes/no]: yes\n".into());
                }
                self.shell.mgmt.rsa_modulus = Some(bits);
                say(actions, "Keypair generation process begin. Please wait...\n".into());
            }
            AsaCmd::LoggingEnable => self.shell.mgmt.logging.enabled = true,
            AsaCmd::NoLoggingEnable => self.shell.mgmt.logging.enabled = false,
            AsaCmd::LoggingHost | AsaCmd::NoLoggingHost => {
                let ip = ip_arg(args, 1);
                let hosts = &mut self.shell.mgmt.logging.hosts;
                hosts.retain(|h| *h != ip);
                if cmd == AsaCmd::LoggingHost {
                    hosts.push(ip);
                }
            }
            AsaCmd::LoggingTrap => match parse_severity(&word_arg(args, 0)) {
                Some(l) => self.shell.mgmt.logging.trap = l,
                None => say(actions, "ERROR: invalid logging level\n".into()),
            },
            AsaCmd::LoggingConsole => self.shell.mgmt.logging.console = true,
            AsaCmd::NoLoggingConsole => self.shell.mgmt.logging.console = false,
            AsaCmd::LoggingTimestamp => self.shell.mgmt.logging.timestamps = true,
            AsaCmd::SnmpCommunity => {
                let name = word_arg(args, 0);
                let s = &mut self.shell.mgmt.snmp;
                s.communities.retain(|c| c.name != name);
                s.communities.push(crate::mgmt::Community { name, rw: false, acl: None });
            }
            AsaCmd::NoSnmpCommunity => {
                let name = word_arg(args, 0);
                self.shell.mgmt.snmp.communities.retain(|c| c.name != name);
            }
            AsaCmd::SnmpLocation => self.shell.mgmt.snmp.location = Some(line_arg(args, 0)),
            AsaCmd::SnmpContact => self.shell.mgmt.snmp.contact = Some(line_arg(args, 0)),
            _ => {}
        }
        self.asa_sync_dhcp();
        actions.push(Action::ConfigChanged);
    }

    /// `show running-config` of the firewall.
    pub(crate) fn asa_running_config(&self) -> String {
        let Some(asa) = self.asa.as_ref() else { return String::new() };
        let m = &self.shell.mgmt;
        let mut out = format!(": Saved\n:\n: Hardware:   {FIREWALL_MODEL}, 512 MB RAM\n:\n{FIREWALL_MODEL} Version 1.0 (simulated)\n!\nhostname {}\n", self.shell.hostname);
        if let Some(d) = &m.domain_name {
            let _ = writeln!(out, "domain-name {d}");
        }
        if let Some(p) = &m.enable_password {
            let _ = writeln!(out, "enable password {} encrypted", &type5(p)[3..19]);
        }
        if let Some(p) = &m.vty.password {
            let _ = writeln!(out, "passwd {} encrypted", &type5(p)[3..19]);
        }
        out.push_str("names\n!\n");
        for (i, ifc) in self.interfaces.iter().enumerate() {
            let _ = writeln!(out, "interface {}", ifc.name);
            if let Some(d) = &ifc.description {
                let _ = writeln!(out, " description {d}");
            }
            if !ifc.admin_up {
                out.push_str(" shutdown\n");
            }
            match self.nameif(i) {
                Some(n) => {
                    let _ = writeln!(out, " nameif {n}");
                }
                None => out.push_str(" no nameif\n"),
            }
            match asa.ifaces.get(&ifc.name).and_then(|x| x.security) {
                Some(l) => {
                    let _ = writeln!(out, " security-level {l}");
                }
                None => out.push_str(" no security-level\n"),
            }
            match ifc.addr {
                Some(a) => {
                    let _ = writeln!(out, " ip address {} {}", a.ip, a.mask);
                }
                None => out.push_str(" no ip address\n"),
            }
            out.push_str("!\n");
        }
        if asa.same_security {
            out.push_str("same-security-traffic permit inter-interface\n");
        }
        for o in &asa.objects {
            let _ = writeln!(out, "object network {}", o.name);
            match o.subnet {
                Some((ip, mask)) if mask == Ipv4Addr::BROADCAST => {
                    let _ = writeln!(out, " host {ip}");
                }
                Some((ip, mask)) => {
                    let _ = writeln!(out, " subnet {ip} {mask}");
                }
                None => {}
            }
        }
        for acl in &asa.acls {
            for line in &acl.lines {
                let _ = writeln!(out, "access-list {} extended {}", acl.name, line.text());
            }
        }
        out.push_str("pager lines 24\n");
        if m.logging.enabled {
            out.push_str("logging enable\n");
        }
        if m.logging.timestamps {
            out.push_str("logging timestamp\n");
        }
        if m.logging.trap != 6 || !m.logging.hosts.is_empty() {
            let _ = writeln!(out, "logging trap {}", SEVERITIES[m.logging.trap as usize]);
        }
        for (i, _) in self.interfaces.iter().enumerate() {
            if let Some(n) = self.nameif(i) {
                let _ = writeln!(out, "mtu {n} 1500");
            }
        }
        for o in &asa.objects {
            let Some(nat) = &o.nat else { continue };
            let kind = match &nat.kind {
                NatKind::DynamicInterface => "dynamic interface".to_string(),
                NatKind::Static(ip) => format!("static {ip}"),
            };
            let _ = writeln!(out, "object network {}\n nat ({},{}) {kind}", o.name, nat.real_if, nat.mapped_if);
        }
        for (ifname, acl) in &asa.access_groups {
            let _ = writeln!(out, "access-group {acl} in interface {ifname}");
        }
        for r in &self.static_routes {
            let RouteTarget::NextHop(gw) = r.target else { continue };
            let ifname = self.resolve_next_hop(gw).and_then(|(i, _)| self.nameif(i)).unwrap_or("outside");
            let _ = writeln!(out, "route {ifname} {} {} {gw} 1", r.network, r.mask);
        }
        if !m.users.is_empty() {
            out.push_str("aaa authentication ssh console LOCAL\n");
        }
        if m.vty.login == Login::Local {
            out.push_str("aaa authentication telnet console LOCAL\n");
        }
        for c in &m.snmp.communities {
            let _ = writeln!(out, "snmp-server community {}", c.name);
        }
        if let Some(l) = &m.snmp.location {
            let _ = writeln!(out, "snmp-server location {l}");
        }
        if let Some(c) = &m.snmp.contact {
            let _ = writeln!(out, "snmp-server contact {c}");
        }
        for h in &asa.telnet_hosts {
            let _ = writeln!(out, "telnet {} {} {}", h.network, h.mask, h.iface);
        }
        for h in &asa.ssh_hosts {
            let _ = writeln!(out, "ssh {} {} {}", h.network, h.mask, h.iface);
        }
        if let Some(v) = m.ssh_version {
            let _ = writeln!(out, "ssh version {v}");
        }
        for h in &m.logging.hosts {
            let ifname = self.resolve_next_hop(*h).and_then(|(i, _)| self.nameif(i)).unwrap_or("inside");
            let _ = writeln!(out, "logging host {ifname} {h}");
        }
        for scope in &asa.dhcpd {
            let _ = writeln!(out, "dhcpd address {}-{} {}", scope.start, scope.end, scope.iface);
        }
        if let Some(dns) = asa.dhcpd_dns {
            let _ = writeln!(out, "dhcpd dns {dns}");
        }
        for scope in asa.dhcpd.iter().filter(|s| s.enabled) {
            let _ = writeln!(out, "dhcpd enable {}", scope.iface);
        }
        out.push_str("!\n");
        for u in &m.users {
            let _ = writeln!(out, "username {} password {} encrypted privilege {}", u.name, &type5(&u.password)[3..19], u.privilege);
        }
        out.push_str("!\npolicy-map global_policy\n class inspection_default\n");
        for i in &asa.inspect {
            let _ = writeln!(out, "  inspect {i}");
        }
        out.push_str("!\nservice-policy global_policy global\n: end\n");
        out
    }

    pub(crate) fn asa_show_version(&self) -> String {
        format!(
            "\nTopolio {FIREWALL_MODEL} Firewall Version 1.0 (simulated)\n\n{} up 0 mins\n\nHardware:   {FIREWALL_MODEL}, 512 MB RAM\n\
             {} Gigabit Ethernet interfaces\n\nLicensed features:\nMaximum Physical Interfaces       : {}\nInside Hosts                      : Unlimited\nFirewall                          : Enabled\n",
            self.shell.hostname,
            self.interfaces.len(),
            self.interfaces.len()
        )
    }
}

/// `(inside,outside) dynamic interface` or `(dmz,outside) static 203.0.113.10`.
fn parse_object_nat(text: &str) -> Result<ObjectNat, String> {
    let text = text.trim();
    let bad = || "ERROR: % Invalid input: use nat (real_ifc,mapped_ifc) dynamic interface | static MAPPED_IP".to_string();
    let rest = text.strip_prefix('(').ok_or_else(bad)?;
    let (ifs, rest) = rest.split_once(')').ok_or_else(bad)?;
    let (real_if, mapped_if) = ifs.split_once(',').ok_or_else(bad)?;
    let words: Vec<String> = rest.split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
    let kind = match words.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["dynamic", "interface"] => NatKind::DynamicInterface,
        ["static", ip] => NatKind::Static(ip.parse().map_err(|_| bad())?),
        _ => return Err(bad()),
    };
    Ok(ObjectNat { real_if: real_if.trim().to_string(), mapped_if: mapped_if.trim().to_string(), kind })
}

#[allow(dead_code)]
fn iface_of(args: &[Arg]) -> usize {
    iface_arg(args, 0)
}
