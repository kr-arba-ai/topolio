//! Command grammar and matcher.
//!
//! Every command is a [`Spec`]: a list of tokens, either fixed keywords or
//! typed arguments. Input is matched token by token like IOS does:
//! keywords may be abbreviated as long as the abbreviation is unique, an
//! unmatched token produces an error caret at its position, and running out
//! of tokens early yields "% Incomplete command."

use super::{CliMode, Platform};
use crate::interface::{find_interface, Interface};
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
    ShowMacAddressTable,
    ClearMacAddressTable,
    ShowSpanningTree,
    ShowVlanBrief,
    ShowInterfacesTrunk,
    ShowIpDhcpBinding,
    // global configuration
    Hostname,
    NoHostname,
    Interface,
    IpRoute,
    NoIpRoute,
    Do,
    /// `interface GigabitEthernet0/0.10` (creates the subinterface).
    InterfaceSub,
    NoInterfaceSub,
    Vlan,
    NoVlan,
    SpanningTreeModePvst,
    SpanningTreeModeRapidPvst,
    SpanningTreeVlanPriority,
    NoSpanningTreeVlanPriority,
    SpanningTreeVlanRootPrimary,
    SpanningTreeVlanRootSecondary,
    NoSpanningTreeVlanRoot,
    ShowSpanningTreeVlan,
    /// `switchport` / `no switchport` (routed port) on a layer 3 switch.
    Switchport,
    NoSwitchport,
    IpDhcpPool,
    NoIpDhcpPool,
    IpDhcpExcluded,
    NoIpDhcpExcluded,
    // VLAN configuration
    VlanName,
    // DHCP pool configuration
    DhcpNetwork,
    DhcpDefaultRouter,
    DhcpDnsServer,
    // interface configuration
    IpAddress,
    NoIpAddress,
    Shutdown,
    NoShutdown,
    Description,
    NoDescription,
    Encapsulation,
    SwitchportModeAccess,
    SwitchportModeTrunk,
    SwitchportAccessVlan,
    NoSwitchportAccessVlan,
    SwitchportTrunkNativeVlan,
    NoSwitchportTrunkNativeVlan,
    SwitchportTrunkAllowed,
    SwitchportTrunkAllowedAdd,
    SwitchportTrunkAllowedRemove,
    SwitchportTrunkAllowedExcept,
    SwitchportTrunkAllowedAll,
    SwitchportTrunkAllowedNone,
    NoSwitchportTrunkAllowed,
    // EtherChannel
    ChannelGroupActive,
    ChannelGroupPassive,
    ChannelGroupOn,
    NoChannelGroup,
    InterfacePortChannel,
    NoInterfacePortChannel,
    ShowEtherchannelSummary,
    ShowLacpNeighbor,
    // layer 3 switch
    IpRouting,
    NoIpRouting,
    InterfaceVlan,
    NoInterfaceVlan,
    // HSRP
    StandbyIp,
    StandbyPriority,
    StandbyPreempt,
    NoStandbyPreempt,
    NoStandby,
    ShowStandby,
    ShowStandbyBrief,
    /// `interface range fa0/1 - 4, fa0/6`.
    InterfaceRange,
    // NTP and clock (routers)
    NtpServer,
    NoNtpServer,
    ClockTimezone,
    NoClockTimezone,
    ShowClock,
    ShowNtpStatus,
    ShowNtpAssociations,
    // dynamic routing
    RouterOspf,
    NoRouterOspf,
    RouterRip,
    NoRouterRip,
    OspfNetwork,
    NoOspfNetwork,
    OspfRouterId,
    NoOspfRouterId,
    PassiveInterface,
    NoPassiveInterface,
    RipVersion,
    NoRipVersion,
    RipNetwork,
    NoRipNetwork,
    AutoSummary,
    NoAutoSummary,
    IpOspfCost,
    NoIpOspfCost,
    IpOspfPriority,
    NoIpOspfPriority,
    ShowIpProtocols,
    ShowIpOspf,
    ShowIpOspfNeighbor,
    ShowIpOspfInterfaceBrief,
    ShowIpOspfDatabase,
    ShowIpRipDatabase,
    ClearIpOspfProcess,
    // NAT and access lists (routers)
    NatInside,
    NatOutside,
    NoNatInside,
    NoNatOutside,
    NatStatic,
    NoNatStatic,
    NatListPool,
    NatListPoolOverload,
    NatListInterfaceOverload,
    NoNatList,
    NatPool,
    NoNatPool,
    AccessListPermit,
    AccessListDeny,
    NoAccessList,
    /// `ip access-list standard|extended NAME`.
    IpAccessListStandard,
    IpAccessListExtended,
    NoIpAccessList,
    /// Lines inside a named list; the `Seq` forms start with a sequence number.
    AclPermit,
    AclDeny,
    AclSeqPermit,
    AclSeqDeny,
    NoAclSeq,
    IpAccessGroupIn,
    IpAccessGroupOut,
    NoIpAccessGroupIn,
    NoIpAccessGroupOut,
    ClearAccessListCounters,
    // port security (switches)
    PortSecurity,
    NoPortSecurity,
    PortSecurityMaximum,
    NoPortSecurityMaximum,
    PortSecurityViolationShutdown,
    PortSecurityViolationRestrict,
    PortSecurityViolationProtect,
    NoPortSecurityViolation,
    PortSecurityMac,
    NoPortSecurityMac,
    PortSecurityMacSticky,
    NoPortSecurityMacSticky,
    ShowPortSecurity,
    ShowPortSecurityInterface,
    ShowPortSecurityAddress,
    ShowInterfacesStatus,
    ClearPortSecurity,
    ShowIpNatTranslations,
    ShowIpNatStatistics,
    ShowAccessLists,
    ClearIpNatTranslations,
    // GRE tunnels (routers)
    InterfaceTunnel,
    NoInterfaceTunnel,
    TunnelSource,
    NoTunnelSource,
    TunnelDestination,
    NoTunnelDestination,
    TunnelModeGre,
    TunnelProtection,
    NoTunnelProtection,
    // IPsec (routers)
    CryptoIsakmpPolicy,
    NoCryptoIsakmpPolicy,
    IsakmpEncryption,
    IsakmpHash,
    IsakmpAuthentication,
    IsakmpGroup,
    IsakmpLifetime,
    CryptoIsakmpKey,
    NoCryptoIsakmpKey,
    CryptoTransformSet,
    NoCryptoTransformSet,
    TransformModeTunnel,
    TransformModeTransport,
    CryptoIpsecProfile,
    NoCryptoIpsecProfile,
    CryptoMap,
    NoCryptoMap,
    SetPeer,
    NoSetPeer,
    SetTransformSet,
    NoSetTransformSet,
    MatchAddress,
    NoMatchAddress,
    CryptoMapIface,
    NoCryptoMapIface,
    ShowCryptoIsakmpSa,
    ShowCryptoIsakmpPolicy,
    ShowCryptoIpsecSa,
    ShowCryptoTransformSet,
    ShowCryptoMap,
    ShowCryptoSession,
    ClearCryptoSa,
    ClearCryptoIsakmp,
    // zone-based firewall (routers)
    ZoneSecurity,
    NoZoneSecurity,
    ZoneDescription,
    ZoneMember,
    NoZoneMember,
    /// `class-map type inspect match-any NAME`.
    ClassMapInspect,
    /// `class-map type inspect [match-all] NAME` (IOS default: match-all).
    ClassMapInspectAll,
    NoClassMapInspect,
    MatchProtocol,
    NoMatchProtocol,
    MatchAccessGroup,
    NoMatchAccessGroup,
    PolicyMapInspect,
    NoPolicyMapInspect,
    PolicyClass,
    NoPolicyClass,
    PolicyClassDefault,
    FwInspect,
    FwPass,
    FwDrop,
    ZonePair,
    NoZonePair,
    ServicePolicyInspect,
    NoServicePolicyInspect,
    ShowZoneSecurity,
    ShowZonePairSecurity,
    ShowPolicyMapInspect,
    ShowPolicyMapSessions,
    ShowClassMapInspect,
    ClearZonePairSessions,
    // management: passwords, users, lines, SSH (see `cli/mgmt.rs`)
    EnableSecret,
    EnablePassword,
    NoEnableSecret,
    NoEnablePassword,
    UsernameSecret,
    UsernamePassword,
    UsernamePrivSecret,
    UsernamePrivPassword,
    NoUsername,
    IpDomainName,
    NoIpDomainName,
    CryptoKeyGenerateRsa,
    CryptoKeyGenerateRsaModulus,
    CryptoKeyZeroizeRsa,
    IpSshVersion,
    NoIpSshVersion,
    LineCon,
    LineVty,
    BannerMotd,
    NoBannerMotd,
    ServicePasswordEncryption,
    NoServicePasswordEncryption,
    LinePassword,
    NoLinePassword,
    Login,
    NoLogin,
    LoginLocal,
    TransportInput,
    AccessClassIn,
    NoAccessClassIn,
    ExecTimeout,
    ExecTimeoutMinutes,
    NoExecTimeout,
    LoggingSynchronous,
    ShowUsers,
    ShowIpSsh,
    ShowSsh,
    // SNMP
    SnmpCommunity,
    SnmpCommunityAcl,
    NoSnmpCommunity,
    SnmpLocation,
    SnmpContact,
    NoSnmpLocation,
    NoSnmpContact,
    ShowSnmp,
    ShowSnmpCommunity,
    // syslog
    LoggingHost,
    NoLoggingHost,
    LoggingTrap,
    NoLoggingTrap,
    LoggingConsole,
    NoLoggingConsole,
    ServiceTimestamps,
    NoServiceTimestamps,
    ShowLogging,
    ClearLogging,
    // layer 2 switch management address
    IpDefaultGateway,
    NoIpDefaultGateway,
    /// A firewall command (see `cli/asa.rs`), told apart by its first word.
    Asa(AsaCmd),
}

/// Firewall appliance commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsaCmd {
    Nameif,
    NoNameif,
    SecurityLevel,
    NoSecurityLevel,
    IpAddress,
    NoIpAddress,
    Route,
    NoRoute,
    ObjectNetwork,
    NoObjectNetwork,
    ObjSubnet,
    ObjHost,
    ObjNat,
    NoObjNat,
    AccessList,
    NoAccessList,
    AccessGroup,
    NoAccessGroup,
    SameSecurity,
    NoSameSecurity,
    PolicyMap,
    PolicyClass,
    Inspect,
    NoInspect,
    DhcpdAddress,
    NoDhcpdAddress,
    DhcpdDns,
    NoDhcpdDns,
    DhcpdEnable,
    NoDhcpdEnable,
    TelnetHost,
    NoTelnetHost,
    SshHost,
    NoSshHost,
    Passwd,
    AaaSshLocal,
    AaaTelnetLocal,
    NoAaaTelnetLocal,
    UsernamePassword,
    UsernamePasswordPriv,
    NoUsername,
    EnablePassword,
    NoEnablePassword,
    DomainName,
    CryptoKeyRsa,
    CryptoKeyRsaModulus,
    SshVersion,
    LoggingEnable,
    NoLoggingEnable,
    LoggingHost,
    NoLoggingHost,
    LoggingTrap,
    LoggingConsole,
    NoLoggingConsole,
    LoggingTimestamp,
    SnmpCommunity,
    NoSnmpCommunity,
    SnmpLocation,
    SnmpContact,
    ShowConn,
    ClearConn,
    ShowXlate,
    ClearXlate,
    ShowRoute,
    ShowNameif,
    ShowInterfaceIpBrief,
    ShowAccessList,
    ShowNat,
    ShowDhcpdBinding,
    ShowArp,
    Ping,
    ShowSshSessions,
    ClearAccessListCounters,
}

/// One token of a command pattern. The `&str`s are `?` help texts.
#[derive(Clone, Copy, Debug)]
pub enum Tok {
    Kw(&'static str, &'static str),
    Ip(&'static str),
    Word(&'static str),
    /// A number in a range, e.g. a VLAN id `<1-4094>`.
    Num(u32, u32, &'static str),
    Iface,
    /// `GigabitEthernet0/0.10`: a physical port plus a subinterface number.
    SubIface,
    /// Swallows the rest of the line (e.g. `description`).
    Line(&'static str),
    /// A logical interface written as one word: `vlan10`, `Vlan10`,
    /// `po1`, `Port-channel1` (the lowercase full name and number range).
    /// The two-word form (`vlan 10`) is a separate keyword spec.
    Named(&'static str, u32, u32),
}

impl Tok {
    /// Help entries for the token; an interface lists each port type the
    /// device has (`FastEthernet`, `GigabitEthernet`).
    fn help_entries(&self, ports: &[Interface]) -> Vec<(String, String)> {
        if let Tok::Iface = self {
            let mut kinds: Vec<&str> = ports.iter().map(|p| p.kind_name()).collect();
            kinds.sort_unstable();
            kinds.dedup();
            return kinds.into_iter().map(|k| (k.to_string(), iface_kind_help(k).to_string())).collect();
        }
        if let Tok::Named(..) = self {
            // The keyword spec next to it already shows up in help.
            return Vec::new();
        }
        vec![self.help_entry()]
    }

    fn help_entry(&self) -> (String, String) {
        let (name, help) = match *self {
            Tok::Kw(k, h) => (k, h),
            Tok::Ip(h) => ("A.B.C.D", h),
            Tok::Word(h) => ("WORD", h),
            Tok::Num(min, max, h) => return (format!("<{min}-{max}>"), h.to_string()),
            Tok::SubIface => ("GigabitEthernet", "GigabitEthernet IEEE 802.3z"),
            Tok::Iface => ("GigabitEthernet", iface_kind_help("GigabitEthernet")),
            Tok::Line(h) => ("LINE", h),
            Tok::Named(name, ..) => (name, "Interface"),
        };
        (name.to_string(), help.to_string())
    }
}

fn iface_kind_help(kind: &str) -> &'static str {
    match kind {
        "FastEthernet" => "FastEthernet IEEE 802.3",
        "GigabitEthernet" => "GigabitEthernet IEEE 802.3z",
        _ => "Interface",
    }
}

#[derive(Debug)]
pub struct Spec {
    pub cmd: Cmd,
    pub toks: &'static [Tok],
}

pub(super) const fn spec(cmd: Cmd, toks: &'static [Tok]) -> Spec {
    Spec { cmd, toks }
}

use Tok::*;

pub(super) const SHOW: Tok = Kw("show", "Show running system information");
pub(super) const NO: Tok = Kw("no", "Negate a command or set its defaults");
const INTERFACES: Tok = Kw("interfaces", "Interface status and configuration");
pub(super) const SHOW_IP: Tok = Kw("ip", "IP information");
pub(super) const CONFIG_EXIT: Tok = Kw("exit", "Exit from configure mode");
pub(super) const CONFIG_END: Tok = Kw("end", "Exit from configure mode");
pub(super) const DO: Tok = Kw("do", "To run exec commands in config mode");
pub(super) const SELECT_IFACE: Tok = Kw("interface", "Select an interface to configure");
const IP_ROUTE: [Tok; 2] = [
    Kw("ip", "Global IP configuration subcommands"),
    Kw("route", "Establish static routes"),
];
const IF_IP_ADDRESS: [Tok; 2] = [
    Kw("ip", "Interface Internet Protocol config commands"),
    Kw("address", "Set the IP address of an interface"),
];

// Every platform's command set is made of the shared groups below plus
// the groups of that platform (`specs_for` puts them together).

/// Available in user and privileged EXEC.
static EXEC_COMMON: &[Spec] = &[
    spec(Cmd::Enable, &[Kw("enable", "Turn on privileged commands")]),
    spec(Cmd::Exit, &[Kw("exit", "Exit from the EXEC")]),
    spec(Cmd::Logout, &[Kw("logout", "Exit from the EXEC")]),
    spec(Cmd::ShowInterfaces, &[SHOW, INTERFACES]),
    spec(Cmd::ShowInterface, &[SHOW, INTERFACES, Iface]),
    spec(Cmd::ShowVersion, &[SHOW, Kw("version", "System hardware and software status")]),
    spec(Cmd::ShowHistory, &[SHOW, Kw("history", "Display the session command history")]),
];

static ROUTER_EXEC: &[Spec] = &[
    spec(Cmd::Ping, &[Kw("ping", "Send echo messages"), Ip("Ping destination address")]),
    spec(Cmd::ShowArp, &[SHOW, Kw("arp", "Arp table")]),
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
];

const SHOW_NTP: Tok = Kw("ntp", "Network time protocol");

/// The clock and NTP client, on routers.
static CLOCK_EXEC: &[Spec] = &[
    spec(Cmd::ShowClock, &[SHOW, Kw("clock", "Display the system clock")]),
    spec(Cmd::ShowNtpStatus, &[SHOW, SHOW_NTP, Kw("status", "NTP status")]),
    spec(Cmd::ShowNtpAssociations, &[SHOW, SHOW_NTP, Kw("associations", "NTP associations")]),
];

const NTP_SERVER: [Tok; 2] = [Kw("ntp", "Configure NTP"), Kw("server", "Configure NTP server")];
const CLOCK_TZ: [Tok; 2] = [Kw("clock", "Configure time-of-day clock"), Kw("timezone", "Configure time zone")];

static CLOCK_GLOBAL: &[Spec] = &[
    spec(Cmd::NtpServer, &[NTP_SERVER[0], NTP_SERVER[1], Ip("IP address of peer")]),
    spec(Cmd::NoNtpServer, &[NO, NTP_SERVER[0], NTP_SERVER[1], Ip("IP address of peer")]),
    spec(Cmd::ClockTimezone, &[CLOCK_TZ[0], CLOCK_TZ[1], Word("name of time zone"), Num(0, 14, "Hours offset from UTC")]),
    spec(Cmd::NoClockTimezone, &[NO, CLOCK_TZ[0], CLOCK_TZ[1]]),
];

// Both the current `mac address-table` and the older `mac-address-table`
// spelling are accepted, as on Catalyst switches.
const MAC: Tok = Kw("mac", "MAC configuration");
const ADDRESS_TABLE: Tok = Kw("address-table", "MAC forwarding table");
const MAC_ADDRESS_TABLE: Tok = Kw("mac-address-table", "MAC forwarding table");
const DYNAMIC: Tok = Kw("dynamic", "dynamic entry type");

static SWITCH_EXEC: &[Spec] = &[
    spec(Cmd::ShowVlanBrief, &[SHOW, Kw("vlan", "VTP VLAN status"), Kw("brief", "VTP all VLAN status in brief")]),
    spec(Cmd::ShowInterfacesTrunk, &[SHOW, INTERFACES, Kw("trunk", "Show interface trunk information")]),
    spec(Cmd::ShowMacAddressTable, &[SHOW, MAC, ADDRESS_TABLE]),
    spec(Cmd::ShowMacAddressTable, &[SHOW, MAC_ADDRESS_TABLE]),
    spec(Cmd::ShowSpanningTree, &[SHOW, Kw("spanning-tree", "Spanning tree topology")]),
    spec(
        Cmd::ShowSpanningTreeVlan,
        &[SHOW, Kw("spanning-tree", "Spanning tree topology"), Kw("vlan", "VLAN Switch Spanning Trees"), VLAN_ID_SHOW],
    ),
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
];

pub(super) const CLEAR: Tok = Kw("clear", "Reset functions");

static ROUTER_PRIV: &[Spec] = &[
    spec(Cmd::ClearArp, &[CLEAR, Kw("arp-cache", "Clear the entire ARP cache")]),
    spec(
        Cmd::ShowIpDhcpBinding,
        &[SHOW, SHOW_IP, Kw("dhcp", "Show items in the DHCP database"), Kw("binding", "DHCP address bindings")],
    ),
];

static SWITCH_PRIV: &[Spec] = &[
    spec(Cmd::ClearMacAddressTable, &[CLEAR, MAC, ADDRESS_TABLE]),
    spec(Cmd::ClearMacAddressTable, &[CLEAR, MAC, ADDRESS_TABLE, DYNAMIC]),
    spec(Cmd::ClearMacAddressTable, &[CLEAR, MAC_ADDRESS_TABLE]),
    spec(Cmd::ClearMacAddressTable, &[CLEAR, MAC_ADDRESS_TABLE, DYNAMIC]),
];

static GLOBAL_COMMON: &[Spec] = &[
    spec(Cmd::Hostname, &[Kw("hostname", "Set system's network name"), Word("This system's network name")]),
    spec(Cmd::NoHostname, &[NO, Kw("hostname", "Set system's network name")]),
    spec(Cmd::Interface, &[SELECT_IFACE, Iface]),
    spec(Cmd::InterfaceRange, &[SELECT_IFACE, IFACE_RANGE, Line("Interfaces, e.g. fa0/1 - 4 , fa0/6")]),
    spec(Cmd::Exit, &[CONFIG_EXIT]),
    spec(Cmd::End, &[CONFIG_END]),
    spec(Cmd::Do, &[DO, Line("Exec Command")]),
];

const IFACE_RANGE: Tok = Kw("range", "interface range command");

const VLAN_ID: Tok = Num(1, 4094, "ISL VLAN IDs 1-1005");
const IP_DHCP: [Tok; 2] = [Kw("ip", "Global IP configuration subcommands"), Kw("dhcp", "Configure DHCP server and relay parameters")];
const POOL: Tok = Kw("pool", "Configure DHCP address pools");
const EXCLUDED: Tok = Kw("excluded-address", "Prevent DHCP from assigning certain addresses");
const VLAN_ID_SHOW: Tok = Num(1, 4094, "VLAN Switch Spanning Trees");
const SPANNING_TREE: Tok = Kw("spanning-tree", "Spanning Tree Subsystem");
const STP_VLAN: Tok = Kw("vlan", "VLAN Switch Spanning Tree");
const STP_VLAN_LIST: Tok = Word("vlan range, example: 1,3-5,7,9-11");
const STP_PRIORITY: Tok = Kw("priority", "Set the bridge priority for the spanning tree");
const STP_ROOT: Tok = Kw("root", "Configure switch as root");
const SPANNING_MODE: [Tok; 2] = [Kw("spanning-tree", "Spanning Tree Subsystem"), Kw("mode", "Spanning tree operating mode")];

static SWITCH_GLOBAL: &[Spec] = &[
    spec(
        Cmd::SpanningTreeVlanPriority,
        &[SPANNING_TREE, STP_VLAN, STP_VLAN_LIST, STP_PRIORITY, Num(0, 61440, "Bridge priority in increments of 4096")],
    ),
    spec(Cmd::NoSpanningTreeVlanPriority, &[NO, SPANNING_TREE, STP_VLAN, STP_VLAN_LIST, STP_PRIORITY]),
    spec(
        Cmd::SpanningTreeVlanRootPrimary,
        &[SPANNING_TREE, STP_VLAN, STP_VLAN_LIST, STP_ROOT, Kw("primary", "Configure this switch as primary root for this spanning tree")],
    ),
    spec(
        Cmd::SpanningTreeVlanRootSecondary,
        &[SPANNING_TREE, STP_VLAN, STP_VLAN_LIST, STP_ROOT, Kw("secondary", "Configure switch as secondary root")],
    ),
    spec(Cmd::NoSpanningTreeVlanRoot, &[NO, SPANNING_TREE, STP_VLAN, STP_VLAN_LIST, STP_ROOT]),
    spec(Cmd::Vlan, &[Kw("vlan", "Vlan commands"), VLAN_ID]),
    spec(Cmd::NoVlan, &[NO, Kw("vlan", "Vlan commands"), VLAN_ID]),
    spec(Cmd::SpanningTreeModePvst, &[SPANNING_MODE[0], SPANNING_MODE[1], Kw("pvst", "Per-Vlan spanning tree mode")]),
    spec(
        Cmd::SpanningTreeModeRapidPvst,
        &[SPANNING_MODE[0], SPANNING_MODE[1], Kw("rapid-pvst", "Per-Vlan rapid spanning tree mode")],
    ),
];

static VLAN_CONFIG: &[Spec] = &[
    spec(Cmd::VlanName, &[Kw("name", "Ascii name of the VLAN"), Word("The ascii name for the VLAN")]),
    spec(Cmd::Exit, &[Kw("exit", "Apply changes, bump revision number, and exit mode")]),
    spec(Cmd::End, &[CONFIG_END]),
];

static DHCP_CONFIG: &[Spec] = &[
    spec(
        Cmd::DhcpNetwork,
        &[Kw("network", "Network number and mask"), Ip("Network number in dotted-decimal notation"), Ip("Network mask")],
    ),
    spec(Cmd::DhcpDefaultRouter, &[Kw("default-router", "Default routers"), Ip("Router's IP address")]),
    spec(Cmd::DhcpDnsServer, &[Kw("dns-server", "DNS servers"), Ip("Server's IP address")]),
    spec(Cmd::Exit, &[Kw("exit", "Exit from DHCP pool configuration mode")]),
    spec(Cmd::End, &[CONFIG_END]),
];

static ROUTER_GLOBAL: &[Spec] = &[
    spec(Cmd::InterfaceSub, &[SELECT_IFACE, SubIface]),
    spec(Cmd::NoInterfaceSub, &[NO, SELECT_IFACE, SubIface]),
    spec(
        Cmd::IpRoute,
        &[IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Iface],
    ),
    spec(
        Cmd::NoIpRoute,
        &[NO, IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Iface],
    ),
];

/// DHCP server, on routers and layer 3 switches.
static DHCP_GLOBAL: &[Spec] = &[
    spec(Cmd::IpDhcpPool, &[IP_DHCP[0], IP_DHCP[1], POOL, Word("Pool name")]),
    spec(Cmd::NoIpDhcpPool, &[NO, IP_DHCP[0], IP_DHCP[1], POOL, Word("Pool name")]),
    spec(Cmd::IpDhcpExcluded, &[IP_DHCP[0], IP_DHCP[1], EXCLUDED, Ip("Low IP address")]),
    spec(Cmd::IpDhcpExcluded, &[IP_DHCP[0], IP_DHCP[1], EXCLUDED, Ip("Low IP address"), Ip("High IP address")]),
    spec(Cmd::NoIpDhcpExcluded, &[NO, IP_DHCP[0], IP_DHCP[1], EXCLUDED, Ip("Low IP address")]),
    spec(Cmd::NoIpDhcpExcluded, &[NO, IP_DHCP[0], IP_DHCP[1], EXCLUDED, Ip("Low IP address"), Ip("High IP address")]),
];

/// Static routes to a next hop, on routers and layer 3 switches.
static ROUTE_NEXT_HOP: &[Spec] = &[
    spec(
        Cmd::IpRoute,
        &[IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Ip("Forwarding router's address")],
    ),
    spec(
        Cmd::NoIpRoute,
        &[NO, IP_ROUTE[0], IP_ROUTE[1], Ip("Destination prefix"), Ip("Destination prefix mask"), Ip("Forwarding router's address")],
    ),
];

const PORT_CHANNEL: Tok = Kw("port-channel", "Ethernet Channel of interfaces");
const PO_NUMBER: Tok = Num(1, 64, "Port-channel interface number");
const PO_NAMED: Tok = Named("port-channel", 1, 64);
const SVI_VLAN: Tok = Kw("vlan", "Catalyst Vlans");
const SVI_NAMED: Tok = Named("vlan", 1, 4094);

static PORT_CHANNEL_GLOBAL: &[Spec] = &[
    spec(Cmd::InterfacePortChannel, &[SELECT_IFACE, PORT_CHANNEL, PO_NUMBER]),
    spec(Cmd::InterfacePortChannel, &[SELECT_IFACE, PO_NAMED]),
    spec(Cmd::NoInterfacePortChannel, &[NO, SELECT_IFACE, PORT_CHANNEL, PO_NUMBER]),
    spec(Cmd::NoInterfacePortChannel, &[NO, SELECT_IFACE, PO_NAMED]),
];

static L3_GLOBAL: &[Spec] = &[
    spec(Cmd::IpRouting, &[IP_ROUTE[0], Kw("routing", "Enable IP routing")]),
    spec(Cmd::NoIpRouting, &[NO, IP_ROUTE[0], Kw("routing", "Enable IP routing")]),
    spec(Cmd::InterfaceVlan, &[SELECT_IFACE, SVI_VLAN, VLAN_ID]),
    spec(Cmd::InterfaceVlan, &[SELECT_IFACE, SVI_NAMED]),
    spec(Cmd::NoInterfaceVlan, &[NO, SELECT_IFACE, SVI_VLAN, VLAN_ID]),
    spec(Cmd::NoInterfaceVlan, &[NO, SELECT_IFACE, SVI_NAMED]),
];

const CHANNEL_GROUP: Tok = Kw("channel-group", "Etherchannel/port bundling configuration");
const CHANNEL_NUMBER: Tok = Num(1, 64, "Channel group number");
const CHANNEL_MODE: Tok = Kw("mode", "Etherchannel Mode of the interface");

static CHANNEL_INTERFACE: &[Spec] = &[
    spec(
        Cmd::ChannelGroupActive,
        &[CHANNEL_GROUP, CHANNEL_NUMBER, CHANNEL_MODE, Kw("active", "Enable LACP unconditionally")],
    ),
    spec(
        Cmd::ChannelGroupPassive,
        &[CHANNEL_GROUP, CHANNEL_NUMBER, CHANNEL_MODE, Kw("passive", "Enable LACP only if a LACP device is detected")],
    ),
    spec(Cmd::ChannelGroupOn, &[CHANNEL_GROUP, CHANNEL_NUMBER, CHANNEL_MODE, Kw("on", "Enable Etherchannel only")]),
    spec(Cmd::NoChannelGroup, &[NO, CHANNEL_GROUP]),
];

static CHANNEL_EXEC: &[Spec] = &[
    spec(
        Cmd::ShowEtherchannelSummary,
        &[SHOW, Kw("etherchannel", "EtherChannel information"), Kw("summary", "One-line summary per channel-group")],
    ),
    spec(Cmd::ShowLacpNeighbor, &[SHOW, Kw("lacp", "LACP information"), Kw("neighbor", "Display LACP neighbor information")]),
];

const STANDBY: Tok = Kw("standby", "HSRP interface configuration commands");
const STANDBY_GROUP: Tok = Num(0, 255, "group number");
const PREEMPT: Tok = Kw("preempt", "Overthrow lower priority Active routers");

static HSRP_INTERFACE: &[Spec] = &[
    spec(
        Cmd::StandbyIp,
        &[STANDBY, STANDBY_GROUP, Kw("ip", "Enable HSRP and set the virtual IP address"), Ip("Virtual IP address")],
    ),
    spec(
        Cmd::StandbyPriority,
        &[STANDBY, STANDBY_GROUP, Kw("priority", "Priority level"), Num(0, 255, "Priority value")],
    ),
    spec(Cmd::StandbyPreempt, &[STANDBY, STANDBY_GROUP, PREEMPT]),
    spec(Cmd::NoStandbyPreempt, &[NO, STANDBY, STANDBY_GROUP, PREEMPT]),
    spec(Cmd::NoStandby, &[NO, STANDBY, STANDBY_GROUP]),
];

const SHOW_STANDBY: Tok = Kw("standby", "Hot standby protocol information");

static STANDBY_EXEC: &[Spec] = &[
    spec(Cmd::ShowStandby, &[SHOW, SHOW_STANDBY]),
    spec(Cmd::ShowStandbyBrief, &[SHOW, SHOW_STANDBY, Kw("brief", "Brief output")]),
];

const SWITCHPORT: Tok = Kw("switchport", "Set switching mode characteristics");
const SWITCHPORT_MODE: Tok = Kw("mode", "Set trunking mode of the interface");
const ACCESS: Tok = Kw("access", "Set access mode characteristics of the interface");
const TRUNK: Tok = Kw("trunk", "Set trunking characteristics of the interface");
const SP_VLAN: Tok = Kw("vlan", "Set VLAN when interface is in access mode");
const ALLOWED: Tok = Kw("allowed", "Set allowed VLAN characteristics when interface is in trunking mode");
const ALLOWED_VLAN: Tok = Kw("vlan", "Set allowed VLANs when interface is in trunking mode");
const ALLOWED_LIST: Tok = Word("VLAN IDs of the allowed VLANs, example: 5,6 or 10-20");
const NATIVE: Tok = Kw("native", "Set trunking native characteristics when interface is in trunking mode");

static SWITCH_INTERFACE: &[Spec] = &[
    spec(Cmd::SwitchportModeAccess, &[SWITCHPORT, SWITCHPORT_MODE, Kw("access", "Set trunking mode to ACCESS unconditionally")]),
    spec(Cmd::SwitchportModeTrunk, &[SWITCHPORT, SWITCHPORT_MODE, Kw("trunk", "Set trunking mode to TRUNK unconditionally")]),
    spec(Cmd::SwitchportAccessVlan, &[SWITCHPORT, ACCESS, SP_VLAN, VLAN_ID]),
    spec(Cmd::NoSwitchportAccessVlan, &[NO, SWITCHPORT, ACCESS, SP_VLAN]),
    spec(Cmd::SwitchportTrunkNativeVlan, &[SWITCHPORT, TRUNK, NATIVE, Kw("vlan", "Set native VLAN when interface is in trunking mode"), VLAN_ID]),
    spec(Cmd::NoSwitchportTrunkNativeVlan, &[NO, SWITCHPORT, TRUNK, NATIVE, Kw("vlan", "Set native VLAN when interface is in trunking mode")]),
    spec(Cmd::SwitchportTrunkAllowed, &[SWITCHPORT, TRUNK, ALLOWED, ALLOWED_VLAN, ALLOWED_LIST]),
    spec(Cmd::SwitchportTrunkAllowedAdd, &[SWITCHPORT, TRUNK, ALLOWED, ALLOWED_VLAN, Kw("add", "add VLANs to the current list"), ALLOWED_LIST]),
    spec(Cmd::SwitchportTrunkAllowedRemove, &[SWITCHPORT, TRUNK, ALLOWED, ALLOWED_VLAN, Kw("remove", "remove VLANs from the current list"), ALLOWED_LIST]),
    spec(Cmd::SwitchportTrunkAllowedExcept, &[SWITCHPORT, TRUNK, ALLOWED, ALLOWED_VLAN, Kw("except", "all VLANs except the following"), ALLOWED_LIST]),
    spec(Cmd::SwitchportTrunkAllowedAll, &[SWITCHPORT, TRUNK, ALLOWED, ALLOWED_VLAN, Kw("all", "all VLANs")]),
    spec(Cmd::SwitchportTrunkAllowedNone, &[SWITCHPORT, TRUNK, ALLOWED, ALLOWED_VLAN, Kw("none", "no VLANs")]),
    spec(Cmd::NoSwitchportTrunkAllowed, &[NO, SWITCHPORT, TRUNK, ALLOWED, ALLOWED_VLAN]),
];

/// Switched or routed port, on layer 3 switches.
static L3_PORT_INTERFACE: &[Spec] = &[
    spec(Cmd::Switchport, &[SWITCHPORT]),
    spec(Cmd::NoSwitchport, &[NO, SWITCHPORT]),
];

static ROUTER_INTERFACE: &[Spec] = &[spec(
    Cmd::Encapsulation,
    &[
        Kw("encapsulation", "Set encapsulation type for an interface"),
        Kw("dot1q", "IEEE 802.1Q Virtual LAN"),
        Num(1, 4094, "IEEE 802.1Q VLAN ID"),
    ],
)];

/// Addressing of a routed interface (router ports, SVIs).
static IP_INTERFACE: &[Spec] = &[
    spec(Cmd::IpAddress, &[IF_IP_ADDRESS[0], IF_IP_ADDRESS[1], Ip("IP address"), Ip("IP subnet mask")]),
    spec(Cmd::NoIpAddress, &[NO, IF_IP_ADDRESS[0], IF_IP_ADDRESS[1]]),
];

static INTERFACE_COMMON: &[Spec] = &[
    spec(Cmd::Shutdown, &[Kw("shutdown", "Shutdown the selected interface")]),
    spec(Cmd::NoShutdown, &[NO, Kw("shutdown", "Shutdown the selected interface")]),
    spec(
        Cmd::Description,
        &[Kw("description", "Interface specific description"), Line("Up to 240 characters describing this interface")],
    ),
    spec(Cmd::NoDescription, &[NO, Kw("description", "Interface specific description")]),
    spec(Cmd::Interface, &[SELECT_IFACE, Iface]),
    spec(Cmd::InterfaceRange, &[SELECT_IFACE, IFACE_RANGE, Line("Interfaces, e.g. fa0/1 - 4 , fa0/6")]),
    spec(Cmd::Exit, &[CONFIG_EXIT]),
    spec(Cmd::End, &[CONFIG_END]),
    spec(Cmd::Do, &[DO, Line("Exec Command")]),
];

// ----- dynamic routing ---------------------------------------------------

const ROUTER: Tok = Kw("router", "Enable a routing process");
const OSPF: Tok = Kw("ospf", "Open Shortest Path First (OSPF)");
const RIP: Tok = Kw("rip", "Routing Information Protocol (RIP)");
const PROCESS_ID: Tok = Num(1, 65535, "Process ID");
const PASSIVE: Tok = Kw("passive-interface", "Suppress routing updates on an interface");
const PASSIVE_IFACE: Tok = Word("Interface name, e.g. GigabitEthernet0/1 or vlan10");
const NETWORK: Tok = Kw("network", "Enable routing on an IP network");
const AREA: Tok = Kw("area", "Set the OSPF area ID");
const AREA_ID: Tok = Num(0, 4_294_967_295, "OSPF area ID as a decimal value");

/// `router ospf` / `router rip`, on routers and layer 3 switches.
static ROUTING_GLOBAL: &[Spec] = &[
    spec(Cmd::RouterOspf, &[ROUTER, OSPF, PROCESS_ID]),
    spec(Cmd::NoRouterOspf, &[NO, ROUTER, OSPF, PROCESS_ID]),
    spec(Cmd::RouterRip, &[ROUTER, RIP]),
    spec(Cmd::NoRouterRip, &[NO, ROUTER, RIP]),
];

static ROUTER_MODE_COMMON: &[Spec] = &[
    spec(Cmd::PassiveInterface, &[PASSIVE, PASSIVE_IFACE]),
    spec(Cmd::NoPassiveInterface, &[NO, PASSIVE, PASSIVE_IFACE]),
    spec(Cmd::Exit, &[Kw("exit", "Exit from routing protocol configuration mode")]),
    spec(Cmd::End, &[CONFIG_END]),
    spec(Cmd::Do, &[DO, Line("Exec Command")]),
];

static OSPF_ROUTER: &[Spec] = &[
    spec(Cmd::OspfNetwork, &[NETWORK, Ip("Network number"), Ip("OSPF wild card bits"), AREA, AREA_ID]),
    spec(Cmd::NoOspfNetwork, &[NO, NETWORK, Ip("Network number"), Ip("OSPF wild card bits"), AREA, AREA_ID]),
    spec(Cmd::OspfRouterId, &[Kw("router-id", "router-id for this OSPF process"), Ip("OSPF router-id in IP address format")]),
    spec(Cmd::NoOspfRouterId, &[NO, Kw("router-id", "router-id for this OSPF process")]),
];

static RIP_ROUTER: &[Spec] = &[
    spec(Cmd::RipVersion, &[Kw("version", "Set routing protocol version"), Num(1, 2, "version")]),
    spec(Cmd::NoRipVersion, &[NO, Kw("version", "Set routing protocol version")]),
    spec(Cmd::RipNetwork, &[NETWORK, Ip("Network number")]),
    spec(Cmd::NoRipNetwork, &[NO, NETWORK, Ip("Network number")]),
    spec(Cmd::AutoSummary, &[Kw("auto-summary", "Enable automatic network number summarization")]),
    spec(Cmd::NoAutoSummary, &[NO, Kw("auto-summary", "Enable automatic network number summarization")]),
];

const IF_IP: Tok = Kw("ip", "Interface Internet Protocol config commands");
const IF_OSPF: Tok = Kw("ospf", "OSPF interface commands");
const OSPF_COST: Tok = Kw("cost", "Interface cost");
const OSPF_PRIORITY: Tok = Kw("priority", "Router priority");

static OSPF_INTERFACE: &[Spec] = &[
    spec(Cmd::IpOspfCost, &[IF_IP, IF_OSPF, OSPF_COST, Num(1, 65535, "Cost")]),
    spec(Cmd::NoIpOspfCost, &[NO, IF_IP, IF_OSPF, OSPF_COST]),
    spec(Cmd::IpOspfPriority, &[IF_IP, IF_OSPF, OSPF_PRIORITY, Num(0, 255, "Priority")]),
    spec(Cmd::NoIpOspfPriority, &[NO, IF_IP, IF_OSPF, OSPF_PRIORITY]),
];

const SHOW_OSPF: Tok = Kw("ospf", "OSPF information");

static ROUTING_EXEC: &[Spec] = &[
    spec(Cmd::ShowIpProtocols, &[SHOW, SHOW_IP, Kw("protocols", "IP routing protocol process parameters and statistics")]),
    spec(Cmd::ShowIpOspf, &[SHOW, SHOW_IP, SHOW_OSPF]),
    spec(Cmd::ShowIpOspfNeighbor, &[SHOW, SHOW_IP, SHOW_OSPF, Kw("neighbor", "Neighbor list")]),
    spec(
        Cmd::ShowIpOspfInterfaceBrief,
        &[SHOW, SHOW_IP, SHOW_OSPF, Kw("interface", "Interface information"), Kw("brief", "Brief summary of OSPF interfaces")],
    ),
    spec(Cmd::ShowIpOspfDatabase, &[SHOW, SHOW_IP, SHOW_OSPF, Kw("database", "Database summary")]),
    spec(Cmd::ShowIpRipDatabase, &[SHOW, SHOW_IP, Kw("rip", "IP RIP show commands"), Kw("database", "IP RIP database")]),
];

static ROUTING_PRIV: &[Spec] = &[spec(
    Cmd::ClearIpOspfProcess,
    &[CLEAR, Kw("ip", "IP"), Kw("ospf", "OSPF clear commands"), Kw("process", "Reset OSPF process")],
)];

// ----- NAT and access lists ----------------------------------------------

const NAT: Tok = Kw("nat", "NAT configuration commands");
const NAT_INSIDE: Tok = Kw("inside", "Inside address translation");
const SOURCE: Tok = Kw("source", "Source address translation");
const ACL_NUMBER: Tok = Num(1, 99, "IP standard access list");
const PERMIT: Tok = Kw("permit", "Specify packets to forward");
const DENY: Tok = Kw("deny", "Specify packets to reject");
const ACCESS_LIST: Tok = Kw("access-list", "Add an access list entry");

static NAT_GLOBAL: &[Spec] = &[
    spec(Cmd::NatStatic, &[IP_ROUTE[0], NAT, NAT_INSIDE, SOURCE, Kw("static", "Specify static local->global mapping"), Ip("Inside local IP address"), Ip("Inside global IP address")]),
    spec(Cmd::NoNatStatic, &[NO, IP_ROUTE[0], NAT, NAT_INSIDE, SOURCE, Kw("static", "Specify static local->global mapping"), Ip("Inside local IP address"), Ip("Inside global IP address")]),
    spec(Cmd::NatListPool, &[IP_ROUTE[0], NAT, NAT_INSIDE, SOURCE, Kw("list", "Specify access list describing local addresses"), ACL_NUMBER, Kw("pool", "Name pool of global addresses"), Word("Pool name for global addresses")]),
    spec(Cmd::NatListPoolOverload, &[IP_ROUTE[0], NAT, NAT_INSIDE, SOURCE, Kw("list", "Specify access list describing local addresses"), ACL_NUMBER, Kw("pool", "Name pool of global addresses"), Word("Pool name for global addresses"), Kw("overload", "Overload an address translation")]),
    spec(Cmd::NatListInterfaceOverload, &[IP_ROUTE[0], NAT, NAT_INSIDE, SOURCE, Kw("list", "Specify access list describing local addresses"), ACL_NUMBER, Kw("interface", "Specify interface for global address"), Iface, Kw("overload", "Overload an address translation")]),
    spec(Cmd::NoNatList, &[NO, IP_ROUTE[0], NAT, NAT_INSIDE, SOURCE, Kw("list", "Specify access list describing local addresses"), ACL_NUMBER, Line("Rest of the rule")]),
    spec(Cmd::NatPool, &[IP_ROUTE[0], NAT, Kw("pool", "Define pool of addresses"), Word("Pool name"), Ip("Start IP address"), Ip("End IP address"), Kw("netmask", "Specify the network mask"), Ip("Network mask")]),
    spec(Cmd::NoNatPool, &[NO, IP_ROUTE[0], NAT, Kw("pool", "Define pool of addresses"), Word("Pool name")]),
];

static NAT_INTERFACE: &[Spec] = &[
    spec(Cmd::NatInside, &[IF_IP, NAT, Kw("inside", "Inside interface for address translation")]),
    spec(Cmd::NatOutside, &[IF_IP, NAT, Kw("outside", "Outside interface for address translation")]),
    spec(Cmd::NoNatInside, &[NO, IF_IP, NAT, Kw("inside", "Inside interface for address translation")]),
    spec(Cmd::NoNatOutside, &[NO, IF_IP, NAT, Kw("outside", "Outside interface for address translation")]),
];

const SHOW_NAT: Tok = Kw("nat", "IP NAT information");

static NAT_EXEC: &[Spec] = &[
    spec(Cmd::ShowIpNatTranslations, &[SHOW, SHOW_IP, SHOW_NAT, Kw("translations", "Translation entries")]),
    spec(Cmd::ShowIpNatStatistics, &[SHOW, SHOW_IP, SHOW_NAT, Kw("statistics", "Translation statistics")]),
];

static NAT_PRIV: &[Spec] = &[spec(
    Cmd::ClearIpNatTranslations,
    &[CLEAR, Kw("ip", "IP"), Kw("nat", "Clear NAT"), Kw("translation", "Clear dynamic translation"), Kw("*", "Delete all dynamic translations")],
)];

// ----- access lists -------------------------------------------------------

const ACL_ANY_NUMBER: Tok = Num(1, 199, "IP access list number (1-99 standard, 100-199 extended)");
const ACL_LINE: Tok = Line("Standard: any | host A | A [wildcard]. Extended: protocol source [port] destination [port]");
const ACL_SEQ: Tok = Num(1, 2_147_483_647, "Sequence Number");
const IP_ACL: [Tok; 2] = [Kw("ip", "Global IP configuration subcommands"), Kw("access-list", "Named access list")];
const ACL_STANDARD: Tok = Kw("standard", "Standard Access List");
const ACL_EXTENDED: Tok = Kw("extended", "Extended Access List");
const ACL_NAME: Tok = Word("Access-list name");
const ACCESS_GROUP: Tok = Kw("access-group", "Specify access control for packets");
const ACL_GROUP_NAME: Tok = Word("Access-list name or number");
const IN: Tok = Kw("in", "inbound packets");
const OUT: Tok = Kw("out", "outbound packets");
const SHOW_ACCESS_LISTS: Tok = Kw("access-lists", "List access lists");

/// `access-list`, `ip access-list` and `ip access-group`, on routers and
/// layer 3 switches (global configuration).
static ACL_GLOBAL: &[Spec] = &[
    spec(Cmd::AccessListPermit, &[ACCESS_LIST, ACL_ANY_NUMBER, PERMIT, ACL_LINE]),
    spec(Cmd::AccessListDeny, &[ACCESS_LIST, ACL_ANY_NUMBER, DENY, ACL_LINE]),
    spec(Cmd::NoAccessList, &[NO, ACCESS_LIST, ACL_ANY_NUMBER]),
    spec(Cmd::IpAccessListStandard, &[IP_ACL[0], IP_ACL[1], ACL_STANDARD, ACL_NAME]),
    spec(Cmd::IpAccessListExtended, &[IP_ACL[0], IP_ACL[1], ACL_EXTENDED, ACL_NAME]),
    spec(Cmd::NoIpAccessList, &[NO, IP_ACL[0], IP_ACL[1], ACL_STANDARD, ACL_NAME]),
    spec(Cmd::NoIpAccessList, &[NO, IP_ACL[0], IP_ACL[1], ACL_EXTENDED, ACL_NAME]),
];

/// Inside `ip access-list standard|extended NAME`.
static ACL_MODE: &[Spec] = &[
    spec(Cmd::AclPermit, &[PERMIT, ACL_LINE]),
    spec(Cmd::AclDeny, &[DENY, ACL_LINE]),
    spec(Cmd::AclSeqPermit, &[ACL_SEQ, PERMIT, ACL_LINE]),
    spec(Cmd::AclSeqDeny, &[ACL_SEQ, DENY, ACL_LINE]),
    spec(Cmd::NoAclSeq, &[NO, ACL_SEQ]),
    spec(Cmd::Exit, &[Kw("exit", "Exit from access-list configuration mode")]),
    spec(Cmd::End, &[CONFIG_END]),
    spec(Cmd::Do, &[DO, Line("Exec Command")]),
];

/// `ip access-group` on a routed interface (router port, SVI).
static ACL_INTERFACE: &[Spec] = &[
    spec(Cmd::IpAccessGroupIn, &[IF_IP, ACCESS_GROUP, ACL_GROUP_NAME, IN]),
    spec(Cmd::IpAccessGroupOut, &[IF_IP, ACCESS_GROUP, ACL_GROUP_NAME, OUT]),
    spec(Cmd::NoIpAccessGroupIn, &[NO, IF_IP, ACCESS_GROUP, ACL_GROUP_NAME, IN]),
    spec(Cmd::NoIpAccessGroupOut, &[NO, IF_IP, ACCESS_GROUP, ACL_GROUP_NAME, OUT]),
];

static ACL_EXEC: &[Spec] = &[
    spec(Cmd::ShowAccessLists, &[SHOW, SHOW_ACCESS_LISTS]),
    spec(Cmd::ShowAccessLists, &[SHOW, SHOW_ACCESS_LISTS, Word("Access list name or number")]),
    spec(Cmd::ShowAccessLists, &[SHOW, SHOW_IP, SHOW_ACCESS_LISTS]),
    spec(Cmd::ShowAccessLists, &[SHOW, SHOW_IP, SHOW_ACCESS_LISTS, Word("Access list name or number")]),
];

static ACL_PRIV: &[Spec] = &[
    spec(Cmd::ClearAccessListCounters, &[CLEAR, Kw("access-list", "Clear access list statistical information"), Kw("counters", "Clear access list counters")]),
    spec(
        Cmd::ClearAccessListCounters,
        &[CLEAR, Kw("access-list", "Clear access list statistical information"), Kw("counters", "Clear access list counters"), Word("Access list name or number")],
    ),
];

// ----- port security -------------------------------------------------------

const PORT_SECURITY: Tok = Kw("port-security", "Security related command");
const PS_MAXIMUM: Tok = Kw("maximum", "Max secure addresses");
const PS_VIOLATION: Tok = Kw("violation", "Security violation mode");
const PS_MAC: Tok = Kw("mac-address", "Secure mac address");
const PS_STICKY: Tok = Kw("sticky", "Configure dynamic secure addresses as sticky");

static PORT_SECURITY_INTERFACE: &[Spec] = &[
    spec(Cmd::PortSecurity, &[SWITCHPORT, PORT_SECURITY]),
    spec(Cmd::NoPortSecurity, &[NO, SWITCHPORT, PORT_SECURITY]),
    spec(Cmd::PortSecurityMaximum, &[SWITCHPORT, PORT_SECURITY, PS_MAXIMUM, Num(1, 132, "Maximum addresses")]),
    spec(Cmd::NoPortSecurityMaximum, &[NO, SWITCHPORT, PORT_SECURITY, PS_MAXIMUM]),
    spec(Cmd::PortSecurityViolationShutdown, &[SWITCHPORT, PORT_SECURITY, PS_VIOLATION, Kw("shutdown", "Security violation shuts down the interface")]),
    spec(Cmd::PortSecurityViolationRestrict, &[SWITCHPORT, PORT_SECURITY, PS_VIOLATION, Kw("restrict", "Security violation restricts the interface: drop and log")]),
    spec(Cmd::PortSecurityViolationProtect, &[SWITCHPORT, PORT_SECURITY, PS_VIOLATION, Kw("protect", "Security violation protects the interface: drop silently")]),
    spec(Cmd::NoPortSecurityViolation, &[NO, SWITCHPORT, PORT_SECURITY, PS_VIOLATION]),
    spec(Cmd::PortSecurityMac, &[SWITCHPORT, PORT_SECURITY, PS_MAC, Word("48 bit mac address, e.g. 0001.6364.1c7d")]),
    spec(Cmd::PortSecurityMacSticky, &[SWITCHPORT, PORT_SECURITY, PS_MAC, PS_STICKY]),
    spec(Cmd::NoPortSecurityMac, &[NO, SWITCHPORT, PORT_SECURITY, PS_MAC, Word("48 bit mac address")]),
    spec(Cmd::NoPortSecurityMacSticky, &[NO, SWITCHPORT, PORT_SECURITY, PS_MAC, PS_STICKY]),
];

static PORT_SECURITY_EXEC: &[Spec] = &[
    spec(Cmd::ShowPortSecurity, &[SHOW, PORT_SECURITY]),
    spec(Cmd::ShowPortSecurityInterface, &[SHOW, PORT_SECURITY, Kw("interface", "Show secure interface"), Iface]),
    spec(Cmd::ShowPortSecurityAddress, &[SHOW, PORT_SECURITY, Kw("address", "Show secure address")]),
    spec(Cmd::ShowInterfacesStatus, &[SHOW, INTERFACES, Kw("status", "Show interface line status")]),
];

static PORT_SECURITY_PRIV: &[Spec] = &[
    spec(Cmd::ClearPortSecurity, &[CLEAR, PORT_SECURITY, Kw("all", "Clear all secure addresses")]),
    spec(Cmd::ClearPortSecurity, &[CLEAR, PORT_SECURITY, Kw("dynamic", "Clear dynamic secure addresses")]),
    spec(Cmd::ClearPortSecurity, &[CLEAR, PORT_SECURITY, Kw("sticky", "Clear sticky secure addresses")]),
];

// ----- GRE tunnels ---------------------------------------------------------

const TUNNEL_NAMED: Tok = Named("tunnel", 0, 2_147_483_647);
const TUNNEL: Tok = Kw("tunnel", "protocol-over-protocol tunneling");

static TUNNEL_GLOBAL: &[Spec] = &[
    // `interface tunnel 0` is joined into `tunnel0` by the tokenizer; the
    // keyword form only shows up in `?` help.
    spec(Cmd::InterfaceTunnel, &[SELECT_IFACE, TUNNEL_NAMED]),
    spec(Cmd::InterfaceTunnel, &[SELECT_IFACE, Kw("tunnel", "Tunnel interface"), Num(0, 2_147_483_647, "Tunnel interface number")]),
    spec(Cmd::NoInterfaceTunnel, &[NO, SELECT_IFACE, TUNNEL_NAMED]),
];

static TUNNEL_INTERFACE: &[Spec] = &[
    spec(Cmd::TunnelSource, &[TUNNEL, Kw("source", "source of tunnel packets"), Iface]),
    spec(Cmd::TunnelSource, &[TUNNEL, Kw("source", "source of tunnel packets"), Ip("ip address")]),
    spec(Cmd::NoTunnelSource, &[NO, TUNNEL, Kw("source", "source of tunnel packets")]),
    spec(Cmd::TunnelDestination, &[TUNNEL, Kw("destination", "destination of tunnel"), Ip("ip address")]),
    spec(Cmd::NoTunnelDestination, &[NO, TUNNEL, Kw("destination", "destination of tunnel")]),
    spec(
        Cmd::TunnelModeGre,
        &[TUNNEL, Kw("mode", "tunnel encapsulation method"), Kw("gre", "generic route encapsulation protocol"), Kw("ip", "over IP")],
    ),
    spec(
        Cmd::TunnelProtection,
        &[TUNNEL, Kw("protection", "Enable tunnel protection"), Kw("ipsec", "Use ipsec protection"), Kw("profile", "Determine the ipsec policy profile to use"), Word("Profile name")],
    ),
    spec(Cmd::NoTunnelProtection, &[NO, TUNNEL, Kw("protection", "Enable tunnel protection")]),
    spec(Cmd::NoTunnelProtection, &[NO, TUNNEL, Kw("protection", "Enable tunnel protection"), Kw("ipsec", "Use ipsec protection"), Kw("profile", "Determine the ipsec policy profile to use"), Word("Profile name")]),
];

// ----- IPsec ---------------------------------------------------------------

const CRYPTO: Tok = Kw("crypto", "Encryption module");
const ISAKMP: Tok = Kw("isakmp", "Configure ISAKMP policy");
const IPSEC: Tok = Kw("ipsec", "Configure IPSEC policy");
const CRYPTO_MAP: Tok = Kw("map", "Enter a crypto map");
const TRANSFORM_SET: Tok = Kw("transform-set", "Define transform and settings");
const PROFILE: Tok = Kw("profile", "Configure an ipsec policy profile");
const SET: Tok = Kw("set", "Set values for encryption/decryption");
const MATCH: Tok = Kw("match", "Match values");
const SHOW_CRYPTO: Tok = Kw("crypto", "Encryption module");

static CRYPTO_GLOBAL: &[Spec] = &[
    spec(Cmd::CryptoIsakmpPolicy, &[CRYPTO, ISAKMP, Kw("policy", "Set policy for an ISAKMP protection suite"), Num(1, 10000, "Priority of protection suite")]),
    spec(Cmd::NoCryptoIsakmpPolicy, &[NO, CRYPTO, ISAKMP, Kw("policy", "Set policy for an ISAKMP protection suite"), Num(1, 10000, "Priority of protection suite")]),
    spec(Cmd::CryptoIsakmpKey, &[CRYPTO, ISAKMP, Kw("key", "Set pre-shared key for remote peer"), Word("pre-shared key"), Kw("address", "define shared key with IP address"), Ip("Peer IP address")]),
    spec(Cmd::CryptoIsakmpKey, &[CRYPTO, ISAKMP, Kw("key", "Set pre-shared key for remote peer"), Word("pre-shared key"), Kw("address", "define shared key with IP address"), Ip("Peer IP address"), Ip("Peer IP subnet mask")]),
    spec(Cmd::NoCryptoIsakmpKey, &[NO, CRYPTO, ISAKMP, Kw("key", "Set pre-shared key for remote peer"), Word("pre-shared key"), Kw("address", "define shared key with IP address"), Ip("Peer IP address")]),
    spec(Cmd::NoCryptoIsakmpKey, &[NO, CRYPTO, ISAKMP, Kw("key", "Set pre-shared key for remote peer"), Word("pre-shared key"), Kw("address", "define shared key with IP address"), Ip("Peer IP address"), Ip("Peer IP subnet mask")]),
    spec(Cmd::CryptoTransformSet, &[CRYPTO, IPSEC, TRANSFORM_SET, Word("Transform set tag"), Line("Transforms: esp-aes [128|192|256] | esp-3des | esp-des, then esp-sha-hmac | esp-md5-hmac | esp-sha256-hmac")]),
    spec(Cmd::NoCryptoTransformSet, &[NO, CRYPTO, IPSEC, TRANSFORM_SET, Word("Transform set tag")]),
    spec(Cmd::CryptoIpsecProfile, &[CRYPTO, IPSEC, PROFILE, Word("Profile name")]),
    spec(Cmd::NoCryptoIpsecProfile, &[NO, CRYPTO, IPSEC, PROFILE, Word("Profile name")]),
    spec(Cmd::CryptoMap, &[CRYPTO, CRYPTO_MAP, Word("Crypto map tag"), Num(1, 65535, "Sequence to insert into crypto map entry")]),
    spec(Cmd::CryptoMap, &[CRYPTO, CRYPTO_MAP, Word("Crypto map tag"), Num(1, 65535, "Sequence to insert into crypto map entry"), Kw("ipsec-isakmp", "IPSEC w/ISAKMP")]),
    spec(Cmd::NoCryptoMap, &[NO, CRYPTO, CRYPTO_MAP, Word("Crypto map tag")]),
    spec(Cmd::NoCryptoMap, &[NO, CRYPTO, CRYPTO_MAP, Word("Crypto map tag"), Num(1, 65535, "Sequence to insert into crypto map entry")]),
];

// `exit`, `end` and `do` of the security sub-modes.
const MODE_EXIT: Spec = spec(Cmd::Exit, &[CONFIG_EXIT]);
const MODE_END: Spec = spec(Cmd::End, &[CONFIG_END]);
const MODE_DO: Spec = spec(Cmd::Do, &[DO, Line("Exec Command")]);

static ISAKMP_POLICY_MODE: &[Spec] = &[
    spec(Cmd::IsakmpEncryption, &[Kw("encryption", "Set encryption algorithm for protection suite"), Word("des | 3des | aes")]),
    spec(Cmd::IsakmpEncryption, &[Kw("encryption", "Set encryption algorithm for protection suite"), Word("aes"), Num(128, 256, "Key size: 128, 192 or 256")]),
    spec(Cmd::IsakmpHash, &[Kw("hash", "Set hash algorithm for protection suite"), Word("sha | md5 | sha256")]),
    spec(Cmd::IsakmpAuthentication, &[Kw("authentication", "Set authentication method for protection suite"), Word("pre-share | rsa-sig")]),
    spec(Cmd::IsakmpGroup, &[Kw("group", "Set the Diffie-Hellman group"), Num(1, 24, "Diffie-Hellman group: 1, 2, 5 or 14")]),
    spec(Cmd::IsakmpLifetime, &[Kw("lifetime", "Set lifetime for ISAKMP security association"), Num(60, 86400, "lifetime in seconds")]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

static TRANSFORM_SET_MODE: &[Spec] = &[
    spec(Cmd::TransformModeTunnel, &[Kw("mode", "encapsulation mode (transport/tunnel)"), Kw("tunnel", "tunnel (datagram encapsulation) mode")]),
    spec(Cmd::TransformModeTransport, &[Kw("mode", "encapsulation mode (transport/tunnel)"), Kw("transport", "transport (payload encapsulation) mode")]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

static CRYPTO_MAP_MODE: &[Spec] = &[
    spec(Cmd::SetPeer, &[SET, Kw("peer", "Allowed Encryption/Decryption peer"), Ip("IP address of peer")]),
    spec(Cmd::NoSetPeer, &[NO, SET, Kw("peer", "Allowed Encryption/Decryption peer")]),
    spec(Cmd::NoSetPeer, &[NO, SET, Kw("peer", "Allowed Encryption/Decryption peer"), Ip("IP address of peer")]),
    spec(Cmd::SetTransformSet, &[SET, TRANSFORM_SET, Word("Proposal tag")]),
    spec(Cmd::NoSetTransformSet, &[NO, SET, TRANSFORM_SET]),
    spec(Cmd::MatchAddress, &[MATCH, Kw("address", "Match address of packets to encrypt"), Word("IP access-list number or name")]),
    spec(Cmd::NoMatchAddress, &[NO, MATCH, Kw("address", "Match address of packets to encrypt")]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

static IPSEC_PROFILE_MODE: &[Spec] = &[
    spec(Cmd::SetTransformSet, &[SET, TRANSFORM_SET, Word("Proposal tag")]),
    spec(Cmd::NoSetTransformSet, &[NO, SET, TRANSFORM_SET]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

static CRYPTO_INTERFACE: &[Spec] = &[
    spec(Cmd::CryptoMapIface, &[CRYPTO, CRYPTO_MAP, Word("Crypto map tag")]),
    spec(Cmd::NoCryptoMapIface, &[NO, CRYPTO, CRYPTO_MAP]),
    spec(Cmd::NoCryptoMapIface, &[NO, CRYPTO, CRYPTO_MAP, Word("Crypto map tag")]),
];

static CRYPTO_EXEC: &[Spec] = &[
    spec(Cmd::ShowCryptoIsakmpSa, &[SHOW, SHOW_CRYPTO, Kw("isakmp", "Show ISAKMP"), Kw("sa", "ISAKMP Security Associations")]),
    spec(Cmd::ShowCryptoIsakmpPolicy, &[SHOW, SHOW_CRYPTO, Kw("isakmp", "Show ISAKMP"), Kw("policy", "ISAKMP policies")]),
    spec(Cmd::ShowCryptoIpsecSa, &[SHOW, SHOW_CRYPTO, Kw("ipsec", "Show IPSEC policy"), Kw("sa", "IPSEC SA table")]),
    spec(Cmd::ShowCryptoTransformSet, &[SHOW, SHOW_CRYPTO, Kw("ipsec", "Show IPSEC policy"), Kw("transform-set", "Crypto transform sets")]),
    spec(Cmd::ShowCryptoMap, &[SHOW, SHOW_CRYPTO, Kw("map", "Crypto maps")]),
    spec(Cmd::ShowCryptoSession, &[SHOW, SHOW_CRYPTO, Kw("session", "Show crypto sessions (tunnels)")]),
];

static CRYPTO_PRIV: &[Spec] = &[
    spec(Cmd::ClearCryptoSa, &[CLEAR, Kw("crypto", "Clear crypto"), Kw("sa", "Clear all IPSEC security associations")]),
    spec(Cmd::ClearCryptoIsakmp, &[CLEAR, Kw("crypto", "Clear crypto"), Kw("isakmp", "Flush the ISAKMP database")]),
];

// ----- zone-based firewall -------------------------------------------------

const ZONE: Tok = Kw("zone", "FW with zoning");
const SECURITY: Tok = Kw("security", "Security zone");
const ZONE_NAME: Tok = Word("Name of the zone");
const CLASS_MAP: Tok = Kw("class-map", "Configure CPL Class Map");
const POLICY_MAP: Tok = Kw("policy-map", "Configure CPL Policy Map");
const TYPE: Tok = Kw("type", "type of the map");
const INSPECT: Tok = Kw("inspect", "Configure a firewall map");
const ZONE_PAIR: Tok = Kw("zone-pair", "Zone pair command");

static FIREWALL_GLOBAL: &[Spec] = &[
    spec(Cmd::ZoneSecurity, &[ZONE, SECURITY, ZONE_NAME]),
    spec(Cmd::NoZoneSecurity, &[NO, ZONE, SECURITY, ZONE_NAME]),
    spec(Cmd::ClassMapInspect, &[CLASS_MAP, TYPE, INSPECT, Kw("match-any", "Logical-OR all matching statements under this classmap"), Word("class-map name")]),
    spec(Cmd::ClassMapInspectAll, &[CLASS_MAP, TYPE, INSPECT, Kw("match-all", "Logical-AND all matching statements under this classmap"), Word("class-map name")]),
    spec(Cmd::ClassMapInspectAll, &[CLASS_MAP, TYPE, INSPECT, Word("class-map name")]),
    spec(Cmd::NoClassMapInspect, &[NO, CLASS_MAP, TYPE, INSPECT, Word("class-map name")]),
    spec(Cmd::PolicyMapInspect, &[POLICY_MAP, TYPE, INSPECT, Word("policy-map name")]),
    spec(Cmd::NoPolicyMapInspect, &[NO, POLICY_MAP, TYPE, INSPECT, Word("policy-map name")]),
    spec(
        Cmd::ZonePair,
        &[ZONE_PAIR, SECURITY, Word("Name of the zone-pair"), Kw("source", "Source zone"), ZONE_NAME, Kw("destination", "Destination zone"), ZONE_NAME],
    ),
    spec(Cmd::NoZonePair, &[NO, ZONE_PAIR, SECURITY, Word("Name of the zone-pair")]),
];

static ZONE_MODE: &[Spec] = &[
    spec(Cmd::ZoneDescription, &[Kw("description", "Zone description"), Line("Up to 200 characters describing this zone")]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

static CLASS_MAP_MODE: &[Spec] = &[
    spec(Cmd::MatchProtocol, &[MATCH, Kw("protocol", "Protocol"), Word("icmp | tcp | udp | http | dns | ntp")]),
    spec(Cmd::NoMatchProtocol, &[NO, MATCH, Kw("protocol", "Protocol"), Word("icmp | tcp | udp | http | dns | ntp")]),
    spec(Cmd::MatchAccessGroup, &[MATCH, Kw("access-group", "Access group"), Num(1, 199, "Access list index")]),
    spec(Cmd::MatchAccessGroup, &[MATCH, Kw("access-group", "Access group"), Kw("name", "Named Access List"), Word("Access List name")]),
    spec(Cmd::NoMatchAccessGroup, &[NO, MATCH, Kw("access-group", "Access group"), Num(1, 199, "Access list index")]),
    spec(Cmd::NoMatchAccessGroup, &[NO, MATCH, Kw("access-group", "Access group"), Kw("name", "Named Access List"), Word("Access List name")]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

const CLASS: Tok = Kw("class", "policy criteria");

static POLICY_MAP_MODE: &[Spec] = &[
    spec(Cmd::PolicyClass, &[CLASS, TYPE, INSPECT, Word("class-map name")]),
    spec(Cmd::NoPolicyClass, &[NO, CLASS, TYPE, INSPECT, Word("class-map name")]),
    spec(Cmd::PolicyClassDefault, &[CLASS, Kw("class-default", "System default class matching otherwise unclassified packets")]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

static POLICY_CLASS_MODE: &[Spec] = &[
    spec(Cmd::FwInspect, &[Kw("inspect", "Context-based Access Control Engine")]),
    spec(Cmd::FwPass, &[Kw("pass", "Pass the packet")]),
    spec(Cmd::FwDrop, &[Kw("drop", "Drop the packet")]),
    spec(Cmd::FwDrop, &[Kw("drop", "Drop the packet"), Kw("log", "Log the dropped packet")]),
    spec(Cmd::Exit, &[Kw("exit", "Exit from class action configuration mode")]),
    MODE_END,
    MODE_DO,
];

static ZONE_PAIR_MODE: &[Spec] = &[
    spec(Cmd::ServicePolicyInspect, &[Kw("service-policy", "Configure CBAC Service Policy"), TYPE, INSPECT, Word("policy-map name")]),
    spec(Cmd::NoServicePolicyInspect, &[NO, Kw("service-policy", "Configure CBAC Service Policy"), TYPE, INSPECT]),
    spec(Cmd::NoServicePolicyInspect, &[NO, Kw("service-policy", "Configure CBAC Service Policy"), TYPE, INSPECT, Word("policy-map name")]),
    MODE_EXIT,
    MODE_END,
    MODE_DO,
];

static FIREWALL_INTERFACE: &[Spec] = &[
    spec(Cmd::ZoneMember, &[Kw("zone-member", "Apply zone name"), SECURITY, ZONE_NAME]),
    spec(Cmd::NoZoneMember, &[NO, Kw("zone-member", "Apply zone name"), SECURITY]),
    spec(Cmd::NoZoneMember, &[NO, Kw("zone-member", "Apply zone name"), SECURITY, ZONE_NAME]),
];

static FIREWALL_EXEC: &[Spec] = &[
    spec(Cmd::ShowZoneSecurity, &[SHOW, ZONE, Kw("security", "Zone security")]),
    spec(Cmd::ShowZonePairSecurity, &[SHOW, ZONE_PAIR, Kw("security", "Zone pair security")]),
    spec(Cmd::ShowPolicyMapInspect, &[SHOW, POLICY_MAP, TYPE, INSPECT]),
    spec(Cmd::ShowPolicyMapSessions, &[SHOW, POLICY_MAP, TYPE, INSPECT, ZONE_PAIR]),
    spec(Cmd::ShowPolicyMapSessions, &[SHOW, POLICY_MAP, TYPE, INSPECT, ZONE_PAIR, Kw("sessions", "Inspect sessions")]),
    spec(Cmd::ShowClassMapInspect, &[SHOW, CLASS_MAP, TYPE, INSPECT]),
];

static FIREWALL_PRIV: &[Spec] = &[spec(
    Cmd::ClearZonePairSessions,
    &[CLEAR, ZONE_PAIR, Kw("inspect", "Inspect"), Kw("sessions", "Clear inspect sessions")],
)];


// ----- management (all IOS devices) --------------------------------------

const ENABLE_CFG: Tok = Kw("enable", "Modify enable password parameters");
const USERNAME: Tok = Kw("username", "Establish User Name Authentication");
const PRIVILEGE: Tok = Kw("privilege", "Set user privilege level");
const SECRET: Tok = Kw("secret", "Specify the secret for the user");
const PASSWORD_KW: Tok = Kw("password", "Specify the password for the user");
const IP_CFG: Tok = Kw("ip", "Global IP configuration subcommands");
const CRYPTO_KEY: [Tok; 3] = [Kw("crypto", "Encryption module"), Kw("key", "Long term key operations"), Kw("generate", "Generate new keys")];
const RSA: Tok = Kw("rsa", "Generate RSA keys");
const LINE: Tok = Kw("line", "Configure a terminal line");
const SNMP: Tok = Kw("snmp-server", "Modify SNMP engine parameters");
const COMMUNITY: Tok = Kw("community", "Enable SNMP; set community string and access privs");
const LOGGING: Tok = Kw("logging", "Modify message logging facilities");
const SERVICE: Tok = Kw("service", "Modify use of network based services");
const TIMESTAMPS: [Tok; 4] = [
    Kw("timestamps", "Timestamp debug/log messages"),
    Kw("log", "Timestamp log messages"),
    Kw("datetime", "Timestamp with date and time"),
    Kw("msec", "Include milliseconds in timestamp"),
];

static MGMT_GLOBAL: &[Spec] = &[
    spec(Cmd::EnableSecret, &[ENABLE_CFG, Kw("secret", "Assign the privileged level secret"), Line("The UNENCRYPTED (cleartext) 'enable' secret")]),
    spec(Cmd::EnablePassword, &[ENABLE_CFG, Kw("password", "Assign the privileged level password"), Line("The UNENCRYPTED (cleartext) 'enable' password")]),
    spec(Cmd::NoEnableSecret, &[NO, ENABLE_CFG, Kw("secret", "Assign the privileged level secret")]),
    spec(Cmd::NoEnablePassword, &[NO, ENABLE_CFG, Kw("password", "Assign the privileged level password")]),
    spec(Cmd::UsernameSecret, &[USERNAME, Word("User name"), SECRET, Line("The UNENCRYPTED (cleartext) user secret")]),
    spec(Cmd::UsernamePassword, &[USERNAME, Word("User name"), PASSWORD_KW, Line("The UNENCRYPTED (cleartext) user password")]),
    spec(Cmd::UsernamePrivSecret, &[USERNAME, Word("User name"), PRIVILEGE, Num(0, 15, "User privilege level"), SECRET, Line("The UNENCRYPTED (cleartext) user secret")]),
    spec(Cmd::UsernamePrivPassword, &[USERNAME, Word("User name"), PRIVILEGE, Num(0, 15, "User privilege level"), PASSWORD_KW, Line("The UNENCRYPTED (cleartext) user password")]),
    spec(Cmd::NoUsername, &[NO, USERNAME, Word("User name")]),
    spec(Cmd::IpDomainName, &[IP_CFG, Kw("domain-name", "Define the default domain name"), Word("Default domain name")]),
    spec(Cmd::IpDomainName, &[IP_CFG, Kw("domain", "IP DNS Resolver"), Kw("name", "Define the default domain name"), Word("Default domain name")]),
    spec(Cmd::NoIpDomainName, &[NO, IP_CFG, Kw("domain-name", "Define the default domain name")]),
    spec(Cmd::CryptoKeyGenerateRsa, &[CRYPTO_KEY[0], CRYPTO_KEY[1], CRYPTO_KEY[2], RSA]),
    spec(Cmd::CryptoKeyGenerateRsaModulus, &[CRYPTO_KEY[0], CRYPTO_KEY[1], CRYPTO_KEY[2], RSA, Kw("modulus", "Provide number of modulus bits on the command line"), Num(360, 4096, "size of the key modulus")]),
    spec(Cmd::CryptoKeyGenerateRsaModulus, &[CRYPTO_KEY[0], CRYPTO_KEY[1], CRYPTO_KEY[2], RSA, Kw("general-keys", "Generate a general purpose RSA key pair"), Kw("modulus", "Provide number of modulus bits on the command line"), Num(360, 4096, "size of the key modulus")]),
    spec(Cmd::CryptoKeyZeroizeRsa, &[CRYPTO_KEY[0], CRYPTO_KEY[1], Kw("zeroize", "Remove keys"), RSA]),
    spec(Cmd::IpSshVersion, &[IP_CFG, Kw("ssh", "Configure ssh options"), Kw("version", "Specify protocol version to be supported"), Num(1, 2, "Protocol version")]),
    spec(Cmd::NoIpSshVersion, &[NO, IP_CFG, Kw("ssh", "Configure ssh options"), Kw("version", "Specify protocol version to be supported")]),
    spec(Cmd::LineCon, &[LINE, Kw("console", "Primary terminal line"), Num(0, 0, "First Line number")]),
    spec(Cmd::LineVty, &[LINE, Kw("vty", "Virtual terminal"), Num(0, 15, "First Line number"), Num(0, 15, "Last Line number")]),
    spec(Cmd::LineVty, &[LINE, Kw("vty", "Virtual terminal"), Num(0, 15, "First Line number")]),
    spec(Cmd::BannerMotd, &[Kw("banner", "Define a login banner"), Kw("motd", "Set Message of the Day banner"), Line("c banner-text c, where 'c' is a delimiting character")]),
    spec(Cmd::NoBannerMotd, &[NO, Kw("banner", "Define a login banner"), Kw("motd", "Set Message of the Day banner")]),
    spec(Cmd::ServicePasswordEncryption, &[SERVICE, Kw("password-encryption", "Encrypt system passwords")]),
    spec(Cmd::NoServicePasswordEncryption, &[NO, SERVICE, Kw("password-encryption", "Encrypt system passwords")]),
    spec(Cmd::ServiceTimestamps, &[SERVICE, TIMESTAMPS[0], TIMESTAMPS[1], TIMESTAMPS[2], TIMESTAMPS[3]]),
    spec(Cmd::ServiceTimestamps, &[SERVICE, TIMESTAMPS[0], TIMESTAMPS[1], TIMESTAMPS[2]]),
    spec(Cmd::NoServiceTimestamps, &[NO, SERVICE, TIMESTAMPS[0], TIMESTAMPS[1], TIMESTAMPS[2], TIMESTAMPS[3]]),
    spec(Cmd::NoServiceTimestamps, &[NO, SERVICE, TIMESTAMPS[0]]),
    spec(Cmd::SnmpCommunity, &[SNMP, COMMUNITY, Word("SNMP community string"), Word("RO or RW")]),
    spec(Cmd::SnmpCommunityAcl, &[SNMP, COMMUNITY, Word("SNMP community string"), Word("RO or RW"), Word("Std IP accesslist allowed access")]),
    spec(Cmd::NoSnmpCommunity, &[NO, SNMP, COMMUNITY, Word("SNMP community string")]),
    spec(Cmd::SnmpLocation, &[SNMP, Kw("location", "Text for mib object sysLocation"), Line("The physical location of this node")]),
    spec(Cmd::SnmpContact, &[SNMP, Kw("contact", "Text for mib object sysContact"), Line("identification of the contact person for this managed node")]),
    spec(Cmd::NoSnmpLocation, &[NO, SNMP, Kw("location", "Text for mib object sysLocation")]),
    spec(Cmd::NoSnmpContact, &[NO, SNMP, Kw("contact", "Text for mib object sysContact")]),
    spec(Cmd::LoggingHost, &[LOGGING, Kw("host", "Set syslog server IP address and parameters"), Ip("IP address of the syslog server")]),
    spec(Cmd::LoggingHost, &[LOGGING, Ip("IP address of the logging host")]),
    spec(Cmd::NoLoggingHost, &[NO, LOGGING, Kw("host", "Set syslog server IP address and parameters"), Ip("IP address of the syslog server")]),
    spec(Cmd::NoLoggingHost, &[NO, LOGGING, Ip("IP address of the logging host")]),
    spec(Cmd::LoggingTrap, &[LOGGING, Kw("trap", "Set syslog server logging level"), Word("Logging severity level (0-7 or a name)")]),
    spec(Cmd::NoLoggingTrap, &[NO, LOGGING, Kw("trap", "Set syslog server logging level")]),
    spec(Cmd::LoggingConsole, &[LOGGING, Kw("console", "Set console logging parameters")]),
    spec(Cmd::NoLoggingConsole, &[NO, LOGGING, Kw("console", "Set console logging parameters")]),
];

static LINE_MODE: &[Spec] = &[
    spec(Cmd::LinePassword, &[Kw("password", "Set a password"), Line("The UNENCRYPTED (cleartext) line password")]),
    spec(Cmd::NoLinePassword, &[NO, Kw("password", "Set a password")]),
    spec(Cmd::Login, &[Kw("login", "Enable password checking")]),
    spec(Cmd::LoginLocal, &[Kw("login", "Enable password checking"), Kw("local", "Local password checking")]),
    spec(Cmd::NoLogin, &[NO, Kw("login", "Enable password checking")]),
    spec(Cmd::TransportInput, &[Kw("transport", "Define transport protocols for line"), Kw("input", "Define which protocols to use when connecting to the terminal server"), Line("all | none | telnet | ssh | telnet ssh")]),
    spec(Cmd::AccessClassIn, &[Kw("access-class", "Filter connections based on an IP access list"), Word("IP access list"), Kw("in", "Filter incoming connections")]),
    spec(Cmd::NoAccessClassIn, &[NO, Kw("access-class", "Filter connections based on an IP access list"), Word("IP access list"), Kw("in", "Filter incoming connections")]),
    spec(Cmd::ExecTimeout, &[Kw("exec-timeout", "Set the EXEC timeout"), Num(0, 35791, "Timeout in minutes"), Num(0, 2147483, "Timeout in seconds")]),
    spec(Cmd::ExecTimeoutMinutes, &[Kw("exec-timeout", "Set the EXEC timeout"), Num(0, 35791, "Timeout in minutes")]),
    spec(Cmd::NoExecTimeout, &[NO, Kw("exec-timeout", "Set the EXEC timeout")]),
    spec(Cmd::LoggingSynchronous, &[Kw("logging", "Modify message logging facilities"), Kw("synchronous", "Synchronized message output")]),
    spec(Cmd::Exit, &[CONFIG_EXIT]),
    spec(Cmd::End, &[CONFIG_END]),
    spec(Cmd::Do, &[DO, Line("Exec Command")]),
];

static MGMT_EXEC: &[Spec] = &[
    spec(Cmd::ShowUsers, &[SHOW, Kw("users", "Display information about terminal lines")]),
    spec(Cmd::ShowIpSsh, &[SHOW, SHOW_IP, Kw("ssh", "Information on SSH")]),
    spec(Cmd::ShowSsh, &[SHOW, Kw("ssh", "Status of SSH server connections")]),
    spec(Cmd::ShowLogging, &[SHOW, Kw("logging", "Show the contents of logging buffers")]),
    spec(Cmd::ShowSnmp, &[SHOW, Kw("snmp", "snmp statistics")]),
    spec(Cmd::ShowSnmpCommunity, &[SHOW, Kw("snmp", "snmp statistics"), Kw("community", "show snmp community")]),
];

static MGMT_PRIV: &[Spec] = &[spec(Cmd::ClearLogging, &[CLEAR, Kw("logging", "Clear logging buffer")])];

/// A layer 2 switch's management address (`interface vlan 1`).
static SWITCH_MGMT_GLOBAL: &[Spec] = &[
    spec(Cmd::InterfaceVlan, &[SELECT_IFACE, SVI_VLAN, VLAN_ID]),
    spec(Cmd::InterfaceVlan, &[SELECT_IFACE, SVI_NAMED]),
    spec(Cmd::NoInterfaceVlan, &[NO, SELECT_IFACE, SVI_VLAN, VLAN_ID]),
    spec(Cmd::IpDefaultGateway, &[IP_CFG, Kw("default-gateway", "Specify default gateway (if not routing IP)"), Ip("IP address of default gateway")]),
    spec(Cmd::NoIpDefaultGateway, &[NO, IP_CFG, Kw("default-gateway", "Specify default gateway (if not routing IP)")]),
];

/// A layer 2 switch with a management address can ping and show it.
static SWITCH_MGMT_EXEC: &[Spec] = &[
    spec(Cmd::Ping, &[Kw("ping", "Send echo messages"), Ip("Ping destination address")]),
    spec(
        Cmd::ShowIpInterfaceBrief,
        &[
            SHOW,
            SHOW_IP,
            Kw("interface", "IP interface status and configuration"),
            Kw("brief", "Brief summary of IP status and configuration"),
        ],
    ),
];

static SWITCH_SVI: &[Spec] = &[
    spec(Cmd::IpAddress, &[IF_IP_ADDRESS[0], IF_IP_ADDRESS[1], Ip("IP address"), Ip("IP subnet mask")]),
    spec(Cmd::NoIpAddress, &[NO, IF_IP_ADDRESS[0], IF_IP_ADDRESS[1]]),
];

pub fn specs_for(platform: Platform, mode: CliMode) -> Vec<&'static Spec> {
    let mut specs = base_specs(platform, mode);
    // Management commands every IOS device has.
    let extra: &[&'static [Spec]] = match (platform, mode) {
        (Platform::Asa, _) => &[],
        (Platform::Switch, CliMode::UserExec) => &[MGMT_EXEC, SWITCH_MGMT_EXEC, ACL_EXEC],
        (Platform::Switch, CliMode::PrivExec) => &[MGMT_EXEC, MGMT_PRIV, SWITCH_MGMT_EXEC, ACL_EXEC],
        (_, CliMode::UserExec) => &[MGMT_EXEC],
        (_, CliMode::PrivExec) => &[MGMT_EXEC, MGMT_PRIV],
        (Platform::Switch, CliMode::GlobalConfig) => &[MGMT_GLOBAL, SWITCH_MGMT_GLOBAL, ACL_GLOBAL],
        (Platform::Switch, CliMode::AclConfig(..)) => &[ACL_MODE],
        (_, CliMode::GlobalConfig) => &[MGMT_GLOBAL],
        (Platform::Switch, CliMode::SviConfig(_)) => &[SWITCH_SVI, INTERFACE_COMMON],
        (_, CliMode::LineConfig(_)) => &[LINE_MODE],
        _ => &[],
    };
    specs.extend(extra.iter().flat_map(|g| g.iter()));
    if platform == Platform::Asa {
        specs.extend(super::asa::specs(mode));
    }
    specs
}

fn base_specs(platform: Platform, mode: CliMode) -> Vec<&'static Spec> {
    use Platform::*;
    let groups: &[&'static [Spec]] = match (platform, mode) {
        (Router, CliMode::UserExec) => {
            &[EXEC_COMMON, ROUTER_EXEC, ROUTING_EXEC, NAT_EXEC, ACL_EXEC, STANDBY_EXEC, CLOCK_EXEC, CRYPTO_EXEC, FIREWALL_EXEC]
        }
        (Router, CliMode::PrivExec) => &[
            EXEC_COMMON,
            ROUTER_EXEC,
            ROUTING_EXEC,
            NAT_EXEC,
            ACL_EXEC,
            STANDBY_EXEC,
            CLOCK_EXEC,
            CRYPTO_EXEC,
            FIREWALL_EXEC,
            PRIV_ONLY,
            ROUTER_PRIV,
            ROUTING_PRIV,
            NAT_PRIV,
            ACL_PRIV,
            CRYPTO_PRIV,
            FIREWALL_PRIV,
        ],
        (Router, CliMode::GlobalConfig) => {
            &[
                GLOBAL_COMMON,
                ROUTER_GLOBAL,
                ROUTE_NEXT_HOP,
                DHCP_GLOBAL,
                CLOCK_GLOBAL,
                ROUTING_GLOBAL,
                NAT_GLOBAL,
                ACL_GLOBAL,
                TUNNEL_GLOBAL,
                CRYPTO_GLOBAL,
                FIREWALL_GLOBAL,
            ]
        }
        (Router, CliMode::InterfaceConfig(_) | CliMode::InterfaceRange) => &[
            ROUTER_INTERFACE,
            IP_INTERFACE,
            ACL_INTERFACE,
            OSPF_INTERFACE,
            NAT_INTERFACE,
            HSRP_INTERFACE,
            TUNNEL_INTERFACE,
            CRYPTO_INTERFACE,
            FIREWALL_INTERFACE,
            INTERFACE_COMMON,
        ],
        (Router, CliMode::IsakmpPolicy(_)) => &[ISAKMP_POLICY_MODE],
        (Router, CliMode::TransformSet(_)) => &[TRANSFORM_SET_MODE],
        (Router, CliMode::CryptoMap(_)) => &[CRYPTO_MAP_MODE],
        (Router, CliMode::IpsecProfile(_)) => &[IPSEC_PROFILE_MODE],
        (Router, CliMode::ZoneConfig(_)) => &[ZONE_MODE],
        (Router, CliMode::ClassMapConfig(_)) => &[CLASS_MAP_MODE],
        (Router, CliMode::PolicyMapConfig(_)) => &[POLICY_MAP_MODE],
        (Router, CliMode::PolicyClassConfig(..)) => &[POLICY_CLASS_MODE],
        (Router, CliMode::ZonePairConfig(_)) => &[ZONE_PAIR_MODE],
        (Router | L3Switch, CliMode::RouterOspf) => &[OSPF_ROUTER, ROUTER_MODE_COMMON],
        (Router | L3Switch, CliMode::RouterRip) => &[RIP_ROUTER, ROUTER_MODE_COMMON],
        (Router | L3Switch, CliMode::AclConfig(..)) => &[ACL_MODE],
        (Router, CliMode::DhcpConfig(_)) | (L3Switch, CliMode::DhcpConfig(_)) => &[DHCP_CONFIG],
        (Switch, CliMode::UserExec) => &[EXEC_COMMON, SWITCH_EXEC, CHANNEL_EXEC, PORT_SECURITY_EXEC],
        (Switch, CliMode::PrivExec) => {
            &[EXEC_COMMON, SWITCH_EXEC, CHANNEL_EXEC, PORT_SECURITY_EXEC, PRIV_ONLY, SWITCH_PRIV, PORT_SECURITY_PRIV]
        }
        (Switch, CliMode::GlobalConfig) => &[GLOBAL_COMMON, SWITCH_GLOBAL, PORT_CHANNEL_GLOBAL],
        (Switch, CliMode::InterfaceConfig(_) | CliMode::InterfaceRange) => {
            &[SWITCH_INTERFACE, PORT_SECURITY_INTERFACE, CHANNEL_INTERFACE, INTERFACE_COMMON]
        }
        // A layer 3 switch port is either switched or routed (`no switchport`).
        (L3Switch, CliMode::InterfaceConfig(_) | CliMode::InterfaceRange) => &[
            SWITCH_INTERFACE,
            L3_PORT_INTERFACE,
            PORT_SECURITY_INTERFACE,
            CHANNEL_INTERFACE,
            IP_INTERFACE,
            ACL_INTERFACE,
            OSPF_INTERFACE,
            HSRP_INTERFACE,
            INTERFACE_COMMON,
        ],
        (Switch | L3Switch, CliMode::PortChannelConfig(_)) => &[SWITCH_INTERFACE, INTERFACE_COMMON],
        (Switch | L3Switch, CliMode::VlanConfig(_)) => &[VLAN_CONFIG],
        (L3Switch, CliMode::UserExec) => {
            &[EXEC_COMMON, SWITCH_EXEC, CHANNEL_EXEC, PORT_SECURITY_EXEC, ROUTER_EXEC, ROUTING_EXEC, ACL_EXEC, STANDBY_EXEC]
        }
        (L3Switch, CliMode::PrivExec) => &[
            EXEC_COMMON,
            SWITCH_EXEC,
            CHANNEL_EXEC,
            PORT_SECURITY_EXEC,
            ROUTER_EXEC,
            ROUTING_EXEC,
            ACL_EXEC,
            STANDBY_EXEC,
            PRIV_ONLY,
            SWITCH_PRIV,
            PORT_SECURITY_PRIV,
            ROUTER_PRIV,
            ROUTING_PRIV,
            ACL_PRIV,
        ],
        (L3Switch, CliMode::GlobalConfig) => {
            &[GLOBAL_COMMON, SWITCH_GLOBAL, PORT_CHANNEL_GLOBAL, L3_GLOBAL, ROUTE_NEXT_HOP, DHCP_GLOBAL, ROUTING_GLOBAL, ACL_GLOBAL]
        }
        (L3Switch, CliMode::SviConfig(_)) => &[IP_INTERFACE, ACL_INTERFACE, OSPF_INTERFACE, HSRP_INTERFACE, INTERFACE_COMMON],
        _ => &[],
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
            let lower = prev.text.to_ascii_lowercase();
            let prev_is_type = prev.text.chars().all(|c| c.is_ascii_alphabetic())
                && ["gigabitethernet", "fastethernet"].iter().any(|k| k.starts_with(&lower));
            let is_port = token.text.starts_with(|c: char| c.is_ascii_digit()) && token.text.contains('/');
            if prev_is_type && is_port {
                prev.text.push_str(&token.text);
                continue;
            }
            // `interface tunnel 0` -> `tunnel0`.
            let prev_is_tunnel = lower.len() >= 2 && "tunnel".starts_with(&lower);
            if prev_is_tunnel && !token.text.is_empty() && token.text.chars().all(|c| c.is_ascii_digit()) {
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
    Num(u32),
    Iface(usize),
    /// (physical port, subinterface number)
    SubIface(usize, u32),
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

struct Candidate {
    spec: &'static Spec,
    args: Vec<Arg>,
    /// A `Line` token consumed the rest of the input.
    finished: bool,
}

fn accept(tok: &Tok, text: &str, rest_of_line: &str, ports: &[Interface]) -> Option<Arg> {
    match tok {
        Tok::Kw(..) => None,
        Tok::Ip(_) => text.parse().ok().map(Arg::Ip),
        Tok::Word(_) => Some(Arg::Word(text.to_string())),
        Tok::Num(min, max, _) => text.parse().ok().filter(|n| (*min..=*max).contains(n)).map(Arg::Num),
        Tok::Iface => find_interface(ports, text).map(Arg::Iface),
        Tok::SubIface => {
            let (port, number) = text.rsplit_once('.')?;
            let parent = find_interface(ports, port).filter(|&i| !ports[i].is_subinterface())?;
            let number = number.parse().ok().filter(|n| (1..=4_294_967_294).contains(n))?;
            Some(Arg::SubIface(parent, number))
        }
        Tok::Line(_) => Some(Arg::Line(rest_of_line.trim_end().to_string())),
        Tok::Named(name, min, max) => {
            let at = text.find(|c: char| c.is_ascii_digit())?;
            let (word, number) = text.split_at(at);
            let word = word.to_ascii_lowercase();
            if word.is_empty() || !name.starts_with(&word) {
                return None;
            }
            number.parse().ok().filter(|n| (*min..=*max).contains(n)).map(Arg::Num)
        }
    }
}

/// Feeds `tokens` through every spec and returns the specs still matching.
fn advance(
    specs: &[&'static Spec],
    tokens: &[Token],
    line: &str,
    ports: &[Interface],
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
                    let arg = accept(tok, &token.text, &line[token.start..], ports)?;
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
    ports: &[Interface],
) -> Result<Parsed, ParseError> {
    let n = tokens.len();
    advance(specs, tokens, line, ports)?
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
    ports: &[Interface],
) -> Result<Vec<(String, String)>, ParseError> {
    let tokens = tokenize(input);
    let partial = !input.is_empty() && !input.ends_with(char::is_whitespace);
    let mut out: Vec<(String, String)> = Vec::new();

    if partial {
        let Some((last, before)) = tokens.split_last() else { return Ok(out) };
        let alive = advance(specs, before, input, ports)?;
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
        for c in advance(specs, &tokens, input, ports)? {
            let entries = if c.finished || c.spec.toks.len() == n {
                vec![("<cr>".to_string(), String::new())]
            } else {
                c.spec.toks[n].help_entries(ports)
            };
            for entry in entries {
                if !out.contains(&entry) {
                    out.push(entry);
                }
            }
        }
    }
    // Alphabetical, with <cr> last, like IOS.
    out.sort_by(|a, b| (a.0 == "<cr>", &a.0).cmp(&(b.0 == "<cr>", &b.0)));
    Ok(out)
}

/// Tab completion of the last keyword, e.g. `conf` -> `configure `.
pub fn complete(specs: &[&'static Spec], input: &str, ports: &[Interface]) -> Option<String> {
    if input.is_empty() || input.ends_with(char::is_whitespace) {
        return None;
    }
    let tokens = tokenize(input);
    let (last, before) = tokens.split_last()?;
    let alive = advance(specs, before, input, ports).ok()?;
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

    use crate::addr::MacAddr;

    fn one_iface() -> Vec<Interface> {
        vec![Interface::new("GigabitEthernet0/0".into(), MacAddr::ZERO, false)]
    }

    fn run(mode: CliMode, line: &str) -> Result<Parsed, ParseError> {
        parse(&specs_for(Platform::Router, mode), &tokenize(line), line, &one_iface())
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
        let specs = specs_for(Platform::Router, CliMode::PrivExec);
        let h = help(&specs, "show ip ", &[]).unwrap();
        assert_eq!(h.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(), ["access-lists", "dhcp", "interface", "nat", "ospf", "protocols", "rip", "route", "ssh"]);
        assert_eq!(complete(&specs, "conf", &[]).as_deref(), Some("configure "));
        assert_eq!(complete(&specs, "c", &[]), None);
    }

    #[test]
    fn switch_commands() {
        let ports = vec![
            Interface::new("FastEthernet0/1".into(), MacAddr::ZERO, true),
            Interface::new("GigabitEthernet0/1".into(), MacAddr::ZERO, true),
        ];
        let specs = specs_for(Platform::Switch, CliMode::GlobalConfig);
        let parsed = parse(&specs, &tokenize("int fa 0/1"), "int fa 0/1", &ports).unwrap();
        assert_eq!(parsed.args, vec![Arg::Iface(0)]);
        let h = help(&specs, "interface ", &ports).unwrap();
        assert_eq!(h.iter().map(|e| e.0.as_str()).collect::<Vec<_>>(), ["FastEthernet", "GigabitEthernet", "port-channel", "range", "vlan"]);
        // Routing commands don't exist on a switch.
        assert!(parse(&specs, &tokenize("ip route"), "ip route", &ports).is_err());
        let exec = specs_for(Platform::Switch, CliMode::UserExec);
        for line in ["sh mac address-table", "sh mac-address-table", "sh mac add"] {
            assert_eq!(parse(&exec, &tokenize(line), line, &ports).unwrap().cmd, Cmd::ShowMacAddressTable);
        }
    }
}
