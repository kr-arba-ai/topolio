//! Topolio simulation engine.
//!
//! This crate knows nothing about networking I/O, HTTP or users. It models a
//! topology (devices + cables), runs packets across it on a simulated clock
//! and implements the IOS-style command line of each device.
//!
//! The server drives it with three kinds of calls:
//! * edits (`add_device`, `connect`, `console_input`, `set_pc_ip`, ...),
//! * `advance_to(now_ms)` to let scheduled packets and timers fire,
//! * `drain_events()` / `take_dirty()` to find out what to tell clients.

pub mod acl;
pub mod addr;
pub mod asa;
pub mod crypto;
pub mod cli;
pub mod device;
pub mod dhcp;
pub mod events;
pub mod firewall;
pub mod grade;
pub mod hsrp;
pub mod interface;
pub mod lab;
pub mod mgmt;
pub mod nat;
pub mod note;
pub mod ntp;
pub mod ospf;
pub mod packet;
pub mod pc;
pub mod remote;
pub mod portsec;
pub mod rip;
pub mod router;
pub mod services;
pub mod snmp;
mod stp;
pub mod switch;
pub mod syslog;
pub mod topology;
pub mod tunnel;
pub mod undo;
pub mod view;

pub type DeviceId = u32;
pub type LinkId = u32;

pub use events::{Layer, PacketEvent, PacketKind, SimEvent};
pub use device::DeviceKind;
pub use topology::{CableChoice, CableType, ConsoleSnapshot, Endpoint, Topology, CONSOLE_PORT, LINK_DELAY_MS};
pub use note::{Note, NoteFrame, NoteId};
pub use view::TopologyView;
