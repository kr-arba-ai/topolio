//! NetSim simulation engine.
//!
//! This crate knows nothing about networking I/O, HTTP or users. It models a
//! topology (devices + cables), runs packets across it on a simulated clock
//! and implements the IOS-style command line of each device.
//!
//! The server drives it with three kinds of calls:
//! * edits (`add_router`, `connect`, `console_input`, ...),
//! * `advance_to(now_ms)` to let scheduled packets and timers fire,
//! * `drain_events()` / `take_dirty()` to find out what to tell clients.

pub mod addr;
pub mod cli;
pub mod events;
pub mod packet;
pub mod router;
pub mod topology;
pub mod view;

pub type DeviceId = u32;
pub type LinkId = u32;

pub use events::{Layer, PacketEvent, PacketKind, SimEvent};
pub use topology::{CableChoice, CableType, ConsoleSnapshot, DeviceKind, Endpoint, Topology, LINK_DELAY_MS};
pub use view::TopologyView;
