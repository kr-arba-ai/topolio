//! IOS-style command line.
//!
//! * [`parser`] holds the command grammar of every mode and matches input
//!   against it (abbreviations, `?` help, Tab completion, error carets).
//! * `commands` runs a parsed command on a [`Router`](crate::router::Router).
//! * `show` renders the `show ...` outputs.

mod commands;
pub mod parser;
mod show;

pub use commands::ConsoleOutcome;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CliMode {
    #[default]
    UserExec,
    PrivExec,
    GlobalConfig,
    InterfaceConfig(usize),
}

#[derive(Debug, Default)]
pub struct CliState {
    pub mode: CliMode,
    /// Console scroll-back so a newly opened console window shows history.
    pub log: String,
}
