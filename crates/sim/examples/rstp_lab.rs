//! Writes the spanning tree practice topology (see
//! `netsim_sim::lab::rstp_lab`) as a saved topology file.
//!
//! ```text
//! cargo run -p netsim-sim --example rstp_lab -- data/workspaces/default/topologies/default.json
//! ```

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "rstp_lab.json".into());
    let mut topology = netsim_sim::lab::rstp_lab();
    netsim_sim::lab::run_for(&mut topology, 3_000);
    let json = serde_json::to_string_pretty(&topology).expect("serialize");
    std::fs::write(&path, json).expect("write file");
    println!("wrote {path}");
}
