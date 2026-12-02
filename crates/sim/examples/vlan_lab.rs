//! Writes the VLAN practice topology (see `netsim_sim::lab::vlan_lab`) as a
//! saved topology file, with DHCP already finished.
//!
//! ```text
//! cargo run -p netsim-sim --example vlan_lab -- data/workspaces/default/topologies/default.json
//! ```

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "vlan_lab.json".into());
    let mut topology = netsim_sim::lab::vlan_lab();
    netsim_sim::lab::run_for(&mut topology, 10_000);
    let json = serde_json::to_string_pretty(&topology).expect("serialize");
    std::fs::write(&path, json).expect("write file");
    println!("wrote {path}");
}
