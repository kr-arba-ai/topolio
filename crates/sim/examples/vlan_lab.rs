//! Writes the VLAN practice topology (see `topolio_sim::lab::vlan_lab`) as a
//! saved topology file, with DHCP already finished.
//!
//! ```text
//! cargo run -p topolio-sim --example vlan_lab -- data/workspaces/default/topologies/default.json
//! ```

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "vlan_lab.json".into());
    let mut topology = topolio_sim::lab::vlan_lab();
    topolio_sim::lab::run_for(&mut topology, 10_000);
    let json = serde_json::to_string_pretty(&topology).expect("serialize");
    std::fs::write(&path, json).expect("write file");
    println!("wrote {path}");
}
