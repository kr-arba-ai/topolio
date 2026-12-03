//! Writes the router-less VLAN practice topology (see
//! `topolio_sim::lab::vlan_basics_lab`) as a saved topology file.
//!
//! ```text
//! cargo run -p topolio-sim --example vlan_basics_lab -- data/workspaces/<id>/topologies/default.json
//! ```

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "vlan_basics_lab.json".into());
    let mut topology = topolio_sim::lab::vlan_basics_lab();
    topolio_sim::lab::run_for(&mut topology, 3_000);
    let json = serde_json::to_string_pretty(&topology).expect("serialize");
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir).expect("create folder");
    }
    std::fs::write(&path, json).expect("write file");
    println!("wrote {path}");
}
