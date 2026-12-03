//! Puts the ready-made practice labs into user1's workspaces.
//!
//! ```text
//! cargo run -p topolio-server --example install_labs -- [data dir] [user]
//! ```
//!
//! Each lab gets a workspace with a fixed id (`wlab-...`), so running it
//! again only refreshes the topologies (the old file is kept as
//! `default.json.bak`). Stop the server first: it keeps open topologies in
//! memory and would save over the new files.

use topolio_sim::lab;
use topolio_sim::Topology;
use rusqlite::{params, Connection};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let mut args = std::env::args().skip(1);
    let data_dir = args.next().unwrap_or_else(|| "data".into());
    let owner = args.next().unwrap_or_else(|| "user1".into());
    let labs: [(&str, fn() -> Topology); 27] = [
        ("wlab-l2-lacp", lab::lacp_l2_lab),
        ("wlab-l3-svi", lab::l3_svi_lab),
        ("wlab-l3-hsrp", lab::l3_hsrp_lab),
        ("wlab-l3-lacp", lab::l3_lacp_lab),
        ("wlab-l2-pvst", lab::pvst_lab),
        ("wlab-l3-routed-port", lab::l3_routed_port_lab),
        ("wlab-srv-dns", lab::server_dns_lab),
        ("wlab-srv-dhcp", lab::server_dhcp_lab),
        ("wlab-srv-web", lab::server_web_lab),
        ("wlab-srv-ntp", lab::server_ntp_lab),
        ("wlab-srv-all", lab::server_all_lab),
        ("wlab-rt-rip", lab::rip_lab),
        ("wlab-rt-ospf", lab::ospf_lab),
        ("wlab-rt-ospf-multi", lab::ospf_multiarea_lab),
        ("wlab-rt-nat-pat", lab::nat_pat_lab),
        ("wlab-rt-nat-pool", lab::nat_pool_lab),
        ("wlab-sec-acl-numbered", lab::acl_numbered_lab),
        ("wlab-sec-acl-named", lab::acl_named_lab),
        ("wlab-sec-port-security", lab::port_security_lab),
        ("wlab-vpn-gre", lab::gre_tunnel_lab),
        ("wlab-vpn-ipsec", lab::ipsec_vpn_lab),
        ("wlab-vpn-gre-ipsec", lab::gre_over_ipsec_lab),
        ("wlab-fw-zbf", lab::zone_firewall_lab),
        ("wlab-fw-asa", lab::asa_firewall_lab),
        ("wlab-mgmt-remote", lab::remote_access_lab),
        ("wlab-mgmt-snmp-syslog", lab::snmp_syslog_lab),
        ("wlab-ccna-trunk-lacp", lab::ccna_trunk_lacp_lab),
    ];
    // `ONLY=wlab-rt` installs just the labs whose id starts with it.
    let only = std::env::var("ONLY").unwrap_or_default();

    let db = {
        // Before the server's first start under the new name the file is still netsim.db.
        let dir = Path::new(&data_dir);
        let path = if !dir.join("topolio.db").exists() && dir.join("netsim.db").exists() { dir.join("netsim.db") } else { dir.join("topolio.db") };
        Connection::open(&path).expect("open the database")
    };
    let exists: bool = db
        .query_row("SELECT COUNT(*) FROM users WHERE username = ?1", params![owner], |r| r.get::<_, i64>(0))
        .map(|n| n > 0)
        .expect("read users");
    if !exists {
        eprintln!("no user named {owner}; start the server once so it creates the test accounts");
        std::process::exit(1);
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

    for (n, (id, build)) in labs.iter().enumerate() {
        if !id.starts_with(&only) {
            continue;
        }
        let mut topology = build();
        // Long enough for DHCP clients to get their addresses.
        lab::run_for(&mut topology, 10_000);
        let name = topology.name.clone();
        // Keep the labs in this order in the workspace list.
        db.execute(
            "INSERT OR IGNORE INTO workspaces (id, owner, name, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, owner, name, now + n as u64],
        )
        .expect("insert workspace");
        db.execute("UPDATE workspaces SET name = ?1, owner = ?2 WHERE id = ?3", params![name, owner, id])
            .expect("update workspace");

        let dir = Path::new(&data_dir).join("workspaces").join(id).join("topologies");
        std::fs::create_dir_all(&dir).expect("create folder");
        let path = dir.join("default.json");
        if path.exists() {
            std::fs::copy(&path, dir.join("default.json.bak")).expect("back up old topology");
        }
        let json = serde_json::to_string_pretty(&topology).expect("serialize");
        std::fs::write(&path, json).expect("write topology");
        println!("{id}: {name} -> {}", path.display());
    }
}
