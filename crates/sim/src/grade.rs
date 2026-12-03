//! Grading a topology against an answer key (`검증값`).
//!
//! The answer key is a complete topology document. Devices are matched by
//! how they are cabled, never by id, canvas name, hostname or the order they
//! were created in: learners delete and recreate nodes and leave hostnames
//! at their defaults. The steps:
//!
//! 1. **Devices.** Both topologies become graphs (device kind on each node,
//!    data cables as edges with multiplicity, console cables ignored).
//!    Colour refinement narrows the candidates, then a backtracking search
//!    finds an isomorphism. When several exist (symmetric shapes) the one
//!    whose canvas names, hostnames and configurations agree most wins.
//!    Devices without cables are matched by kind and name. Without an
//!    isomorphism a best-effort match is graded and the differences in
//!    devices and cables are reported.
//! 2. **Ports.** A port on a cable maps to the port at the same end of the
//!    matching cable, so cabling Fa0/2 instead of Fa0/1 is fine as long as
//!    the configuration follows the cable. Other ports keep their name.
//! 3. **Settings.** Each device's `show running-config` (PCs: their IP
//!    settings and services) is split into settings. The reference's
//!    interface names are rewritten through the port map, then the sets are
//!    compared. Settings a factory-new device already has are not listed
//!    unless one side lacks them; the hostname is ignored by default.

use crate::device::{DeviceKind, Node};
use crate::pc::Pc;
use crate::topology::{Topology, CONSOLE_PORT};
use crate::DeviceId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The answer key stored in a topology document.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnswerKey {
    /// A complete topology document (the solved lab).
    pub reference: Value,
    /// Explanation shown next to the result (`해설`).
    #[serde(default)]
    pub explanation: String,
    /// Unix seconds of the last change.
    #[serde(default)]
    pub updated_at: u64,
}

impl AnswerKey {
    /// Checks that `reference` is a topology document. Any answer key inside
    /// it is dropped so keys never nest.
    pub fn new(mut reference: Value, explanation: String, updated_at: u64) -> Result<AnswerKey, String> {
        let Some(obj) = reference.as_object_mut() else {
            return Err("정답 JSON은 { ... } 형태의 토폴로지 문서여야 해요.".into());
        };
        obj.remove("answer_key");
        parse_reference(&reference)?;
        Ok(AnswerKey { reference, explanation, updated_at })
    }

    pub fn reference_topology(&self) -> Result<Topology, String> {
        parse_reference(&self.reference)
    }
}

fn parse_reference(v: &Value) -> Result<Topology, String> {
    let mut t: Topology =
        serde_json::from_value(v.clone()).map_err(|e| format!("토폴로지 문서 형식이 아니에요: {e}"))?;
    t.answer_key = None;
    t.after_load();
    Ok(t)
}

#[derive(Clone, Debug, Default)]
pub struct GradeOptions {
    /// Also require the reference's hostnames. Off: lab tasks rarely ask
    /// for them and learners keep the default "Switch".
    pub compare_hostname: bool,
}

#[derive(Debug, Serialize)]
pub struct GradeReport {
    pub passed: bool,
    /// Which reference device was graded against which current device.
    pub matched: Vec<MatchedDevice>,
    /// Missing or extra devices and cables. Any of these fails the check.
    pub topology_issues: Vec<String>,
    pub devices: Vec<DeviceGrade>,
    /// Settings checked and how many of them are right.
    pub total: usize,
    pub correct: usize,
}

#[derive(Debug, Serialize)]
pub struct MatchedDevice {
    pub reference: String,
    pub current: String,
}

#[derive(Debug, Serialize)]
pub struct DeviceGrade {
    /// Canvas name in the answer key.
    pub reference: String,
    /// Canvas name in the learner's topology.
    pub current: String,
    pub kind: DeviceKind,
    pub ok: bool,
    pub items: Vec<GradeItem>,
}

/// One setting. `expected` without `actual` is a missing setting, `actual`
/// without `expected` one that should not be there, both and `ok == false`
/// a wrong value.
#[derive(Debug, Serialize)]
pub struct GradeItem {
    /// "전역", "Fa0/1 → SW-2 Fa0/1", "vlan 5", ...
    pub scope: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub ok: bool,
}

/// Grades `current` against the reference topology.
pub fn grade(reference: &Topology, current: &Topology, opts: &GradeOptions) -> GradeReport {
    let r = Graph::of(reference);
    let c = Graph::of(current);
    let r_settings: Vec<BTreeSet<String>> = r.ids.iter().map(|id| loose_lines(&reference.devices[id].node, opts)).collect();
    let c_settings: Vec<BTreeSet<String>> = c.ids.iter().map(|id| loose_lines(&current.devices[id].node, opts)).collect();
    let pair_score = |a: usize, b: usize| -> i64 {
        let (rd, cd) = (&reference.devices[&r.ids[a]], &current.devices[&c.ids[b]]);
        let mut score = 0;
        if rd.name == cd.name {
            score += 1000;
        }
        if rd.node.hostname().is_some() && rd.node.hostname() == cd.node.hostname() {
            score += 100;
        }
        score + r_settings[a].intersection(&c_settings[b]).count() as i64
    };

    let mut issues = Vec::new();
    let pairs = match_devices(&r, &c, &pair_score);
    let mapped: HashMap<usize, usize> = pairs.iter().copied().collect();
    let used: HashSet<usize> = pairs.iter().map(|p| p.1).collect();

    for a in (0..r.len()).filter(|a| !mapped.contains_key(a)) {
        let d = &reference.devices[&r.ids[a]];
        issues.push(format!("정답에 있는 {} '{}'에 해당하는 장비가 없어요.", kind_label(d.kind()), d.name));
    }
    for b in (0..c.len()).filter(|b| !used.contains(b)) {
        let d = &current.devices[&c.ids[b]];
        issues.push(format!("정답에 없는 {} '{}'이(가) 있어요.", kind_label(d.kind()), d.name));
    }
    cable_issues(reference, current, &r, &c, &mapped, &mut issues);

    let port_maps = map_ports(reference, current, &r, &c, &mapped);
    let mut factory: HashMap<String, BTreeSet<Setting>> = HashMap::new();
    let mut devices = Vec::new();
    let mut sorted = pairs.clone();
    sorted.sort_by(|x, y| natural(&current.devices[&c.ids[x.1]].name).cmp(&natural(&current.devices[&c.ids[y.1]].name)));
    for (a, b) in sorted {
        let (rd, cd) = (&reference.devices[&r.ids[a]], &current.devices[&c.ids[b]]);
        let names = port_name_map(&rd.node, &cd.node, &port_maps[&a]);
        let expected = settings(&rd.node, &names, opts);
        let actual = settings(&cd.node, &HashMap::new(), opts);
        let defaults = factory.entry(format!("{:?}", cd.kind())).or_insert_with(|| factory_settings(cd.kind(), opts));
        let items = compare(&expected, &actual, defaults, |scope| scope_label(current, c.ids[b], &rd.node, &names, scope));
        devices.push(DeviceGrade {
            reference: rd.name.clone(),
            current: cd.name.clone(),
            kind: cd.kind(),
            ok: items.iter().all(|i| i.ok),
            items,
        });
    }

    let total = devices.iter().map(|d| d.items.len()).sum();
    let correct = devices.iter().flat_map(|d| &d.items).filter(|i| i.ok).count();
    let matched = pairs
        .iter()
        .map(|&(a, b)| MatchedDevice {
            reference: reference.devices[&r.ids[a]].name.clone(),
            current: current.devices[&c.ids[b]].name.clone(),
        })
        .collect();
    GradeReport { passed: issues.is_empty() && correct == total, matched, topology_issues: issues, devices, total, correct }
}

fn kind_label(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Router => "라우터",
        DeviceKind::Switch => "스위치",
        DeviceKind::L3Switch => "L3 스위치",
        DeviceKind::Pc => "PC",
        DeviceKind::Server => "서버",
        DeviceKind::Firewall => "방화벽",
    }
}

// ----- device matching ---------------------------------------------------------

/// Devices as graph nodes (index = position in `ids`), data cables as edges.
struct Graph {
    ids: Vec<DeviceId>,
    kinds: Vec<DeviceKind>,
    /// Neighbour -> number of cables.
    adj: Vec<BTreeMap<usize, usize>>,
}

impl Graph {
    fn of(t: &Topology) -> Graph {
        let ids: Vec<DeviceId> = t.devices.keys().copied().collect();
        let index: HashMap<DeviceId, usize> = ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
        let mut adj = vec![BTreeMap::new(); ids.len()];
        for l in t.links.values() {
            if l.a.iface == CONSOLE_PORT || l.b.iface == CONSOLE_PORT {
                continue;
            }
            let (Some(&a), Some(&b)) = (index.get(&l.a.device), index.get(&l.b.device)) else { continue };
            if a != b {
                *adj[a].entry(b).or_insert(0) += 1;
                *adj[b].entry(a).or_insert(0) += 1;
            }
        }
        let kinds = ids.iter().map(|id| t.devices[id].kind()).collect();
        Graph { ids, kinds, adj }
    }

    fn len(&self) -> usize {
        self.ids.len()
    }

    fn cables(&self, a: usize, b: usize) -> usize {
        self.adj[a].get(&b).copied().unwrap_or(0)
    }

    fn degree(&self, a: usize) -> usize {
        self.adj[a].values().sum()
    }
}

/// Colour refinement over both graphs at once, so equal colours mean "could
/// be the same device". Starts from the device kind.
fn refine(r: &Graph, c: &Graph) -> (Vec<usize>, Vec<usize>) {
    let mut intern: HashMap<String, usize> = HashMap::new();
    let id_of = |s: String, intern: &mut HashMap<String, usize>| {
        let n = intern.len();
        *intern.entry(s).or_insert(n)
    };
    let mut rc: Vec<usize> = r.kinds.iter().map(|k| id_of(format!("{k:?}"), &mut intern)).collect();
    let mut cc: Vec<usize> = c.kinds.iter().map(|k| id_of(format!("{k:?}"), &mut intern)).collect();
    let distinct = |a: &[usize], b: &[usize]| a.iter().chain(b).collect::<HashSet<_>>().len();
    let mut count = distinct(&rc, &cc);
    for _ in 0..(r.len() + c.len()) {
        let mut next = HashMap::new();
        let sig = |g: &Graph, col: &[usize], v: usize| {
            let mut nb: Vec<(usize, usize)> = g.adj[v].iter().map(|(&u, &m)| (col[u], m)).collect();
            nb.sort_unstable();
            format!("{}|{nb:?}", col[v])
        };
        let nr: Vec<usize> = (0..r.len()).map(|v| id_of(sig(r, &rc, v), &mut next)).collect();
        let nc: Vec<usize> = (0..c.len()).map(|v| id_of(sig(c, &cc, v), &mut next)).collect();
        let n = distinct(&nr, &nc);
        rc = nr;
        cc = nc;
        if n == count {
            break;
        }
        count = n;
    }
    (rc, cc)
}

/// Reference index -> current index. Cabled devices are matched by an exact
/// isomorphism when there is one, else greedily; uncabled ones by kind.
fn match_devices(r: &Graph, c: &Graph, score: &dyn Fn(usize, usize) -> i64) -> Vec<(usize, usize)> {
    let r_cabled: Vec<usize> = (0..r.len()).filter(|&v| r.degree(v) > 0).collect();
    let c_cabled: Vec<usize> = (0..c.len()).filter(|&v| c.degree(v) > 0).collect();
    let (rc, cc) = refine(r, c);

    let mut pairs = if r_cabled.len() == c_cabled.len() {
        isomorphism(r, c, &r_cabled, &c_cabled, &rc, &cc, score)
    } else {
        None
    }
    .unwrap_or_else(|| {
        greedy(&r_cabled, &c_cabled, |a, b| {
            if r.kinds[a] != c.kinds[b] {
                return None;
            }
            let shape = if rc[a] == cc[b] { 500 } else { 0 };
            Some(score(a, b) + shape - 50 * r.degree(a).abs_diff(c.degree(b)) as i64)
        })
    });

    let used_r: HashSet<usize> = pairs.iter().map(|p| p.0).collect();
    let used_c: HashSet<usize> = pairs.iter().map(|p| p.1).collect();
    let r_rest: Vec<usize> = (0..r.len()).filter(|v| !used_r.contains(v)).collect();
    let c_rest: Vec<usize> = (0..c.len()).filter(|v| !used_c.contains(v)).collect();
    pairs.extend(greedy(&r_rest, &c_rest, |a, b| (r.kinds[a] == c.kinds[b]).then(|| score(a, b))));
    pairs
}

/// Highest scoring pairs first, each device used once.
fn greedy(rs: &[usize], cs: &[usize], score: impl Fn(usize, usize) -> Option<i64>) -> Vec<(usize, usize)> {
    let mut all: Vec<(i64, usize, usize)> =
        rs.iter().flat_map(|&a| cs.iter().filter_map(move |&b| Some((a, b)))).filter_map(|(a, b)| Some((score(a, b)?, a, b))).collect();
    all.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)).then(x.2.cmp(&y.2)));
    let (mut ur, mut uc) = (HashSet::new(), HashSet::new());
    let mut out = Vec::new();
    for (_, a, b) in all {
        if !ur.contains(&a) && !uc.contains(&b) {
            ur.insert(a);
            uc.insert(b);
            out.push((a, b));
        }
    }
    out
}

/// Search effort limits; lab topologies are far below them.
const MAX_STEPS: usize = 200_000;
const MAX_SOLUTIONS: usize = 256;

fn isomorphism(
    r: &Graph,
    c: &Graph,
    rs: &[usize],
    cs: &[usize],
    rc: &[usize],
    cc: &[usize],
    score: &dyn Fn(usize, usize) -> i64,
) -> Option<Vec<(usize, usize)>> {
    // Visit each device next to ones already placed, so cables prune early.
    let mut order: Vec<usize> = Vec::new();
    let mut left: Vec<usize> = rs.to_vec();
    while !left.is_empty() {
        let pick = left
            .iter()
            .copied()
            .max_by_key(|&v| (order.iter().filter(|&&u| r.cables(u, v) > 0).count(), r.degree(v), usize::MAX - v))?;
        left.retain(|&v| v != pick);
        order.push(pick);
    }
    // Candidates with the same colour, most likely first.
    let candidates: Vec<Vec<usize>> = order
        .iter()
        .map(|&a| {
            let mut list: Vec<usize> = cs.iter().copied().filter(|&b| cc[b] == rc[a]).collect();
            list.sort_by_key(|&b| std::cmp::Reverse(score(a, b)));
            list
        })
        .collect();

    struct Search<'a> {
        r: &'a Graph,
        c: &'a Graph,
        order: &'a [usize],
        candidates: &'a [Vec<usize>],
        score: &'a dyn Fn(usize, usize) -> i64,
        chosen: Vec<usize>,
        used: HashSet<usize>,
        best: Option<(i64, Vec<usize>)>,
        steps: usize,
        solutions: usize,
    }
    impl Search<'_> {
        fn run(&mut self, i: usize) {
            if self.steps >= MAX_STEPS || self.solutions >= MAX_SOLUTIONS {
                return;
            }
            self.steps += 1;
            if i == self.order.len() {
                self.solutions += 1;
                let total: i64 = self.order.iter().zip(&self.chosen).map(|(&a, &b)| (self.score)(a, b)).sum();
                if self.best.as_ref().is_none_or(|(s, _)| total > *s) {
                    self.best = Some((total, self.chosen.clone()));
                }
                return;
            }
            let a = self.order[i];
            for &b in &self.candidates[i] {
                if self.used.contains(&b) {
                    continue;
                }
                let fits = (0..i).all(|j| self.r.cables(a, self.order[j]) == self.c.cables(b, self.chosen[j]));
                if !fits {
                    continue;
                }
                self.used.insert(b);
                self.chosen.push(b);
                self.run(i + 1);
                self.chosen.pop();
                self.used.remove(&b);
            }
        }
    }
    let mut s = Search {
        r,
        c,
        order: &order,
        candidates: &candidates,
        score,
        chosen: Vec::new(),
        used: HashSet::new(),
        best: None,
        steps: 0,
        solutions: 0,
    };
    s.run(0);
    let (_, chosen) = s.best?;
    Some(order.into_iter().zip(chosen).collect())
}

/// Cables between matched devices that differ in number.
fn cable_issues(
    reference: &Topology,
    current: &Topology,
    r: &Graph,
    c: &Graph,
    mapped: &HashMap<usize, usize>,
    issues: &mut Vec<String>,
) {
    let mut pairs: Vec<(usize, usize)> = mapped.keys().flat_map(|&a| mapped.keys().map(move |&b| (a, b))).filter(|(a, b)| a < b).collect();
    pairs.sort_unstable();
    for (a, b) in pairs {
        let want = r.cables(a, b);
        let have = c.cables(mapped[&a], mapped[&b]);
        if want == have {
            continue;
        }
        let name = |g: &Graph, t: &Topology, v: usize| t.devices[&g.ids[v]].name.clone();
        issues.push(format!(
            "'{}'–'{}' 사이 케이블: 정답 {}개, 현재 {}개 (현재 장비 '{}'–'{}')",
            name(r, reference, a),
            name(r, reference, b),
            want,
            have,
            name(c, current, mapped[&a]),
            name(c, current, mapped[&b]),
        ));
    }
}

// ----- port mapping ------------------------------------------------------------

/// Per matched reference device: reference port index -> current port index.
fn map_ports(
    reference: &Topology,
    current: &Topology,
    r: &Graph,
    c: &Graph,
    mapped: &HashMap<usize, usize>,
) -> HashMap<usize, BTreeMap<usize, usize>> {
    let r_index: HashMap<DeviceId, usize> = r.ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let c_index: HashMap<DeviceId, usize> = c.ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let data = |t: &Topology| -> Vec<(crate::Endpoint, crate::Endpoint)> {
        t.links.values().filter(|l| l.a.iface != CONSOLE_PORT && l.b.iface != CONSOLE_PORT).map(|l| (l.a, l.b)).collect()
    };

    // Reference cables by (device, device), oriented from the lower index.
    let mut r_groups: BTreeMap<(usize, usize), Vec<(usize, usize)>> = BTreeMap::new();
    for (x, y) in data(reference) {
        let (a, b) = (r_index[&x.device], r_index[&y.device]);
        if a == b {
            continue;
        }
        let (k, ports) = if a < b { ((a, b), (x.iface, y.iface)) } else { ((b, a), (y.iface, x.iface)) };
        r_groups.entry(k).or_default().push(ports);
    }
    // Current cables keyed by the same current devices.
    let mut c_groups: HashMap<(usize, usize), Vec<(usize, usize)>> = HashMap::new();
    for (x, y) in data(current) {
        let (a, b) = (c_index[&x.device], c_index[&y.device]);
        c_groups.entry((a, b)).or_default().push((x.iface, y.iface));
        c_groups.entry((b, a)).or_default().push((y.iface, x.iface));
    }

    let mut maps: HashMap<usize, BTreeMap<usize, usize>> = mapped.keys().map(|&a| (a, BTreeMap::new())).collect();
    for ((a, b), mut ports) in r_groups {
        let (Some(&ca), Some(&cb)) = (mapped.get(&a), mapped.get(&b)) else { continue };
        let Some(cur) = c_groups.get(&(ca, cb)) else { continue };
        let mut cur = cur.clone();
        // Parallel cables pair up in port order on both sides.
        ports.sort_unstable();
        cur.sort_unstable();
        for (rp, cp) in ports.iter().zip(&cur) {
            maps.get_mut(&a).unwrap().insert(rp.0, cp.0);
            maps.get_mut(&b).unwrap().insert(rp.1, cp.1);
        }
    }

    // Ports without a cable keep their name when that port is free.
    for (&a, map) in maps.iter_mut() {
        let r_ports = reference.devices[&r.ids[a]].node.ports();
        let c_ports = current.devices[&c.ids[mapped[&a]]].node.ports();
        let mut taken: HashSet<usize> = map.values().copied().collect();
        let rest: Vec<usize> = (0..r_ports.len()).filter(|p| !map.contains_key(p)).collect();
        let mut later = Vec::new();
        for p in rest {
            if p < c_ports.len() && !taken.contains(&p) && c_ports[p].name == r_ports[p].name {
                taken.insert(p);
                map.insert(p, p);
            } else {
                later.push(p);
            }
        }
        // Whatever is left (ports given away to cables) pairs up in order.
        for p in later {
            let same_speed = |q: &usize| c_ports[*q].is_gigabit() == r_ports[p].is_gigabit();
            if let Some(q) = (0..c_ports.len()).filter(|q| !taken.contains(q)).find(same_speed) {
                taken.insert(q);
                map.insert(p, q);
            }
        }
    }
    maps
}

/// Reference port name -> current port name, for names that change.
fn port_name_map(r: &Node, c: &Node, ports: &BTreeMap<usize, usize>) -> HashMap<String, String> {
    let (rp, cp) = (r.ports(), c.ports());
    ports
        .iter()
        .filter_map(|(&a, &b)| Some((rp.get(a)?.name.clone(), cp.get(b)?.name.clone())))
        .filter(|(a, b)| a != b)
        .collect()
}

// ----- settings ----------------------------------------------------------------

/// (scope, line). Scope "" is the global configuration; otherwise the
/// block the line is in ("interface FastEthernet0/1", "vlan 5", ...).
type Setting = (String, String);

/// A device's settings, its interface names rewritten through `rename`.
fn settings(node: &Node, rename: &HashMap<String, String>, opts: &GradeOptions) -> BTreeSet<Setting> {
    match node {
        Node::Pc(pc) => pc_settings(pc),
        _ => {
            let text = node.running_config().unwrap_or_default();
            let physical: HashSet<String> = node.ports().iter().map(|p| rename_token(&p.name, rename)).collect();
            config_settings(&text, rename, &physical, opts)
        }
    }
}

/// All setting lines without their scope, to tell similar devices apart.
fn loose_lines(node: &Node, opts: &GradeOptions) -> BTreeSet<String> {
    settings(node, &HashMap::new(), opts)
        .into_iter()
        .filter(|(scope, _)| !scope.starts_with("interface "))
        .map(|(_, line)| line)
        .collect()
}

fn factory_settings(kind: DeviceKind, opts: &GradeOptions) -> BTreeSet<Setting> {
    let mut t = Topology::new("factory");
    let id = t.add_device(kind, 0.0, 0.0);
    settings(&t.devices[&id].node, &HashMap::new(), opts)
}

/// Splits `show running-config` into settings.
fn config_settings(text: &str, rename: &HashMap<String, String>, physical: &HashSet<String>, opts: &GradeOptions) -> BTreeSet<Setting> {
    let mut out = BTreeSet::new();
    let mut block: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if line.starts_with(' ') {
            if trimmed != "!" {
                out.insert((block.clone().unwrap_or_default(), rename_line(trimmed, rename)));
            }
            continue;
        }
        block = None;
        let noise = trimmed == "!"
            || trimmed == "end"
            || trimmed.starts_with("Building configuration")
            || trimmed.starts_with("Current configuration")
            || trimmed.starts_with("version ")
            || (trimmed.starts_with("hostname ") && !opts.compare_hostname);
        if noise {
            continue;
        }
        let head = rename_line(trimmed, rename);
        // Ports always exist; other interfaces (Port-channel, Vlan, tunnels,
        // subinterfaces) are settings themselves.
        let is_port = head.strip_prefix("interface ").is_some_and(|n| physical.contains(n));
        if !is_port {
            out.insert((String::new(), head.clone()));
        }
        block = Some(head);
    }
    out
}

fn rename_line(line: &str, rename: &HashMap<String, String>) -> String {
    if rename.is_empty() {
        return line.to_string();
    }
    line.split(' ').map(|t| rename_token(t, rename)).collect::<Vec<_>>().join(" ")
}

/// `FastEthernet0/1` and subinterfaces like `GigabitEthernet0/0.10`.
fn rename_token(token: &str, rename: &HashMap<String, String>) -> String {
    if let Some(n) = rename.get(token) {
        return n.clone();
    }
    if let Some((base, sub)) = token.split_once('.') {
        if let Some(n) = rename.get(base) {
            return format!("{n}.{sub}");
        }
    }
    token.to_string()
}

/// A PC or server: IP settings and the services it offers.
fn pc_settings(pc: &Pc) -> BTreeSet<Setting> {
    let mut out = BTreeSet::new();
    let mut global = |line: String| out.insert((String::new(), line));
    if pc.dhcp {
        global("ip address dhcp".into());
    } else {
        if let Some(a) = pc.addr() {
            global(format!("ip address {} {}", a.ip, a.mask));
        }
        if let Some(gw) = pc.gateway {
            global(format!("default-gateway {gw}"));
        }
    }
    if let Some(dns) = pc.dns_server {
        global(format!("dns-server {dns}"));
    }
    if let Some(services) = &pc.services {
        if let Ok(Value::Object(map)) = serde_json::to_value(services) {
            for (name, value) in map {
                flatten(&format!("services {name}"), "", &value, &mut out);
            }
        }
    }
    out
}

/// Received or learned data, not configuration.
const RUNTIME_KEYS: &[&str] = &["entries", "leases", "bindings", "log", "messages"];

fn flatten(scope: &str, path: &str, value: &Value, out: &mut BTreeSet<Setting>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if RUNTIME_KEYS.contains(&k.as_str()) {
                    continue;
                }
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                flatten(scope, &p, v, out);
            }
        }
        Value::Array(list) => {
            for v in list {
                out.insert((scope.to_string(), format!("{path}: {v}")));
            }
        }
        v => {
            out.insert((scope.to_string(), format!("{path} = {v}")));
        }
    }
}

// ----- comparing ---------------------------------------------------------------

fn compare(
    expected: &BTreeSet<Setting>,
    actual: &BTreeSet<Setting>,
    defaults: &BTreeSet<Setting>,
    label: impl Fn(&str) -> String,
) -> Vec<GradeItem> {
    // (scope, expected, actual, ok)
    let mut rows: Vec<(String, Option<String>, Option<String>, bool)> = Vec::new();
    for s in expected.intersection(actual).filter(|s| !defaults.contains(*s)) {
        rows.push((s.0.clone(), Some(s.1.clone()), Some(s.1.clone()), true));
    }
    let mut extra: Vec<&Setting> = actual.difference(expected).collect();
    for s in expected.difference(actual) {
        // A wrong value: same words except the last ("native vlan 77" / "native vlan 99").
        let other = prefix(&s.1).and_then(|p| extra.iter().position(|e| e.0 == s.0 && prefix(&e.1) == Some(p)));
        let actual = other.map(|i| extra.remove(i).1.clone());
        rows.push((s.0.clone(), Some(s.1.clone()), actual, false));
    }
    for e in extra {
        rows.push((e.0.clone(), None, Some(e.1.clone()), false));
    }
    rows.sort_by(|x, y| {
        let line = |r: &(String, Option<String>, Option<String>, bool)| natural(r.1.as_ref().or(r.2.as_ref()).map_or("", |s| s));
        natural(&x.0).cmp(&natural(&y.0)).then_with(|| line(x).cmp(&line(y)))
    });
    rows.into_iter().map(|(scope, expected, actual, ok)| GradeItem { scope: label(&scope), expected, actual, ok }).collect()
}

fn prefix(line: &str) -> Option<&str> {
    line.rsplit_once(' ').map(|(p, _)| p).filter(|p| !p.is_empty())
}

/// Sort key that puts "Fa0/2" before "Fa0/10".
fn natural(s: &str) -> String {
    let mut out = String::new();
    let mut digits = String::new();
    for ch in s.chars().chain(std::iter::once('\0')) {
        if ch.is_ascii_digit() {
            digits.push(ch);
            continue;
        }
        if !digits.is_empty() {
            out.push_str(&format!("{digits:0>10}"));
            digits.clear();
        }
        if ch != '\0' {
            out.push(ch);
        }
    }
    out
}

/// "Fa0/1 → SW-2 Fa0/1 (정답: Fa0/2)" for ports, "전역" for the global part.
fn scope_label(current: &Topology, dev: DeviceId, r_node: &Node, rename: &HashMap<String, String>, scope: &str) -> String {
    if scope.is_empty() {
        return "전역".into();
    }
    let Some(name) = scope.strip_prefix("interface ") else { return scope.to_string() };
    let short = |n: &str| n.replace("GigabitEthernet", "Gi").replace("FastEthernet", "Fa");
    let mut label = short(name);
    let node = &current.devices[&dev].node;
    if let Some(port) = node.ports().iter().position(|p| p.name == name) {
        let peer = current.links.values().find_map(|l| {
            if l.a.device == dev && l.a.iface == port {
                Some(l.b)
            } else if l.b.device == dev && l.b.iface == port {
                Some(l.a)
            } else {
                None
            }
        });
        if let Some(end) = peer.filter(|e| e.iface != CONSOLE_PORT) {
            if let Some(d) = current.devices.get(&end.device) {
                let pname = d.node.ports().get(end.iface).map(|p| short(&p.name)).unwrap_or_default();
                label.push_str(&format!(" → {} {pname}", d.name));
            }
        }
    }
    let original = rename.iter().find(|(_, cur)| cur.as_str() == name).map(|(r, _)| r.clone());
    if let Some(original) = original.filter(|o| r_node.ports().iter().any(|p| &p.name == o)) {
        label.push_str(&format!(" (정답 파일: {})", short(&original)));
    }
    label
}

#[cfg(test)]
mod tests {
    use super::*;

    const CCNA1: &str = include_str!("../tests/fixtures/ccna1.json");
    const LAB: &str = include_str!("../tests/fixtures/ccna-trunk-lacp-lab.json");

    fn load(v: &Value) -> Topology {
        parse_reference(v).expect("valid topology")
    }

    fn json(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn failures(report: &GradeReport) -> Vec<String> {
        report
            .devices
            .iter()
            .flat_map(|d| d.items.iter().filter(|i| !i.ok).map(move |i| format!("{} {} {:?} {:?}", d.current, i.scope, i.expected, i.actual)))
            .collect()
    }

    /// Renumbers devices and links, renames canvas labels, sets hostnames,
    /// moves devices and lists them in another order.
    fn scramble(v: &Value) -> Value {
        let mut v = v.clone();
        let devices = v["devices"].as_object().unwrap().clone();
        let mut ids: Vec<String> = devices.keys().cloned().collect();
        ids.reverse();
        let new_id: HashMap<u64, u64> = ids.iter().enumerate().map(|(i, k)| (k.parse().unwrap(), 200 - i as u64 * 7)).collect();
        let mut out = serde_json::Map::new();
        for (i, k) in ids.iter().enumerate() {
            let mut d = devices[k].clone();
            let id = new_id[&k.parse::<u64>().unwrap()];
            d["id"] = id.into();
            d["name"] = format!("Node{i}").into();
            d["x"] = (1000.0 - i as f64 * 90.0).into();
            d["y"] = (i as f64 * 40.0).into();
            for kind in ["router", "switch"] {
                if d.get(kind).is_some() {
                    d[kind]["hostname"] = format!("H{i}").into();
                }
            }
            out.insert(id.to_string(), d);
        }
        v["devices"] = Value::Object(out);
        let links = v["links"].as_object().unwrap().clone();
        let mut new_links = serde_json::Map::new();
        for (n, (_, l)) in links.iter().rev().enumerate() {
            let mut l = l.clone();
            let id = 500 + n as u64;
            l["id"] = id.into();
            for end in ["a", "b"] {
                let old = l[end]["device"].as_u64().unwrap();
                l[end]["device"] = new_id[&old].into();
            }
            new_links.insert(id.to_string(), l);
        }
        v["links"] = Value::Object(new_links);
        v["next_device_id"] = 300.into();
        v["next_link_id"] = 600.into();
        v
    }

    #[test]
    fn same_topology_passes() {
        let t = load(&json(CCNA1));
        let report = grade(&t, &load(&json(CCNA1)), &GradeOptions::default());
        assert!(report.passed, "{:?} {:?}", report.topology_issues, failures(&report));
        assert_eq!(report.matched.len(), 5);
        assert!(report.total > 0);
        assert_eq!(report.correct, report.total);
    }

    #[test]
    fn renumbered_renamed_and_moved_devices_still_pass() {
        let reference = load(&json(CCNA1));
        let current = load(&scramble(&json(CCNA1)));
        let report = grade(&reference, &current, &GradeOptions::default());
        assert!(report.passed, "{:?} {:?}", report.topology_issues, failures(&report));
        // Matched by structure: the router is Router0, the switch bundled
        // with SW-4 is SW-3, and so on, whatever they are called now.
        let names: HashMap<&str, &str> = report.matched.iter().map(|m| (m.reference.as_str(), m.current.as_str())).collect();
        let scrambled = scramble(&json(CCNA1));
        let label_of = |orig: &str| {
            let original = json(CCNA1);
            let (k, _) = original["devices"].as_object().unwrap().iter().find(|(_, d)| d["name"] == orig).unwrap();
            let id: u64 = k.parse().unwrap();
            let pos = original["devices"].as_object().unwrap().keys().rev().position(|x| x.parse::<u64>().unwrap() == id).unwrap();
            let new = scrambled["devices"].as_object().unwrap().values().find(|d| d["name"] == format!("Node{pos}")).unwrap();
            new["name"].as_str().unwrap().to_string()
        };
        for orig in ["Router0", "SW-1", "SW-2", "SW-3", "SW-4"] {
            assert_eq!(names[orig], label_of(orig), "{orig}");
        }
        // Hostnames differ but are not graded by default...
        assert!(report.devices.iter().flat_map(|d| &d.items).all(|i| !i.expected.as_deref().unwrap_or("").starts_with("hostname")));
        // ...unless asked for.
        let strict = grade(&reference, &current, &GradeOptions { compare_hostname: true });
        assert!(!strict.passed);
    }

    #[test]
    fn one_wrong_native_vlan_fails_exactly_that_item() {
        let reference = load(&json(CCNA1));
        let mut v = scramble(&json(CCNA1));
        let dev = v["devices"].as_object_mut().unwrap().values_mut().find(|d| d["switch"]["switchports"][0]["native_vlan"] == 77).unwrap();
        dev["switch"]["switchports"][0]["native_vlan"] = 99.into();
        let report = grade(&reference, &load(&v), &GradeOptions::default());
        assert!(!report.passed);
        let failed = failures(&report);
        assert_eq!(failed.len(), 1, "{failed:?}");
        let item = report.devices.iter().flat_map(|d| &d.items).find(|i| !i.ok).unwrap();
        assert_eq!(item.expected.as_deref(), Some("switchport trunk native vlan 77"));
        assert_eq!(item.actual.as_deref(), Some("switchport trunk native vlan 99"));
        assert!(item.scope.starts_with("Fa0/1 → "), "{}", item.scope);
    }

    #[test]
    fn lab_with_other_ports_is_matched_by_structure() {
        let reference = load(&json(CCNA1));
        let lab = load(&json(LAB));
        let report = grade(&reference, &lab, &GradeOptions::default());
        assert!(!report.passed);
        let names: HashMap<&str, &str> = report.matched.iter().map(|m| (m.reference.as_str(), m.current.as_str())).collect();
        assert_eq!(names["Router0"], "R1");
        for sw in ["SW-1", "SW-2", "SW-3", "SW-4"] {
            assert_eq!(names[sw], sw);
        }
        assert_eq!(report.topology_issues.len(), 1, "{:?}", report.topology_issues);
        assert!(report.topology_issues[0].contains("Firewall0"));
        // The LACP bundle sits on Fa0/1-2 in the lab but Fa0/3-4 in CCNA1:
        // the expected channel-group lines move to the lab's cabled ports.
        let sw3 = report.devices.iter().find(|d| d.current == "SW-3").unwrap();
        let channel: Vec<&GradeItem> = sw3.items.iter().filter(|i| i.expected.as_deref() == Some("channel-group 34 mode active")).collect();
        assert_eq!(channel.len(), 2);
        assert!(channel.iter().all(|i| i.scope.starts_with("Fa0/1") || i.scope.starts_with("Fa0/2")), "{:?}", channel);
        assert!(channel.iter().all(|i| !i.ok));
    }

    #[test]
    fn empty_topology_reports_every_device_missing() {
        let reference = load(&json(CCNA1));
        let report = grade(&reference, &Topology::new("empty"), &GradeOptions::default());
        assert!(!report.passed);
        assert_eq!(report.topology_issues.len(), 5);
        assert!(report.devices.is_empty());
    }

    #[test]
    fn answer_key_drops_nested_keys_and_rejects_garbage() {
        let mut v = json(CCNA1);
        v["answer_key"] = serde_json::json!({ "reference": {}, "explanation": "x" });
        let key = AnswerKey::new(v, "해설".into(), 1).unwrap();
        assert!(key.reference.get("answer_key").is_none());
        assert!(AnswerKey::new(json("[1,2]"), String::new(), 0).is_err());
        assert!(AnswerKey::new(json(r#"{"name": 3}"#), String::new(), 0).is_err());
    }
}
