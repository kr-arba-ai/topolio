// WebSocket message types. Mirrors crates/server/src/protocol.rs and
// crates/sim/src/view.rs; keep both sides in sync.

export type DeviceId = number;
export type LinkId = number;
export type DeviceKind = 'router' | 'l3_switch' | 'switch' | 'pc' | 'server';
export type CableType = 'straight' | 'crossover';
export type CableChoice = 'auto' | CableType;
/** Protocol family of a packet. New kinds appear automatically in the filter. */
export type PacketKind = 'ARP' | 'ICMP' | 'DHCP' | 'STP' | (string & {});

export interface InterfaceView {
  index: number;
  name: string;
  short_name: string;
  mac: string;
  ip: string | null;
  mask: string | null;
  prefix: number | null;
  description: string | null;
  admin_up: boolean;
  oper_up: boolean;
  /** Blocked by spanning tree (switch ports). */
  blocking: boolean;
  link: LinkId | null;
  /** Router subinterfaces: index of the physical port. */
  parent: number | null;
  /** Router tunnel interfaces: "GRE 203.0.113.1 → 198.51.100.1". */
  tunnel: string | null;
  /** Router subinterfaces: VLAN of `encapsulation dot1Q`. */
  vlan: number | null;
  /** Switch ports: "access 10" or "trunk". */
  switchport: string | null;
  /** Port security shut the port down (err-disabled). */
  err_disabled: boolean;
  /** Switch ports with port security: a one-line summary. */
  port_security: string | null;
}

export interface SviView {
  name: string;
  vlan: number;
  ip: string | null;
  prefix: number | null;
  admin_up: boolean;
  oper_up: boolean;
  /** HSRP groups, one line each. */
  hsrp: string[];
}

export interface DeviceView {
  id: DeviceId;
  kind: DeviceKind;
  model: string;
  name: string;
  hostname: string;
  x: number;
  y: number;
  /** Tile size in px. */
  size: number;
  interfaces: InterfaceView[];
  /** PCs only. */
  gateway: string | null;
  /** PCs only: address comes from DHCP. */
  dhcp: boolean;
  /** PCs using DHCP. */
  dhcp_status: 'requesting' | 'bound' | 'failed' | 'released' | null;
  /** Layer 3 switches: SVIs (`interface vlan N`). */
  svis: SviView[];
  /** PCs and servers: DNS server used for names. */
  dns_server: string | null;
  /** Servers: the Services tab. */
  services: Services | null;
}

// ----- server services (crates/sim/src/services.rs) -----

export interface DnsRecord {
  name: string;
  address: string;
}

export interface DhcpPool {
  name: string;
  default_gateway: string | null;
  dns_server: string | null;
  start_ip: string | null;
  mask: string | null;
  max_users: number;
}

export interface DhcpLease {
  ip: string;
  mac: string;
  pool: string;
}

export interface WebPage {
  name: string;
  content: string;
}

export interface Services {
  dns: { enabled: boolean; records: DnsRecord[] };
  dhcp: { enabled: boolean; pools: DhcpPool[]; leases: DhcpLease[] };
  http: { enabled: boolean; pages: WebPage[] };
  /** Server clock = host clock + offset_ms. */
  ntp: { enabled: boolean; offset_ms: number };
}

/** What a web browser shows: a page or an error. */
export interface BrowserPage {
  url: string;
  status: number | null;
  body: string | null;
  error: string | null;
}

export interface LinkEndView {
  device: DeviceId;
  iface: number;
  name: string;
  short_name: string;
  up: boolean;
  blocking: boolean;
  /** Shut down by port security (err-disabled). */
  err_disabled: boolean;
}

export interface LinkView {
  id: LinkId;
  cable: CableType;
  up: boolean;
  a: LinkEndView;
  b: LinkEndView;
}

export type NoteId = number;

/** A text note on the canvas; `x`, `y` is its top-left corner. */
export interface NoteView {
  id: NoteId;
  x: number;
  y: number;
  w: number;
  h: number;
  text: string;
  /** One of NOTE_COLORS (lib/notes.ts). */
  color: string;
}

export interface TopologyView {
  name: string;
  devices: DeviceView[];
  links: LinkView[];
  notes: NoteView[];
}

export interface PacketLayer {
  name: string;
  fields: [string, string][];
}

export interface PacketEvent {
  id: number;
  time_ms: number;
  kind: PacketKind;
  link: LinkId;
  from_device: DeviceId;
  from_iface: string;
  to_device: DeviceId;
  to_iface: string;
  duration_ms: number;
  summary: string;
  layers: PacketLayer[];
}

export interface User {
  id: string;
  display_name: string;
}

export interface Endpoint {
  device: DeviceId;
  iface: number;
}

export type ServerMsg =
  | { type: 'hello'; user: User; workspace: string; workspace_name: string; topology: string; link_delay_ms: number }
  | { type: 'snapshot'; topology: TopologyView; can_undo: boolean; can_redo: boolean }
  | { type: 'console'; device: DeviceId; text: string }
  | { type: 'console_clear'; device: DeviceId }
  | { type: 'console_state'; device: DeviceId; prompt: string; busy: boolean }
  | { type: 'console_snapshot'; device: DeviceId; text: string; prompt: string; busy: boolean; history: string[] }
  | { type: 'completion'; device: DeviceId; line: string }
  | ({ type: 'packet' } & PacketEvent)
  | { type: 'browser'; device: DeviceId; page: BrowserPage }
  | { type: 'saved' }
  | { type: 'error'; message: string };

export type ClientMsg =
  | { type: 'add_device'; kind: DeviceKind; x: number; y: number }
  | { type: 'move_device'; id: DeviceId; x: number; y: number }
  /** A multi-selection (devices and text notes) dragged together: one undo step. */
  | { type: 'move_devices'; moves: { id: DeviceId; x: number; y: number }[]; notes?: { id: NoteId; x: number; y: number }[] }
  | { type: 'resize_device'; id: DeviceId; size: number }
  | { type: 'rename_device'; id: DeviceId; name: string }
  | { type: 'delete_device'; id: DeviceId }
  | { type: 'add_note'; x: number; y: number; w: number; h: number; text: string }
  | { type: 'note_text'; id: NoteId; text: string }
  | { type: 'note_frame'; id: NoteId; x: number; y: number; w: number; h: number }
  | { type: 'note_color'; id: NoteId; color: string }
  | { type: 'delete_note'; id: NoteId }
  /** Packet capture on or off for this tab; off means no packet events. */
  | { type: 'capture'; on: boolean }
  /** A multi-selection (devices and text notes) deleted together: one undo step. */
  | { type: 'delete_devices'; ids: DeviceId[]; notes?: NoteId[] }
  | { type: 'connect'; a: Endpoint; b: Endpoint; cable: CableChoice }
  | { type: 'delete_link'; id: LinkId }
  | { type: 'console_open'; device: DeviceId }
  | { type: 'console_input'; device: DeviceId; line: string }
  | { type: 'console_complete'; device: DeviceId; line: string }
  | { type: 'console_break'; device: DeviceId }
  | { type: 'set_pc_ip'; device: DeviceId; ip: string; mask: string; gateway: string; dns: string }
  | { type: 'set_services'; device: DeviceId; services: Services }
  | { type: 'browse'; device: DeviceId; url: string }
  | { type: 'use_pc_dhcp'; device: DeviceId }
  | { type: 'undo' }
  | { type: 'redo' }
  | { type: 'save' };
