import { create } from 'zustand';
import { readStored } from '../lib/storage';
import type { ConnectionStatus } from '../api/connection';
import { useSettings } from './settings';
import { isHost } from '../lib/devices';
import type {
  BrowserPage,
  CableChoice,
  ClientMsg,
  DeviceId,
  DeviceKind,
  Endpoint,
  LinkId,
  NoteId,
  PacketEvent,
  ServerMsg,
  SnmpRequest,
  SnmpResult,
  TopologyView,
  User,
} from '../api/protocol';

/** What a click on the canvas does. */
export type Tool =
  | { kind: 'select' }
  | { kind: 'delete' }
  | { kind: 'place'; device: DeviceKind }
  /** Click the canvas to add a text note. */
  | { kind: 'note' }
  | { kind: 'cable'; cable: CableChoice; from?: Endpoint };

export type Selection =
  | { kind: 'device'; id: DeviceId }
  /** Several devices and/or text notes, picked with a Ctrl+drag box or Ctrl+click. */
  | { kind: 'devices'; ids: DeviceId[]; notes: NoteId[] }
  | { kind: 'link'; id: LinkId }
  | { kind: 'note'; id: NoteId }
  | null;

/** The devices in a selection (empty for a cable). */
export function selectedDevices(selection: Selection): DeviceId[] {
  if (selection?.kind === 'device') return [selection.id];
  if (selection?.kind === 'devices') return selection.ids;
  return [];
}

/** The text notes in a selection. */
export function selectedNotes(selection: Selection): NoteId[] {
  if (selection?.kind === 'note') return [selection.id];
  if (selection?.kind === 'devices') return selection.notes;
  return [];
}

/** The selection for devices and notes: none, a single one, or a group. */
export function groupSelection(ids: DeviceId[], notes: NoteId[] = []): Selection {
  if (ids.length + notes.length === 0) return null;
  if (ids.length === 1 && notes.length === 0) return { kind: 'device', id: ids[0] };
  if (ids.length === 0 && notes.length === 1) return { kind: 'note', id: notes[0] };
  return { kind: 'devices', ids, notes };
}

export type ItemMove = { id: number; x: number; y: number };

export interface ConsoleData {
  text: string;
  prompt: string;
  busy: boolean;
  /** The prompt asks for a password: typed characters are not shown. */
  hidden: boolean;
  /** Commands typed on this device, oldest first. Saved on the server. */
  history: string[];
  /** Text to put back in the input after `?` or Tab; `nonce` makes repeats re-trigger. */
  refill?: { line: string; nonce: number };
}

/** A PC's web browser: the page shown and whether a load is running. */
export interface BrowserState {
  url: string;
  loading: boolean;
  page: BrowserPage | null;
  /** Pages visited, for the back button. */
  back: string[];
}

export interface ConsoleWindow {
  device: DeviceId;
  x: number;
  y: number;
  z: number;
  /** `cli` is the IOS command line or the PC command prompt. */
  tab: 'cli' | 'interfaces' | 'ipconfig' | 'services' | 'browser' | 'terminal' | 'mib';
}

/** A PC's MIB browser: the last answer and whether a request runs. */
export interface MibState {
  loading: boolean;
  result: SnmpResult | null;
}

/** Events kept in the list; older ones are dropped. */
const MAX_EVENTS = 5000;
/**
 * Packets arriving within this many ms are added to the list together, so
 * a busy network re-renders the list a few times a second, not per packet.
 */
const EVENT_BATCH_MS = 100;
let pendingEvents: PacketEvent[] = [];
let flushTimer: ReturnType<typeof setTimeout> | null = null;
const CONSOLE_TEXT_LIMIT = 200_000;
/** Filter buttons always shown, whether or not such packets were seen yet. */
export const KNOWN_PACKET_KINDS = ['ARP', 'ICMP', 'DHCP', 'STP', 'LACP', 'HSRP', 'DNS', 'TCP', 'HTTP', 'NTP', 'OSPF', 'RIP', 'GRE', 'ESP', 'ISAKMP', 'TELNET', 'SSH', 'SNMP', 'SYSLOG', 'FIREWALL', 'DROP'];

const savedPref = <T,>(key: string, fallback: T): T => {
  try {
    const raw = readStored(key);
    return raw === null ? fallback : (JSON.parse(raw) as T);
  } catch {
    return fallback;
  }
};
const savePref = (key: string, value: unknown) => {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* preferences are best effort */
  }
};

interface EditorState {
  status: ConnectionStatus;
  saveState: 'saved' | 'unsaved';
  user: User | null;
  workspace: string;
  workspaceName: string;
  topologyId: string;
  topology: TopologyView | null;
  /** Canvas edits the server can undo / redo (Ctrl+Z / Ctrl+Y). */
  canUndo: boolean;
  canRedo: boolean;

  tool: Tool;
  selection: Selection;
  /** Set when a note is placed: the next note with a higher id opens for typing. */
  editNoteAfter: NoteId | null;
  /** F2 on a selected text note: NoteLayer opens it for typing and clears this. */
  editNoteRequest: NoteId | null;

  events: PacketEvent[];
  /** Packet kinds hidden from the list and the animation. */
  hiddenKinds: string[];
  selectedEventId: number | null;

  consoles: Record<DeviceId, ConsoleData>;
  browsers: Record<DeviceId, BrowserState>;
  mib: Record<DeviceId, MibState>;
  windows: ConsoleWindow[];
  toast: string | null;

  /** Set by the page that owns the connection. */
  send: (msg: ClientMsg) => void;

  receive: (msg: ServerMsg) => void;
  setStatus: (s: ConnectionStatus) => void;
  edit: (msg: ClientMsg) => void;
  /** Moves a device locally right away, then tells the server. */
  resizeDevice: (id: DeviceId, size: number) => void;
  /** Renames a device's canvas label locally right away, then tells the server. */
  renameDevice: (id: DeviceId, name: string) => void;
  /** Moves devices and text notes; several at once are one undo step. */
  moveDevices: (moves: ItemMove[], noteMoves?: ItemMove[]) => void;
  /** Deletes devices and text notes; several at once are one undo step. */
  deleteItems: (ids: DeviceId[], notes: NoteId[]) => void;
  setTool: (tool: Tool) => void;
  select: (s: Selection) => void;
  toggleKind: (kind: string) => void;
  showAllKinds: () => void;
  clearEvents: () => void;
  /** Packet capture on/off: off stops the server sending packet events. */
  setCapture: (on: boolean) => void;
  selectEvent: (id: number | null) => void;
  openConsole: (device: DeviceId) => void;
  closeConsole: (device: DeviceId) => void;
  focusConsole: (device: DeviceId) => void;
  moveConsole: (device: DeviceId, x: number, y: number) => void;
  setConsoleTab: (device: DeviceId, tab: ConsoleWindow['tab']) => void;
  /** Loads a URL in a device's web browser; `remember` adds the current page to Back. */
  browse: (device: DeviceId, url: string, remember?: boolean) => void;
  browseBack: (device: DeviceId) => void;
  /** Sends an SNMP request from a device's MIB browser. */
  snmpRequest: (device: DeviceId, request: SnmpRequest) => void;
  showToast: (text: string) => void;
}

let refillNonce = 0;
let toastTimer: number | undefined;

export const useEditor = create<EditorState>()((set, get) => ({
  status: 'connecting',
  saveState: 'saved',
  user: null,
  workspace: '',
  workspaceName: '',
  topologyId: '',
  topology: null,
  canUndo: false,
  canRedo: false,

  tool: { kind: 'select' },
  selection: null,
  editNoteAfter: null,
  editNoteRequest: null,

  events: [],
  hiddenKinds: savedPref<string[]>('topolio.hiddenKinds', []),
  selectedEventId: null,

  consoles: {},
  browsers: {},
  mib: {},
  windows: [],
  toast: null,

  send: () => {},

  receive: (msg) => {
    switch (msg.type) {
      case 'hello':
        set({ user: msg.user, workspace: msg.workspace, workspaceName: msg.workspace_name, topologyId: msg.topology });
        // Re-attach console windows that were open before a reconnect.
        for (const w of get().windows) get().send({ type: 'console_open', device: w.device });
        get().send({ type: 'capture', on: useSettings.getState().capture });
        break;
      case 'snapshot': {
        const ids = new Set(msg.topology.devices.map((d) => d.id));
        const linkIds = new Set(msg.topology.links.map((l) => l.id));
        const { selection, windows } = get();
        // Drop devices, notes or cables that no longer exist from the selection.
        const noteIds = new Set(msg.topology.notes.map((n) => n.id));
        const kept =
          selection?.kind === 'link'
            ? linkIds.has(selection.id)
              ? selection
              : null
            : groupSelection(
                selectedDevices(selection).filter((id) => ids.has(id)),
                selectedNotes(selection).filter((id) => noteIds.has(id)),
              );
        set({
          topology: msg.topology,
          canUndo: msg.can_undo,
          canRedo: msg.can_redo,
          windows: windows.filter((w) => ids.has(w.device)),
          selection: kept,
        });
        break;
      }
      case 'console':
        updateConsole(msg.device, (c) => ({ ...c, text: trimText(c.text + msg.text) }));
        break;
      case 'console_clear':
        updateConsole(msg.device, (c) => ({ ...c, text: '' }));
        break;
      case 'console_state':
        updateConsole(msg.device, (c) => ({ ...c, prompt: msg.prompt, busy: msg.busy, hidden: msg.hidden }));
        break;
      case 'console_snapshot':
        updateConsole(msg.device, (c) => ({
          ...c,
          text: msg.text,
          prompt: msg.prompt,
          busy: msg.busy,
          hidden: msg.hidden,
          history: msg.history,
        }));
        break;
      case 'completion':
        updateConsole(msg.device, (c) => ({ ...c, refill: { line: msg.line, nonce: ++refillNonce } }));
        break;
      case 'packet': {
        if (!useSettings.getState().capture) break; // still in flight when capture was turned off
        const { type: _type, ...event } = msg;
        pendingEvents.push(event);
        flushTimer ??= setTimeout(() => {
          flushTimer = null;
          const events = get().events.concat(pendingEvents);
          pendingEvents = [];
          if (events.length > MAX_EVENTS) events.splice(0, events.length - MAX_EVENTS);
          set({ events });
        }, EVENT_BATCH_MS);
        break;
      }
      case 'browser': {
        const current = get().browsers[msg.device];
        const state: BrowserState = { back: current?.back ?? [], url: msg.page.url, loading: false, page: msg.page };
        set({ browsers: { ...get().browsers, [msg.device]: state } });
        break;
      }
      case 'snmp':
        set({ mib: { ...get().mib, [msg.device]: { loading: false, result: msg.result } } });
        break;
      case 'saved':
        set({ saveState: 'saved' });
        break;
      case 'error':
        get().showToast(msg.message);
        break;
    }
  },

  setStatus: (status) => set({ status }),

  edit: (msg) => {
    get().send(msg);
    set({ saveState: 'unsaved' });
  },

  moveDevices: (moves, noteMoves = []) => {
    if (moves.length + noteMoves.length === 0) return;
    // Update our copy first so the nodes don't jump back to their old spots
    // while the server's snapshot is on its way.
    const topology = get().topology;
    if (topology) {
      const to = new Map(moves.map((m) => [m.id, m]));
      const devices = topology.devices.map((d) => {
        const m = to.get(d.id);
        return m ? { ...d, x: m.x, y: m.y } : d;
      });
      const noteTo = new Map(noteMoves.map((m) => [m.id, m]));
      const notes = topology.notes.map((n) => {
        const m = noteTo.get(n.id);
        return m ? { ...n, x: m.x, y: m.y } : n;
      });
      set({ topology: { ...topology, devices, notes } });
    }
    if (moves.length === 1 && noteMoves.length === 0) get().edit({ type: 'move_device', ...moves[0] });
    else get().edit({ type: 'move_devices', moves, notes: noteMoves });
  },

  deleteItems: (ids, notes) => {
    if (ids.length === 1 && notes.length === 0) get().edit({ type: 'delete_device', id: ids[0] });
    else if (ids.length === 0 && notes.length === 1) get().edit({ type: 'delete_note', id: notes[0] });
    else if (ids.length + notes.length > 0) get().edit({ type: 'delete_devices', ids, notes });
  },

  resizeDevice: (id, size) => {
    const topology = get().topology;
    if (topology) {
      const devices = topology.devices.map((d) => (d.id === id ? { ...d, size } : d));
      set({ topology: { ...topology, devices } });
    }
    get().edit({ type: 'resize_device', id, size });
  },

  renameDevice: (id, name) => {
    const topology = get().topology;
    if (topology) {
      const devices = topology.devices.map((d) => (d.id === id ? { ...d, name } : d));
      set({ topology: { ...topology, devices } });
    }
    get().edit({ type: 'rename_device', id, name });
  },

  setTool: (tool) => set({ tool }),
  select: (selection) => set({ selection }),

  toggleKind: (kind) => {
    const hidden = get().hiddenKinds;
    const hiddenKinds = hidden.includes(kind) ? hidden.filter((k) => k !== kind) : [...hidden, kind];
    savePref('topolio.hiddenKinds', hiddenKinds);
    set({ hiddenKinds });
  },

  showAllKinds: () => {
    savePref('topolio.hiddenKinds', []);
    set({ hiddenKinds: [] });
  },

  clearEvents: () => {
    pendingEvents = [];
    set({ events: [], selectedEventId: null });
  },

  setCapture: (on) => {
    useSettings.getState().update({ capture: on });
    get().send({ type: 'capture', on });
  },
  selectEvent: (selectedEventId) => set({ selectedEventId }),

  openConsole: (device) => {
    const { windows, topology } = get();
    if (windows.some((w) => w.device === device)) {
      get().focusConsole(device);
      return;
    }
    const offset = windows.length * 28;
    const z = topZ(windows) + 1;
    // A new PC usually needs an address first, like Packet Tracer's desktop.
    const kind = topology?.devices.find((d) => d.id === device)?.kind;
    const tab = kind === 'server' ? 'services' : kind && isHost(kind) ? 'ipconfig' : 'cli';
    set({ windows: [...windows, { device, x: 120 + offset, y: 90 + offset, z, tab }] });
    get().send({ type: 'console_open', device });
  },

  closeConsole: (device) => set({ windows: get().windows.filter((w) => w.device !== device) }),

  focusConsole: (device) => {
    const windows = get().windows;
    const z = topZ(windows) + 1;
    set({ windows: windows.map((w) => (w.device === device ? { ...w, z } : w)) });
  },

  moveConsole: (device, x, y) =>
    set({ windows: get().windows.map((w) => (w.device === device ? { ...w, x, y } : w)) }),

  setConsoleTab: (device, tab) =>
    set({ windows: get().windows.map((w) => (w.device === device ? { ...w, tab } : w)) }),

  browse: (device, url, remember = true) => {
    const current = get().browsers[device];
    const back = current?.page && remember ? [...current.back, current.page.url].slice(-30) : current?.back ?? [];
    set({ browsers: { ...get().browsers, [device]: { page: current?.page ?? null, back, url, loading: true } } });
    get().send({ type: 'browse', device, url });
  },

  browseBack: (device) => {
    const current = get().browsers[device];
    if (!current || current.back.length === 0) return;
    const back = current.back.slice(0, -1);
    const url = current.back[current.back.length - 1];
    set({ browsers: { ...get().browsers, [device]: { ...current, back, url, loading: true } } });
    get().send({ type: 'browse', device, url });
  },

  snmpRequest: (device, request) => {
    set({ mib: { ...get().mib, [device]: { loading: true, result: get().mib[device]?.result ?? null } } });
    get().send({ type: 'snmp', device, request });
  },

  showToast: (toast) => {
    set({ toast });
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => set({ toast: null }), 4000);
  },
}));

function updateConsole(device: DeviceId, fn: (c: ConsoleData) => ConsoleData) {
  const consoles = useEditor.getState().consoles;
  const current = consoles[device] ?? { text: '', prompt: '', busy: false, hidden: false, history: [] };
  useEditor.setState({ consoles: { ...consoles, [device]: fn(current) } });
}

/** Mirrors the server's rule: skip immediate repeats, keep the last 100. */
export function rememberCommand(device: DeviceId, line: string) {
  updateConsole(device, (c) => {
    if (!line || c.history.at(-1) === line) return c;
    return { ...c, history: [...c.history, line].slice(-HISTORY_LIMIT) };
  });
}

const HISTORY_LIMIT = 100;

function trimText(text: string): string {
  return text.length > CONSOLE_TEXT_LIMIT ? text.slice(text.length - CONSOLE_TEXT_LIMIT) : text;
}

function topZ(windows: ConsoleWindow[]): number {
  return windows.reduce((max, w) => Math.max(max, w.z), 10);
}
