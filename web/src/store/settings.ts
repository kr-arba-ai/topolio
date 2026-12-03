import { create } from 'zustand';
import { readStored } from '../lib/storage';

/**
 * Per-viewer display preferences, kept in the browser. When accounts
 * arrive these can be synced to the user's profile on the server.
 */
export interface Settings {
  snapToGrid: boolean;
  /** Draw the background grid dots. */
  showGrid: boolean;
  gridSize: number;
  showPortLabels: boolean;
  /** Record packet events (the list on the right). Off: the server sends none. */
  capture: boolean;
  /** Packets travelling along cables (needs capture). */
  animate: boolean;
  /** Playback speed of the packet animation (1 = as the server times it). */
  animSpeed: number;
  /** Show each device's resize handle (bottom-right corner). */
  showResizeHandles: boolean;
  /** Width of the packet event panel in px, set by dragging its left edge. */
  eventsWidth: number;
}

export const GRID_SIZES = [16, 24, 32, 48];

/** Steps of the packet animation speed slider. */
export const ANIM_SPEEDS = [0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 3, 4];

const DEFAULTS: Settings = {
  snapToGrid: true,
  showGrid: false,
  gridSize: 24,
  showPortLabels: true,
  capture: false,
  animate: true,
  animSpeed: 1,
  showResizeHandles: false,
  eventsWidth: 440,
};

/** Limits for the event panel width. */
export const EVENTS_MIN_WIDTH = 280;
export const EVENTS_MAX_WIDTH = 900;

// v2: grid snap became on by default, so earlier saved values are not reused.
const STORAGE_KEY = 'topolio.settings.v2';

function load(): Settings {
  try {
    const raw = readStored(STORAGE_KEY);
    return raw ? { ...DEFAULTS, ...(JSON.parse(raw) as Partial<Settings>) } : DEFAULTS;
  } catch {
    return DEFAULTS;
  }
}

interface SettingsState extends Settings {
  update: (patch: Partial<Settings>) => void;
  reset: () => void;
}

export const useSettings = create<SettingsState>()((set, get) => {
  const persist = () => {
    const { snapToGrid, showGrid, gridSize, showPortLabels, capture, animate, animSpeed, showResizeHandles, eventsWidth } = get();
    const saved: Settings = { snapToGrid, showGrid, gridSize, showPortLabels, capture, animate, animSpeed, showResizeHandles, eventsWidth };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
    } catch {
      /* preferences are best effort */
    }
  };
  return {
    ...load(),
    update: (patch) => {
      set(patch);
      persist();
    },
    reset: () => {
      set(DEFAULTS);
      persist();
    },
  };
});

/** Rounds a point to the grid when snapping is on. */
export function snap(value: number): number {
  const { snapToGrid, gridSize } = useSettings.getState();
  return snapToGrid ? Math.round(value / gridSize) * gridSize : value;
}
