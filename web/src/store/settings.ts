import { create } from 'zustand';

/**
 * Per-viewer display preferences, kept in the browser. When accounts
 * arrive these can be synced to the user's profile on the server.
 */
export interface Settings {
  /** Device tile size in px. */
  nodeSize: number;
  snapToGrid: boolean;
  gridSize: number;
  showPortLabels: boolean;
  animate: boolean;
}

export const NODE_SIZE_MIN = 40;
export const NODE_SIZE_MAX = 112;
export const GRID_SIZES = [16, 24, 32, 48];

const DEFAULTS: Settings = {
  nodeSize: 64,
  snapToGrid: false,
  gridSize: 24,
  showPortLabels: true,
  animate: true,
};

const STORAGE_KEY = 'netsim.settings';

function load(): Settings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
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
    const { nodeSize, snapToGrid, gridSize, showPortLabels, animate } = get();
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ nodeSize, snapToGrid, gridSize, showPortLabels, animate }));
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
