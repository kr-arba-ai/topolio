/** Face colours of an isometric block: Tailwind 400 (top), 600 (left), 800 (right). */
export interface Shade {
  top: string;
  left: string;
  right: string;
}

export const SHADES = {
  router: { top: '#60a5fa', left: '#2563eb', right: '#1e40af' },
  switch: { top: '#a78bfa', left: '#7c3aed', right: '#5b21b6' },
  l3Switch: { top: '#818cf8', left: '#4f46e5', right: '#3730a3' },
  host: { top: '#22d3ee', left: '#0891b2', right: '#155e75' },
  server: { top: '#34d399', left: '#059669', right: '#065f46' },
  firewall: { top: '#94a3b8', left: '#475569', right: '#334155' },
  brick: { top: '#fb923c', left: '#c2410c', right: '#9a3412' },
  note: { top: '#fcd34d', left: '#f59e0b', right: '#b45309' },
} satisfies Record<string, Shade>;

export const LED_GREEN = '#10b981';
export const LED_AMBER = '#f59e0b';
export const WHITE = '#fff';
