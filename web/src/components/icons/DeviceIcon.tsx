import type { ComponentType } from 'react';
import type { DeviceKind } from '../../api/protocol';
import { DEVICE_INFO } from '../../lib/devices';
import { type DeviceIconSet, useSettings } from '../../store/settings';
import { MaterialRouterGlyph } from './MaterialRouter';
import { IconFrame } from './topolio3d/Tile';
import { FirewallBody, L3SwitchBody, NoteBody, PcBody, RouterBody, ServerBody, SwitchBody } from './topolio3d/devices';
import { LED_AMBER, LED_GREEN, SHADES, type Shade } from './topolio3d/palette';
import './icons.css';

/** Which icon family is used for devices everywhere in the editor (defined with the settings). */
export type { DeviceIconSet };

export const ICON_SETS: { id: DeviceIconSet; label: string }[] = [
  { id: 'material', label: 'Material (기본)' },
  { id: 'topolio3d', label: 'Topolio 3D' },
];

const SOLID: Record<DeviceKind | 'note', { body: ComponentType; shade: Shade; led: string }> = {
  router: { body: RouterBody, shade: SHADES.router, led: LED_GREEN },
  switch: { body: SwitchBody, shade: SHADES.switch, led: LED_GREEN },
  l3_switch: { body: L3SwitchBody, shade: SHADES.l3Switch, led: LED_GREEN },
  pc: { body: PcBody, shade: SHADES.host, led: LED_GREEN },
  server: { body: ServerBody, shade: SHADES.server, led: LED_GREEN },
  firewall: { body: FirewallBody, shade: SHADES.firewall, led: LED_AMBER },
  note: { body: NoteBody, shade: SHADES.note, led: LED_GREEN },
};

interface Props {
  kind: DeviceKind | 'note';
  /** Edge length in px. */
  size: number;
  /** Use this set instead of the user's setting. */
  set?: DeviceIconSet;
  /** Position inside a parent <svg> (canvas nodes). Ignored in plain HTML. */
  x?: number;
  y?: number;
  /**
   * Topolio 3D only: draw the white rounded tile and the status LED.
   * The canvas draws its own tile (for hover/selection), so it passes false for the tile.
   */
  tile?: boolean;
  /** Topolio 3D only: status LED colour, null hides it. Defaults to the device's usual colour. */
  led?: string | null;
  className?: string;
}

/** The icon of a device in the user's chosen icon set. Renders an <svg>, usable in HTML and inside another <svg>. */
export function DeviceIcon({ kind, size, set, x, y, tile = true, led, className }: Props) {
  const chosen = useSettings((s) => s.deviceIconSet);
  const active = set ?? chosen;

  if (active === 'topolio3d') {
    const solid = SOLID[kind];
    // Rendered as a component (not called): RouterBody uses a hook, and calling it
    // directly would change this component's hook count when the set is switched.
    const Body = solid.body;
    return (
      <svg x={x} y={y} width={size} height={size} viewBox="0 0 80 80" className={`device-icon topolio3d ${className ?? ''}`} aria-hidden="true">
        <IconFrame shade={solid.shade} tile={tile} led={led === undefined ? solid.led : led}>
          <Body />
        </IconFrame>
      </svg>
    );
  }

  return (
    <svg x={x} y={y} width={size} height={size} viewBox="0 0 24 24" className={`device-icon material ${className ?? ''}`} aria-hidden="true">
      {kind === 'router' ? (
        <MaterialRouterGlyph />
      ) : (
        <text className="device-icon-glyph" x={12} y={12.5} textAnchor="middle" dominantBaseline="central">
          {kind === 'note' ? 'sticky_note_2' : DEVICE_INFO[kind].icon}
        </text>
      )}
    </svg>
  );
}
