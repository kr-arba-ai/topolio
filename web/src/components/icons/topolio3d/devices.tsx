import { useId } from 'react';
import { IsoBox, TopFaceGlyph } from './Iso';
import { LED_AMBER, SHADES, WHITE } from './palette';

/** Every component draws inside an 80x80 box and returns only the device (the frame is added around it). */

const ARROWS_CROSS = 'M12 1.5v8M9.3 4.2 12 1.5l2.7 2.7M12 22.5v-8M9.3 19.8l2.7 2.7 2.7-2.7M1.5 12h8M6.8 9.3 9.5 12l-2.7 2.7M22.5 12h-8M17.2 9.3 14.5 12l2.7 2.7';

/** Router: a cylinder with the four-arrow routing symbol. */
export function RouterBody() {
  const c = SHADES.router;
  const gradient = useId();
  return (
    <g>
      <defs>
        <linearGradient id={gradient} x1="0" x2="1" y1="0" y2="0">
          <stop offset="0" stopColor={c.left} />
          <stop offset="0.35" stopColor={c.top} />
          <stop offset="1" stopColor={c.right} />
        </linearGradient>
      </defs>
      <path d="M13 32v16a27 11 0 0 0 54 0V32" fill={`url(#${gradient})`} stroke={c.right} strokeWidth={1} />
      <ellipse cx={40} cy={32} rx={27} ry={11} fill={c.top} />
      <ellipse cx={34} cy={28} rx={13} ry={3.6} fill={WHITE} opacity={0.25} />
      <g transform="matrix(1.45 0 0 0.6 22.6 24.8)" fill="none" stroke={WHITE} strokeWidth={2.3} strokeLinecap="round" strokeLinejoin="round">
        <path d={ARROWS_CROSS} />
      </g>
    </g>
  );
}

/** L2 switch: a flat box with crossed arrows and a row of ports. */
export function SwitchBody() {
  return (
    <g>
      <IsoBox shade={SHADES.switch} geometry={{ cx: 40, top: 20, hw: 29, hh: 13, h: 9 }} />
      <TopFaceGlyph cx={40} cy={34} scale={0.95}>
        <path d="M2 7.5h17M16 4.5l3 3-3 3M22 16.5H5M8 13.5l-3 3 3 3" />
      </TopFaceGlyph>
      {[0, 1, 2, 3, 4].map((i) => (
        <rect key={i} x={14.5 + i * 4.6} y={40.5 + i * 2.3} width={2.6} height={2.2} rx={0.5} fill={WHITE} opacity={0.75} />
      ))}
    </g>
  );
}

/** L3 switch: a taller box whose top shows a routing hub (centre dot with arrows and rays). */
export function L3SwitchBody() {
  return (
    <g>
      <IsoBox shade={SHADES.l3Switch} geometry={{ cx: 40, top: 13, hw: 25, hh: 12.5, h: 24 }} />
      <TopFaceGlyph cx={40} cy={25.5} scale={0.98}>
        <circle cx={12} cy={12} r={3.4} fill={WHITE} stroke="none" />
        <path d="M12 8V2M9.4 4.6 12 2l2.6 2.6M12 16v6M9.4 19.4 12 22l2.6-2.6M8 12H2M4.6 9.4 2 12l2.6 2.6M16 12h6M19.4 9.4 22 12l-2.6 2.6" />
        <path d="M15.3 8.7l2.6-2.6M8.7 8.7 6.1 6.1M15.3 15.3l2.6 2.6M8.7 15.3l-2.6 2.6" strokeWidth={1.8} />
      </TopFaceGlyph>
      {[0, 1, 2, 3].map((i) => (
        <rect key={i} x={18 + i * 5} y={44 + i * 2.5} width={2.8} height={2.4} rx={0.5} fill={WHITE} opacity={0.75} />
      ))}
    </g>
  );
}

/** Server: a tall, narrow tower with slits and a green LED. */
export function ServerBody() {
  return (
    <g>
      <IsoBox shade={SHADES.server} geometry={{ cx: 40, top: 7, hw: 15, hh: 7.5, h: 40 }} />
      {[0, 1, 2, 3].map((i) => (
        <line key={i} x1={28} y1={27 + i * 7} x2={37} y2={31.5 + i * 7} stroke={WHITE} strokeWidth={1.6} strokeLinecap="round" opacity={0.75} />
      ))}
      <circle cx={31} cy={53.5} r={1.8} fill="#4ade80" />
    </g>
  );
}

/** PC: a monitor on a stand. */
export function PcBody() {
  const c = SHADES.host;
  return (
    <g>
      <polygon points="22,56 58,56 64,62 16,62" fill={c.left} stroke={c.left} strokeWidth={2} strokeLinejoin="round" />
      <rect x={36} y={46} width={8} height={10} fill={c.left} />
      <rect x={18} y={14} width={44} height={32} rx={4} fill={c.right} />
      <rect x={22} y={18} width={36} height={24} rx={2} fill={c.top} />
      <polygon points="22,38 36,18 46,18 28,42 24,42" fill={WHITE} opacity={0.3} />
      <polyline points="28,34 33,29 37,33 43,26" fill="none" stroke={WHITE} strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" />
    </g>
  );
}

/** Firewall: a slim slate tower with a shield, standing on an orange brick wall. */
export function FirewallBody() {
  const brick = SHADES.brick;
  const slate = SHADES.firewall;
  // Brick block: left wall spans (24,41)-(40,49), right wall (40,49)-(56,41), 20px tall.
  const courses = [5, 10, 15];
  return (
    <g>
      <IsoBox shade={brick} geometry={{ cx: 40, top: 29, hw: 16, hh: 8, h: 20 }} gloss={false} />
      <g stroke="#fed7aa" strokeOpacity={0.85} strokeWidth={1} strokeLinecap="round">
        {courses.map((d) => (
          <g key={d}>
            <line x1={24} y1={37 + d} x2={40} y2={45 + d} />
            <line x1={40} y1={45 + d} x2={56} y2={37 + d} />
          </g>
        ))}
        {/* vertical joints, shifted every other course */}
        {[0, 5, 10, 15].map((d, row) =>
          [row % 2 ? 29 : 33, row % 2 ? 36 : 38].map((x, i) => (
            <line key={`l${d}-${i}`} x1={x} y1={39 + (x - 24) / 2 + d} x2={x} y2={43 + (x - 24) / 2 + d} />
          )),
        )}
        {[0, 5, 10, 15].map((d, row) =>
          [row % 2 ? 44 : 47, row % 2 ? 51 : 53].map((x, i) => (
            <line key={`r${d}-${i}`} x1={x} y1={45 - (x - 40) / 2 + d - 1 + 2} x2={x} y2={49 - (x - 40) / 2 + d - 1 + 2} />
          )),
        )}
      </g>
      <IsoBox shade={slate} geometry={{ cx: 40, top: 3, hw: 16, hh: 8, h: 26 }} />
      <g transform="matrix(0.5 0.25 -0.5 0.25 40 5.2)" fill="none" stroke={WHITE} strokeWidth={3} strokeLinejoin="round" strokeLinecap="round">
        <path d="M12 3l7 2.6v5.4c0 4.3-3 7-7 8-4-1-7-3.7-7-8V5.6z" />
      </g>
      <line x1={27} y1={19} x2={37} y2={24} stroke={WHITE} strokeWidth={1.6} strokeLinecap="round" opacity={0.75} />
      <line x1={27} y1={24} x2={37} y2={29} stroke={WHITE} strokeWidth={1.6} strokeLinecap="round" opacity={0.75} />
      <circle cx={29} cy={34} r={1.8} fill={LED_AMBER} />
    </g>
  );
}

/** Text note: a small amber sticky note (the app's memo tool; no sample was given, drawn in the same style). */
export function NoteBody() {
  const c = SHADES.note;
  return (
    <g>
      <IsoBox shade={c} geometry={{ cx: 40, top: 18, hw: 26, hh: 13, h: 5 }} />
      <TopFaceGlyph cx={40} cy={31} scale={0.9} strokeWidth={2.2}>
        <path d="M4 7h16M4 12h16M4 17h10" />
      </TopFaceGlyph>
    </g>
  );
}
