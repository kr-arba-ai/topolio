import type { ReactNode } from 'react';
import { WHITE, type Shade } from './palette';

/** Geometry of an isometric block: `top` is the top corner, `hw`/`hh` half width/height of the top diamond, `h` the wall height. */
export interface BoxGeometry {
  cx: number;
  top: number;
  hw: number;
  hh: number;
  h: number;
}

const points = (list: [number, number][]) => list.map(([x, y]) => `${x},${y}`).join(' ');

/** An isometric block drawn as left wall, right wall and top face, with a soft gloss on top. */
export function IsoBox({ shade, geometry, gloss = true }: { shade: Shade; geometry: BoxGeometry; gloss?: boolean }) {
  const { cx, top, hw, hh, h } = geometry;
  const topC: [number, number] = [cx, top];
  const right: [number, number] = [cx + hw, top + hh];
  const bottom: [number, number] = [cx, top + 2 * hh];
  const left: [number, number] = [cx - hw, top + hh];
  const down = ([x, y]: [number, number]): [number, number] => [x, y + h];
  const face = (list: [number, number][], fill: string) => (
    <polygon points={points(list)} fill={fill} stroke={fill} strokeWidth={3} strokeLinejoin="round" />
  );
  return (
    <g>
      {face([left, bottom, down(bottom), down(left)], shade.left)}
      {face([bottom, right, down(right), down(bottom)], shade.right)}
      {face([topC, right, bottom, left], shade.top)}
      {gloss && (
        <>
          <polygon points={points([topC, right, bottom, left])} fill={WHITE} opacity={0.2} transform={`translate(${cx} ${top + hh}) scale(0.7) translate(${-cx} ${-(top + hh)})`} />
          <polyline points={points([left, bottom, right])} fill="none" stroke={WHITE} strokeOpacity={0.6} strokeWidth={1.2} strokeLinejoin="round" />
        </>
      )}
    </g>
  );
}

/**
 * Draws a 24x24 line glyph flat on an isometric top face.
 * (cx, cy) is where the glyph's centre lands; `scale` 1 is roughly a 20px glyph.
 */
export function TopFaceGlyph({ cx, cy, scale, children, strokeWidth = 2.3 }: { cx: number; cy: number; scale: number; children: ReactNode; strokeWidth?: number }) {
  const k = scale;
  // The isometric top face maps x to (0.82, 0.41) and y to (-0.82, 0.41); the origin is moved so the glyph centre (12, 12) lands on (cx, cy).
  const matrix = `matrix(${0.82 * k} ${0.41 * k} ${-0.82 * k} ${0.41 * k} ${cx} ${cy - 9.84 * k})`;
  return (
    <g transform={matrix} fill="none" stroke={WHITE} strokeWidth={strokeWidth} strokeLinecap="round" strokeLinejoin="round">
      {children}
    </g>
  );
}
