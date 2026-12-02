export interface Point {
  x: number;
  y: number;
}

/** Point `distance` px from `from` towards `to`. */
export function along(from: Point, to: Point, distance: number): Point {
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const len = Math.hypot(dx, dy) || 1;
  return { x: from.x + (dx / len) * distance, y: from.y + (dy / len) * distance };
}

/** Same as `along`, shifted sideways by `side` px (for labels next to a line). */
export function alongOffset(from: Point, to: Point, distance: number, side: number): Point {
  const p = along(from, to, distance);
  const dx = to.x - from.x;
  const dy = to.y - from.y;
  const len = Math.hypot(dx, dy) || 1;
  return { x: p.x - (dy / len) * side, y: p.y + (dx / len) * side };
}

export function lerp(a: Point, b: Point, t: number): Point {
  return { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t };
}

/** Converts a mouse event to SVG user coordinates. */
export function svgPoint(svg: SVGSVGElement, clientX: number, clientY: number): Point {
  const rect = svg.getBoundingClientRect();
  return { x: clientX - rect.left, y: clientY - rect.top };
}

/** Moves both ends of a segment sideways by `offset` px. */
export function shiftPair(a: Point, b: Point, offset: number): [Point, Point] {
  if (offset === 0) return [a, b];
  const len = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  const nx = (-(b.y - a.y) / len) * offset;
  const ny = ((b.x - a.x) / len) * offset;
  return [
    { x: a.x + nx, y: a.y + ny },
    { x: b.x + nx, y: b.y + ny },
  ];
}
