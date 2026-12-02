import type { LinkId, LinkView } from '../api/protocol';

/** Gap between parallel cables connecting the same two devices. */
export const PARALLEL_GAP = 26;

/**
 * Sideways offset (px) for every link, so several cables between the same
 * pair of devices fan out instead of drawing on top of each other.
 * The offset is measured relative to the direction lower-id → higher-id,
 * so both ends agree regardless of which one is `a`.
 */
export function linkOffsets(links: LinkView[]): Map<LinkId, number> {
  const groups = new Map<string, LinkView[]>();
  for (const l of links) {
    const lo = Math.min(l.a.device, l.b.device);
    const hi = Math.max(l.a.device, l.b.device);
    const key = `${lo}-${hi}`;
    groups.set(key, [...(groups.get(key) ?? []), l]);
  }

  const offsets = new Map<LinkId, number>();
  for (const group of groups.values()) {
    group.sort((x, y) => x.id - y.id);
    group.forEach((l, i) => {
      const centered = (i - (group.length - 1) / 2) * PARALLEL_GAP;
      // Flip the sign when the link is stored "backwards" so it is drawn
      // on the same side as its siblings.
      offsets.set(l.id, l.a.device < l.b.device ? centered : -centered);
    });
  }
  return offsets;
}
