/** Colours a text note can take; the server keeps the same list (crates/sim/src/note.rs). */
export const NOTE_COLORS = [
  { id: 'yellow', label: '노랑' },
  { id: 'orange', label: '주황' },
  { id: 'pink', label: '분홍' },
  { id: 'purple', label: '보라' },
  { id: 'blue', label: '파랑' },
  { id: 'green', label: '초록' },
  { id: 'gray', label: '회색' },
  { id: 'white', label: '흰색' },
] as const;

/** CSS class that paints a note (or a swatch) in its colour. */
export const noteColorClass = (color: string | undefined) =>
  `note-color-${NOTE_COLORS.some((c) => c.id === color) ? color : 'yellow'}`;
