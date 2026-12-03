/** Router symbol in Material's line style (24px grid, 2px stroke): a circle with arrows out up/down and in left/right. */
export function MaterialRouterGlyph() {
  return (
    <g fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round">
      <circle cx={12} cy={12} r={9.6} />
      <path d="M12 9V5.6M10.4 7.2 12 5.6l1.6 1.6" />
      <path d="M12 15v3.4M10.4 16.8 12 18.4l1.6-1.6" />
      <path d="M5.6 12H9M7.2 10.4 9 12l-1.8 1.6" />
      <path d="M18.4 12H15M16.8 10.4 15 12l1.8 1.6" />
    </g>
  );
}
