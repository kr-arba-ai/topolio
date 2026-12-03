import type { ReactNode } from 'react';
import { LED_GREEN, type Shade } from './palette';

/** Common frame of every Topolio 3D icon: optional white tile, ground shadow, status LED. */
export function IconFrame(props: { shade: Shade; tile: boolean; led: string | null; children: ReactNode }) {
  return (
    <>
      {props.tile && <rect x={2} y={2} width={76} height={76} rx={22} fill="#fff" stroke="#e2e8f0" strokeWidth={1.5} />}
      <ellipse cx={40} cy={65} rx={25} ry={5} fill={props.shade.right} opacity={0.18} />
      {props.children}
      {props.led && <circle cx={67} cy={13} r={4} fill={props.led} stroke="#fff" strokeWidth={1.6} />}
    </>
  );
}

export { LED_GREEN };
