import { useEffect, useRef } from 'react';
import type { DeviceView } from '../api/protocol';
import type { Point } from '../lib/geometry';
import { Icon } from './Icon';

/** Port picker shown when a cable end is dropped on a device. */
export function InterfaceMenu(props: {
  device: DeviceView;
  at: Point;
  onPick: (iface: number) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) props.onClose();
    };
    // Defer so the click that opened the menu does not close it.
    const t = window.setTimeout(() => window.addEventListener('mousedown', onDown));
    return () => {
      window.clearTimeout(t);
      window.removeEventListener('mousedown', onDown);
    };
  }, [props]);

  return (
    <div ref={ref} className="menu" style={{ left: props.at.x + 8, top: props.at.y + 8 }}>
      <div className="menu-title">{props.device.name}</div>
      {props.device.interfaces.map((i) => {
        const used = i.link !== null;
        return (
          <button key={i.index} className="menu-item" disabled={used} onClick={() => props.onPick(i.index)}>
            <Icon name="settings_ethernet" size={18} />
            <span>{i.name}</span>
            {used && <small>사용 중</small>}
          </button>
        );
      })}
    </div>
  );
}
