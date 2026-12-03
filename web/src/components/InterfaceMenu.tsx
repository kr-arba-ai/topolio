import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { DeviceView } from '../api/protocol';
import type { Point } from '../lib/geometry';
import { Icon } from './Icon';

/** Port picker shown when a cable end is dropped on a device. */
export function InterfaceMenu(props: {
  device: DeviceView;
  at: Point;
  /** The console cable plugs only into console ports. */
  consoleCable: boolean;
  onPick: (iface: number) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: props.at.x + 8, top: props.at.y + 8 });

  // Keep the menu on screen (a switch has a long port list).
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const { width, height } = el.getBoundingClientRect();
    setPos({
      left: Math.max(8, Math.min(props.at.x + 8, window.innerWidth - width - 8)),
      top: Math.max(8, Math.min(props.at.y + 8, window.innerHeight - height - 8)),
    });
  }, [props.at.x, props.at.y]);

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
    <div ref={ref} className="menu" style={pos}>
      <div className="menu-title">{props.device.name}</div>
      {props.consoleCable && props.device.console_port && (
        <button
          className="menu-item"
          disabled={props.device.console_port.link !== null}
          onClick={() => props.onPick(props.device.console_port!.index)}
        >
          <Icon name="cable" size={18} />
          <span>{props.device.console_port.name}</span>
          {props.device.console_port.link !== null && <small>사용 중</small>}
        </button>
      )}
      {!props.consoleCable && props.device.interfaces.filter((i) => i.parent === null && i.tunnel === null).map((i) => {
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
