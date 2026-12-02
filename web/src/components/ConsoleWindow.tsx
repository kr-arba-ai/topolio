import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { DeviceView } from '../api/protocol';
import { type ConsoleWindow as WindowState, rememberCommand, useEditor } from '../store/editor';
import { Icon } from './Icon';

/** All open device windows. */
export function ConsoleWindows() {
  const windows = useEditor((s) => s.windows);
  const devices = useEditor((s) => s.topology?.devices);
  return (
    <>
      {windows.map((w) => {
        const device = devices?.find((d) => d.id === w.device);
        return device ? <DeviceWindow key={w.device} win={w} device={device} /> : null;
      })}
    </>
  );
}

/** A draggable window with the device's CLI and an interface overview. */
function DeviceWindow({ win, device }: { win: WindowState; device: DeviceView }) {
  const { closeConsole, focusConsole, moveConsole, setConsoleTab } = useEditor.getState();

  const startDrag = (e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest('button')) return;
    const dx = e.clientX - win.x;
    const dy = e.clientY - win.y;
    const onMove = (m: MouseEvent) => moveConsole(win.device, Math.max(0, m.clientX - dx), Math.max(0, m.clientY - dy));
    const onUp = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  return (
    <div className="window" style={{ left: win.x, top: win.y, zIndex: win.z }} onMouseDown={() => focusConsole(win.device)}>
      <div className="window-title" onMouseDown={startDrag}>
        <Icon name="router" size={18} />
        <span>{device.name}</span>
        <small>{device.model}</small>
        <div className="spacer" />
        <button className="icon-btn" onClick={() => closeConsole(win.device)} title="닫기">
          <Icon name="close" size={18} />
        </button>
      </div>
      <div className="tabs">
        <button className={win.tab === 'cli' ? 'active' : ''} onClick={() => setConsoleTab(win.device, 'cli')}>
          CLI
        </button>
        <button className={win.tab === 'interfaces' ? 'active' : ''} onClick={() => setConsoleTab(win.device, 'interfaces')}>
          인터페이스
        </button>
      </div>
      {win.tab === 'cli' ? <Terminal device={device.id} /> : <InterfaceTable device={device} />}
    </div>
  );
}

function Terminal({ device }: { device: number }) {
  const data = useEditor((s) => s.consoles[device]);
  const send = useEditor((s) => s.send);
  const [input, setInput] = useState('');
  // History is saved on the server per device, so it survives reloads and restarts.
  const history = data?.history ?? [];
  const historyPos = useRef<number | null>(null);
  const outRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useLayoutEffect(() => {
    const el = outRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [data?.text, data?.busy]);

  // After `?` help or Tab, the server hands back the line to continue.
  useEffect(() => {
    if (data?.refill) setInput(data.refill.line);
  }, [data?.refill]);

  useEffect(() => inputRef.current?.focus(), []);

  const submit = (line: string) => {
    send({ type: 'console_input', device, line });
    setInput('');
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    switch (e.key) {
      case 'Enter':
        e.preventDefault();
        rememberCommand(device, input.trim());
        historyPos.current = null;
        submit(input);
        break;
      case '?':
        // Like IOS, `?` shows help immediately without Enter.
        e.preventDefault();
        submit(input + '?');
        break;
      case 'Tab':
        e.preventDefault();
        send({ type: 'console_complete', device, line: input });
        break;
      case 'ArrowUp':
      case 'ArrowDown': {
        e.preventDefault();
        if (history.length === 0) return;
        const current = historyPos.current ?? history.length;
        const pos = Math.min(history.length, Math.max(0, current + (e.key === 'ArrowUp' ? -1 : 1)));
        historyPos.current = pos;
        setInput(history[pos] ?? '');
        break;
      }
    }
  };

  return (
    <div className="terminal" ref={outRef} onClick={() => window.getSelection()?.isCollapsed && inputRef.current?.focus()}>
      <pre>{data?.text ?? ''}</pre>
      <div className={`input-line ${data?.busy ? 'busy' : ''}`}>
        <span>{data?.prompt}</span>
        <input
          ref={inputRef}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={onKeyDown}
          spellCheck={false}
          autoComplete="off"
          aria-label="CLI 입력"
        />
      </div>
    </div>
  );
}

function InterfaceTable({ device }: { device: DeviceView }) {
  return (
    <div className="iface-table">
      <p className="muted">
        hostname <strong>{device.hostname}</strong> · 설정은 CLI 탭에서 할 수 있어요.
      </p>
      <table>
        <thead>
          <tr>
            <th>포트</th>
            <th>상태</th>
            <th>IP 주소</th>
            <th>MAC</th>
          </tr>
        </thead>
        <tbody>
          {device.interfaces.map((i) => (
            <tr key={i.index}>
              <td>{i.name}</td>
              <td>
                <span className={`state ${i.oper_up ? 'up' : 'down'}`}>
                  {i.oper_up ? 'up' : i.admin_up ? 'down' : 'shutdown'}
                </span>
              </td>
              <td className="mono">{i.ip ? `${i.ip}/${i.prefix}` : '—'}</td>
              <td className="mono">{i.mac}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
