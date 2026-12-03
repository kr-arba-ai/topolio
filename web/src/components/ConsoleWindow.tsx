import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { DeviceView, InterfaceView } from '../api/protocol';
import { classfulMask, isHost } from '../lib/devices';
import { type ConsoleWindow as WindowState, rememberCommand, useEditor } from '../store/editor';
import { Icon } from './Icon';
import { DeviceIcon } from './icons/DeviceIcon';
import { MibBrowser } from './MibBrowser';
import { ServicesPanel } from './ServicesPanel';
import { WebBrowser } from './WebBrowser';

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

const TABS: Record<DeviceView['kind'], { tab: WindowState['tab']; label: string }[]> = {
  router: [
    { tab: 'cli', label: 'CLI' },
    { tab: 'interfaces', label: '인터페이스' },
  ],
  firewall: [
    { tab: 'cli', label: 'CLI' },
    { tab: 'interfaces', label: '인터페이스' },
  ],
  l3_switch: [
    { tab: 'cli', label: 'CLI' },
    { tab: 'interfaces', label: '인터페이스' },
  ],
  switch: [
    { tab: 'cli', label: 'CLI' },
    { tab: 'interfaces', label: '인터페이스' },
  ],
  pc: [
    { tab: 'ipconfig', label: 'IP 설정' },
    { tab: 'cli', label: '명령 프롬프트' },
    { tab: 'browser', label: '웹 브라우저' },
    { tab: 'terminal', label: 'Terminal' },
    { tab: 'mib', label: 'MIB 브라우저' },
    { tab: 'interfaces', label: '인터페이스' },
  ],
  server: [
    { tab: 'services', label: '서비스' },
    { tab: 'ipconfig', label: 'IP 설정' },
    { tab: 'cli', label: '명령 프롬프트' },
    { tab: 'browser', label: '웹 브라우저' },
    { tab: 'terminal', label: 'Terminal' },
    { tab: 'mib', label: 'MIB 브라우저' },
    { tab: 'interfaces', label: '인터페이스' },
  ],
};

/** A draggable window with the device's settings, command line and ports. */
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

  const tabs = TABS[device.kind];
  const tab = tabs.some((t) => t.tab === win.tab) ? win.tab : tabs[0].tab;

  return (
    <div className={`window ${tab === 'services' || tab === 'browser' || tab === 'mib' ? 'wide' : ''}`} style={{ left: win.x, top: win.y, zIndex: win.z }} onMouseDown={() => focusConsole(win.device)}>
      <div className="window-title" onMouseDown={startDrag}>
        <DeviceIcon kind={device.kind} size={22} tile={false} led={null} />
        <span>{device.name}</span>
        <small>{device.model}</small>
        <div className="spacer" />
        <button className="icon-btn" onClick={() => closeConsole(win.device)} title="닫기">
          <Icon name="close" size={18} />
        </button>
      </div>
      <div className="tabs" role="tablist">
        {tabs.map((t) => (
          <button
            key={t.tab}
            role="tab"
            aria-selected={tab === t.tab}
            className={tab === t.tab ? 'active' : ''}
            onClick={() => setConsoleTab(win.device, t.tab)}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === 'cli' && <Terminal device={device.id} ios={!isHost(device.kind)} />}
      {tab === 'services' && device.services && <ServicesPanel device={device} />}
      {tab === 'browser' && <WebBrowser device={device} />}
      {tab === 'terminal' && <ConsoleTerminal pc={device} />}
      {tab === 'mib' && <MibBrowser device={device} />}
      {tab === 'ipconfig' && <IpConfigForm device={device} />}
      {tab === 'interfaces' && <InterfaceTable device={device} />}
    </div>
  );
}

/**
 * The PC's Terminal app: the command line of the device at the other end
 * of its console cable.
 */
function ConsoleTerminal({ pc }: { pc: DeviceView }) {
  const target = useEditor((s) => s.topology?.devices.find((d) => d.id === pc.terminal_target));
  const send = useEditor((s) => s.send);
  useEffect(() => {
    if (target) send({ type: 'console_open', device: target.id });
  }, [target?.id]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!target) {
    return (
      <div className="terminal-empty">
        <Icon name="cable" size={32} />
        <p>콘솔 케이블이 연결되어 있지 않아요.</p>
        <p className="muted">
          팔레트의 <strong>콘솔</strong> 케이블로 이 장치의 RS 232 포트와 라우터·스위치·방화벽의 Console 포트를 연결하세요.
        </p>
      </div>
    );
  }
  return (
    <>
      <p className="terminal-banner muted">
        콘솔 연결: {pc.console_port?.name} → <strong>{target.name}</strong> Console (9600 bps, 8N1)
      </p>
      <Terminal device={target.id} ios />
    </>
  );
}

/**
 * A device console. IOS devices (`ios`) show `?` help as soon as `?` is
 * typed and complete keywords with Tab; the PC command prompt does neither.
 * Ctrl+C stops a running ping or tracert on both.
 */
function Terminal({ device, ios }: { device: number; ios: boolean }) {
  const data = useEditor((s) => s.consoles[device]);
  const send = useEditor((s) => s.send);
  const [input, setInput] = useState('');
  // History is saved on the server per device, so it survives reloads and restarts.
  const history = data?.history ?? [];
  const historyPos = useRef<number | null>(null);
  const outRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const busy = data?.busy ?? false;
  const hidden = data?.hidden ?? false;

  // Follow new output only while the view is at the bottom, so text the user
  // scrolled up to (to copy it) stays put. Typing or Enter jumps back down.
  const pinned = useRef(true);
  const scrollToEnd = () => {
    const el = outRef.current;
    if (el) el.scrollTop = el.scrollHeight;
    pinned.current = true;
  };
  useLayoutEffect(() => {
    if (pinned.current) scrollToEnd();
  }, [data?.text, busy]);

  // After `?` help or Tab, the server hands back the line to continue.
  useEffect(() => {
    if (data?.refill) setInput(data.refill.line);
  }, [data?.refill]);

  useEffect(() => inputRef.current?.focus(), []);

  // The input is hidden while a command runs; keep keyboard focus in this
  // console (for Ctrl+C) and give it back to the input afterwards.
  useEffect(() => {
    const out = outRef.current;
    const focusHere = out?.contains(document.activeElement) || document.activeElement === document.body;
    if (!focusHere) return;
    if (busy) out?.focus({ preventScroll: true });
    else inputRef.current?.focus({ preventScroll: true });
  }, [busy]);

  const submit = (line: string) => {
    send({ type: 'console_input', device, line });
    setInput('');
  };

  const onKeyDown = (e: React.KeyboardEvent<HTMLElement>) => {
    if (e.ctrlKey && e.key.toLowerCase() === 'c') {
      // Leave Ctrl+C alone while text is selected so copying still works.
      const selected = !window.getSelection()?.isCollapsed;
      const field = inputRef.current;
      const fieldSelection = field && field.selectionStart !== field.selectionEnd;
      if (selected || fieldSelection) return;
      e.preventDefault();
      send({ type: 'console_break', device });
      return;
    }
    if (busy) return;
    if (e.target !== inputRef.current) {
      // Focus is on the output (text was selected there): typing still goes
      // to the command line, which drops the selection like a terminal does.
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const typed = e.key.length === 1 && !(e.key === '?' && ios && !hidden); // IOS `?` is help, handled below
      if (typed) {
        e.preventDefault();
        setInput((v) => v + e.key);
      } else if (e.key === 'Backspace') {
        e.preventDefault();
        setInput((v) => v.slice(0, -1));
      } else if (!['Enter', 'ArrowUp', 'ArrowDown', 'Tab', '?'].includes(e.key)) {
        return;
      }
      inputRef.current?.focus({ preventScroll: true });
      scrollToEnd();
      if (typed || e.key === 'Backspace') return;
    }
    if (['Enter', 'ArrowUp', 'ArrowDown', 'Tab', '?'].includes(e.key)) scrollToEnd();
    switch (e.key) {
      case 'Enter':
        e.preventDefault();
        if (!hidden) rememberCommand(device, input.trim());
        historyPos.current = null;
        submit(input);
        break;
      case '?':
        if (!ios || hidden) break;
        // Like IOS, `?` shows help immediately without Enter.
        e.preventDefault();
        submit(input + '?');
        break;
      case 'Tab':
        e.preventDefault();
        if (ios && !hidden) send({ type: 'console_complete', device, line: input });
        break;
      case 'ArrowUp':
      case 'ArrowDown': {
        e.preventDefault();
        if (history.length === 0 || hidden) return;
        const current = historyPos.current ?? history.length;
        const pos = Math.min(history.length, Math.max(0, current + (e.key === 'ArrowUp' ? -1 : 1)));
        historyPos.current = pos;
        setInput(history[pos] ?? '');
        break;
      }
    }
  };

  return (
    <div
      className={`terminal ${ios ? '' : 'prompt'}`}
      ref={outRef}
      tabIndex={-1}
      onKeyDown={onKeyDown}
      onScroll={(e) => {
        const el = e.currentTarget;
        pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 8;
      }}
      // Clicking only moves the keyboard focus; the view stays where it is.
      onClick={() =>
        window.getSelection()?.isCollapsed &&
        (busy ? outRef.current : inputRef.current)?.focus({ preventScroll: true })
      }
    >
      <pre>{data?.text ?? ''}</pre>
      <div className={`input-line ${busy ? 'busy' : ''}`}>
        <span>{data?.prompt}</span>
        <input
          ref={inputRef}
          className={hidden ? 'secret' : undefined}
          value={input}
          onChange={(e) => {
            setInput(e.target.value);
            scrollToEnd();
          }}
          spellCheck={false}
          autoComplete="off"
          aria-label={ios ? 'CLI 입력' : '명령 입력'}
        />
      </div>
      {busy && <div className="busy-hint">실행 중이에요. Ctrl+C로 멈출 수 있어요.</div>}
    </div>
  );
}

/** A PC's IP settings: DHCP, or a static address, mask and gateway. */
function IpConfigForm({ device }: { device: DeviceView }) {
  const edit = useEditor((s) => s.edit);
  const port = device.interfaces[0];
  const saved = { ip: port?.ip ?? '', mask: port?.mask ?? '', gateway: device.gateway ?? '', dns: device.dns_server ?? '' };
  const [form, setForm] = useState(saved);
  const [useDhcp, setUseDhcp] = useState(device.dhcp);
  const savedKey = `${saved.ip}|${saved.mask}|${saved.gateway}|${saved.dns}|${device.dhcp}`;

  // Show the new values when they change elsewhere (e.g. `ipconfig` in the prompt).
  useEffect(() => {
    setForm(saved);
    setUseDhcp(device.dhcp);
  }, [savedKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const dirty =
    !useDhcp &&
    (device.dhcp || form.ip !== saved.ip || form.mask !== saved.mask || form.gateway !== saved.gateway || form.dns !== saved.dns);

  const apply = (e: React.FormEvent) => {
    e.preventDefault();
    edit({ type: 'set_pc_ip', device: device.id, ...form });
  };

  const chooseDhcp = () => {
    setUseDhcp(true);
    if (!device.dhcp) edit({ type: 'use_pc_dhcp', device: device.id });
  };

  const field = (key: keyof typeof form, label: string, placeholder: string, extra?: Partial<React.InputHTMLAttributes<HTMLInputElement>>) => (
    <label className="field">
      <span>{label}</span>
      <input
        className="mono"
        value={useDhcp ? saved[key] : form[key]}
        placeholder={useDhcp ? '' : placeholder}
        spellCheck={false}
        autoComplete="off"
        readOnly={useDhcp}
        onChange={(e) => setForm({ ...form, [key]: e.target.value.trim() })}
        {...extra}
      />
    </label>
  );

  return (
    <form className="ip-form" onSubmit={apply}>
      <p className="muted">
        {port?.name} · MAC <span className="mono">{port?.mac}</span>
      </p>
      <div className="mode-choice" role="radiogroup" aria-label="IP 설정 방식">
        <label>
          <input type="radio" name={`ipmode-${device.id}`} checked={useDhcp} onChange={chooseDhcp} />
          DHCP (자동)
        </label>
        <label>
          <input type="radio" name={`ipmode-${device.id}`} checked={!useDhcp} onChange={() => setUseDhcp(false)} />
          고정 IP (수동)
        </label>
      </div>
      {field('ip', 'IP 주소', '예: 192.168.1.10', {
        autoFocus: !useDhcp,
        // Like most simulators, suggest the classful mask once an address is typed.
        onBlur: () => !useDhcp && !form.mask && form.ip && setForm({ ...form, mask: classfulMask(form.ip) }),
      })}
      {field('mask', '서브넷 마스크', '예: 255.255.255.0')}
      {field('gateway', '기본 게이트웨이', '비워 두면 같은 네트워크 안에서만 통신해요')}
      {field('dns', 'DNS 서버', '이름(www.…)을 찾을 때 물어볼 서버, 예: 192.168.1.10')}
      {useDhcp ? (
        <div className="form-actions">
          <DhcpStatus status={device.dhcp ? device.dhcp_status : 'requesting'} />
          <button type="button" className="btn" onClick={() => edit({ type: 'use_pc_dhcp', device: device.id })}>
            다시 요청
          </button>
        </div>
      ) : (
        <div className="form-actions">
          <button type="submit" className="btn primary" disabled={!dirty}>
            적용
          </button>
          <button
            type="button"
            className="btn"
            disabled={!dirty}
            onClick={() => {
              setForm(saved);
              setUseDhcp(device.dhcp);
            }}
          >
            되돌리기
          </button>
          <span className="muted">{dirty ? '적용하지 않은 변경이 있어요.' : '적용됨'}</span>
        </div>
      )}
    </form>
  );
}

function DhcpStatus({ status }: { status: DeviceView['dhcp_status'] }) {
  switch (status) {
    case 'bound':
      return <span className="state up">DHCP 요청 성공</span>;
    case 'failed':
      return <span className="state down">DHCP 요청 실패 · DHCP 서버에 연결되어 있는지 확인하세요</span>;
    case 'released':
      return <span className="muted">주소를 반납했어요 (ipconfig /release)</span>;
    default:
      return <span className="state blocking">DHCP 서버에 주소를 요청하는 중…</span>;
  }
}

function InterfaceTable({ device }: { device: DeviceView }) {
  const isSwitch = device.kind === 'switch' || device.kind === 'l3_switch';
  const hasIp = !isSwitch;
  const hasVlan = isSwitch || device.interfaces.some((i) => i.vlan !== null);
  const vlanOf = (i: InterfaceView) => {
    if (i.switchport) return i.switchport;
    if (i.vlan !== null) return `802.1Q ${i.vlan}`;
    return '—';
  };
  return (
    <div className="iface-table">
      <p className="muted">
        {isHost(device.kind) ? (
          <>IP 설정 탭이나 명령 프롬프트의 ipconfig로 주소를 바꿀 수 있어요.</>
        ) : (
          <>
            hostname <strong>{device.hostname}</strong> · 설정은 CLI 탭에서 할 수 있어요.
          </>
        )}
      </p>
      <table>
        <thead>
          <tr>
            <th>포트</th>
            <th>상태</th>
            {hasVlan && <th>VLAN</th>}
            {hasIp && <th>IP 주소</th>}
            <th>MAC</th>
          </tr>
        </thead>
        <tbody>
          {device.interfaces.map((i) => (
            <tr key={i.index} className={i.parent !== null || i.tunnel !== null ? 'subif' : undefined}>
              <td title={i.tunnel ?? undefined}>{i.name}</td>
              <td>
                <PortStatus port={i} />
              </td>
              {hasVlan && <td className="mono">{vlanOf(i)}</td>}
              {hasIp && <td className="mono">{i.ip ? `${i.ip}/${i.prefix}` : '—'}</td>}
              <td className="mono">{i.tunnel ?? i.mac}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {device.svis.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>SVI</th>
              <th>상태</th>
              <th>IP 주소</th>
              <th>HSRP</th>
            </tr>
          </thead>
          <tbody>
            {device.svis.map((s) => (
              <tr key={s.name}>
                <td>{s.name}</td>
                <td>
                  {s.oper_up ? (
                    <span className="state up">up</span>
                  ) : (
                    <span className="state down">{s.admin_up ? 'down' : 'shutdown'}</span>
                  )}
                </td>
                <td className="mono">{s.ip ? `${s.ip}/${s.prefix}` : '—'}</td>
                <td>{s.hsrp.length > 0 ? s.hsrp.join(', ') : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function PortStatus({ port }: { port: DeviceView['interfaces'][number] }) {
  if (port.oper_up && port.blocking) return <span className="state blocking">blocking (STP)</span>;
  if (port.oper_up) return <span className="state up">up</span>;
  return <span className="state down">{port.admin_up ? 'down' : 'shutdown'}</span>;
}
