import { useEffect, useState } from 'react';
import type { DeviceView, Services, WebPage } from '../api/protocol';
import { useEditor } from '../store/editor';

/**
 * A server's Services tab, in the spirit of Packet Tracer: pick a service
 * on the left, turn it on or off and fill in its data on the right.
 * Every change is sent to the server right away (the simulated server
 * answers with the new configuration from then on).
 */

type ServiceKey = 'dns' | 'dhcp' | 'http' | 'ntp' | 'syslog';

const SERVICES: { key: ServiceKey; label: string; hint: string }[] = [
  { key: 'dns', label: 'DNS', hint: '이름 → IP 주소 (A 레코드)' },
  { key: 'dhcp', label: 'DHCP', hint: '주소 자동 할당' },
  { key: 'http', label: 'HTTP', hint: '웹 페이지' },
  { key: 'ntp', label: 'NTP', hint: '시간 동기화' },
  { key: 'syslog', label: 'SYSLOG', hint: '장비 로그 수집' },
];

export function ServicesPanel({ device }: { device: DeviceView }) {
  const [current, setCurrent] = useState<ServiceKey>('dns');
  const edit = useEditor((s) => s.edit);
  const services = device.services!;
  const save = (next: Services) => edit({ type: 'set_services', device: device.id, services: next });

  return (
    <div className="services">
      <nav className="services-nav" aria-label="서비스">
        {SERVICES.map((s) => (
          <button key={s.key} className={current === s.key ? 'active' : ''} onClick={() => setCurrent(s.key)}>
            <span>{s.label}</span>
            <small className={services[s.key].enabled ? 'on' : ''}>{services[s.key].enabled ? 'On' : 'Off'}</small>
          </button>
        ))}
      </nav>
      <div className="services-body">
        {current === 'dns' && <DnsSection services={services} save={save} />}
        {current === 'dhcp' && <DhcpSection services={services} save={save} ownIp={device.interfaces[0]?.ip ?? null} />}
        {current === 'http' && <HttpSection services={services} save={save} />}
        {current === 'ntp' && <NtpSection services={services} save={save} />}
        {current === 'syslog' && <SyslogSection services={services} save={save} device={device} />}
      </div>
    </div>
  );
}

type SectionProps = { services: Services; save: (next: Services) => void };

const SEVERITY_NAMES = ['emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging'];

/** Messages devices sent with `logging host` (UDP 514), newest first. */
function SyslogSection({ services, save, device }: SectionProps & { device: DeviceView }) {
  const edit = useEditor((s) => s.edit);
  const syslog = services.syslog;
  const [filter, setFilter] = useState('');
  const entries = syslog.entries
    .filter((e) => !filter || e.message.toLowerCase().includes(filter.toLowerCase()) || e.host.includes(filter))
    .slice()
    .reverse();
  return (
    <>
      <ServiceHeader
        title="SYSLOG"
        hint="라우터·스위치·방화벽에 logging host 이 서버주소 를 설정하면 로그 메시지가 UDP 514로 와요. 시각은 장비의 시계(ntp server를 쓰면 실제 시각)예요."
        enabled={syslog.enabled}
        onToggle={(enabled) => save({ ...services, syslog: { ...syslog, enabled } })}
      />
      <div className="form-actions">
        <input className="mono" placeholder="검색 (메시지 또는 장비 IP)" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span className="muted">{syslog.entries.length}개 (최근 200개까지 보관)</span>
        <button className="btn" disabled={syslog.entries.length === 0} onClick={() => edit({ type: 'clear_syslog', device: device.id })}>
          모두 지우기
        </button>
      </div>
      <table className="list-table syslog-table">
          <thead>
            <tr>
              <th>받은 시각</th>
              <th>장비</th>
              <th>심각도</th>
              <th>메시지</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e, i) => (
              <tr key={`${e.time_ms}-${i}`}>
                <td className="mono">{new Date(e.time_ms).toLocaleString('ko-KR', { hour12: false })}</td>
                <td className="mono">{e.host}</td>
                <td className={`sev-${e.severity}`}>
                  {e.severity} {SEVERITY_NAMES[e.severity] ?? ''}
                </td>
                <td className="mono">{e.message}</td>
              </tr>
            ))}
            {entries.length === 0 && (
              <tr>
                <td colSpan={4} className="muted">
                  아직 받은 메시지가 없어요.
                </td>
              </tr>
            )}
          </tbody>
      </table>
    </>
  );
}

function ServiceHeader({ title, hint, enabled, onToggle }: { title: string; hint: string; enabled: boolean; onToggle: (on: boolean) => void }) {
  return (
    <div className="service-head">
      <div>
        <h3>{title}</h3>
        <p className="muted">{hint}</p>
      </div>
      <div className="onoff" role="radiogroup" aria-label={`${title} 서비스`}>
        <button type="button" className={enabled ? 'active' : ''} onClick={() => onToggle(true)}>
          On
        </button>
        <button type="button" className={!enabled ? 'active' : ''} onClick={() => onToggle(false)}>
          Off
        </button>
      </div>
    </div>
  );
}

// ----- a small form + table editor shared by the lists -------------------

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

type FieldDef = {
  key: string;
  label: string;
  kind?: 'text' | 'ip' | 'number';
  optional?: boolean;
  placeholder?: string;
};

type Row = Record<string, string | number | null>;

/**
 * Packet Tracer style list editing: fill the fields, then Add, or pick a
 * row, change it and Save, or Remove it.
 */
function ListEditor<T extends object>({
  items,
  fields,
  keyField,
  onChange,
  emptyText,
  defaults = {},
}: {
  items: T[];
  fields: FieldDef[];
  /** Adding an item with the same value here replaces the old one. */
  keyField: string;
  onChange: (items: T[]) => void;
  emptyText: string;
  defaults?: Record<string, string>;
}) {
  const blank = () => Object.fromEntries(fields.map((f) => [f.key, defaults[f.key] ?? '']));
  const [form, setForm] = useState<Record<string, string>>(blank);
  const [selected, setSelected] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const rows = items as unknown as Row[];

  const toItem = (): T | null => {
    const out: Row = {};
    for (const f of fields) {
      const value = (form[f.key] ?? '').trim();
      if (!value) {
        if (!f.optional) {
          setError(`${f.label}을(를) 입력하세요.`);
          return null;
        }
        out[f.key] = f.kind === 'number' ? 0 : null;
        continue;
      }
      if (f.kind === 'ip' && !IPV4.test(value)) {
        setError(`${f.label} 형식이 올바르지 않아요: ${value}`);
        return null;
      }
      if (f.kind === 'number') {
        const n = Number(value);
        if (!Number.isInteger(n) || n < 1 || n > 65535) {
          setError(`${f.label}은(는) 1~65535 사이의 숫자여야 해요.`);
          return null;
        }
        out[f.key] = n;
        continue;
      }
      out[f.key] = value;
    }
    setError(null);
    return out as unknown as T;
  };

  const add = () => {
    const item = toItem();
    if (!item) return;
    const key = (item as unknown as Row)[keyField];
    const next = [...items];
    const same = rows.findIndex((r) => r[keyField] === key);
    if (same >= 0) next[same] = item;
    else next.push(item);
    onChange(next);
    setForm(blank());
    setSelected(null);
  };

  const saveSelected = () => {
    if (selected === null) return;
    const item = toItem();
    if (!item) return;
    onChange(items.map((old, i) => (i === selected ? item : old)));
  };

  const remove = () => {
    if (selected === null) return;
    onChange(items.filter((_, i) => i !== selected));
    setSelected(null);
    setForm(blank());
  };

  const pick = (i: number) => {
    setSelected(i);
    setError(null);
    setForm(Object.fromEntries(fields.map((f) => [f.key, rows[i][f.key] === null ? '' : String(rows[i][f.key])])));
  };

  return (
    <div className="list-editor">
      <div className="list-form">
        {fields.map((f) => (
          <label key={f.key}>
            <span>{f.label}</span>
            <input
              className={f.kind === 'ip' || f.kind === 'number' ? 'mono' : undefined}
              value={form[f.key] ?? ''}
              placeholder={f.placeholder}
              spellCheck={false}
              autoComplete="off"
              onChange={(e) => setForm({ ...form, [f.key]: e.target.value })}
              onKeyDown={(e) => e.key === 'Enter' && (selected === null ? add() : saveSelected())}
            />
          </label>
        ))}
      </div>
      <div className="form-actions">
        <button type="button" className="btn primary" onClick={add}>
          추가
        </button>
        <button type="button" className="btn" onClick={saveSelected} disabled={selected === null}>
          저장
        </button>
        <button type="button" className="btn" onClick={remove} disabled={selected === null}>
          삭제
        </button>
        {error && <span className="state down">{error}</span>}
      </div>
      <table className="list-table">
        <thead>
          <tr>
            <th>No.</th>
            {fields.map((f) => (
              <th key={f.key}>{f.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={fields.length + 1} className="muted">
                {emptyText}
              </td>
            </tr>
          )}
          {rows.map((r, i) => (
            <tr key={i} className={selected === i ? 'selected' : undefined} onClick={() => pick(i)}>
              <td>{i}</td>
              {fields.map((f) => (
                <td key={f.key} className={f.kind === 'ip' || f.kind === 'number' ? 'mono' : undefined}>
                  {r[f.key] === null || r[f.key] === '' ? '—' : String(r[f.key])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ----- the four services ---------------------------------------------------

function DnsSection({ services, save }: SectionProps) {
  const dns = services.dns;
  return (
    <>
      <ServiceHeader
        title="DNS"
        hint="이름을 IP 주소로 바꿔 줘요. PC의 DNS 서버를 이 서버 주소로 두고 nslookup·ping 이름·웹 브라우저로 확인하세요."
        enabled={dns.enabled}
        onToggle={(enabled) => save({ ...services, dns: { ...dns, enabled } })}
      />
      <ListEditor
        items={dns.records}
        keyField="name"
        fields={[
          { key: 'name', label: '이름', placeholder: '예: www.topolio.lab' },
          { key: 'address', label: '주소 (A 레코드)', kind: 'ip', placeholder: '예: 192.168.1.20' },
        ]}
        emptyText="레코드가 없어요."
        onChange={(records) => save({ ...services, dns: { ...dns, records } })}
      />
    </>
  );
}

function DhcpSection({ services, save, ownIp }: SectionProps & { ownIp: string | null }) {
  const dhcp = services.dhcp;
  return (
    <>
      <ServiceHeader
        title="DHCP"
        hint={`같은 네트워크의 PC에 주소를 나눠 줘요. 서버 자신의 서브넷(${ownIp ?? 'IP 설정 필요'})에 속한 풀만 쓰여요.`}
        enabled={dhcp.enabled}
        onToggle={(enabled) => save({ ...services, dhcp: { ...dhcp, enabled } })}
      />
      <ListEditor
        items={dhcp.pools}
        keyField="name"
        defaults={{ max_users: '50', mask: '255.255.255.0' }}
        fields={[
          { key: 'name', label: '풀 이름' },
          { key: 'default_gateway', label: '기본 게이트웨이', kind: 'ip', optional: true },
          { key: 'dns_server', label: 'DNS 서버', kind: 'ip', optional: true },
          { key: 'start_ip', label: '시작 IP', kind: 'ip' },
          { key: 'mask', label: '서브넷 마스크', kind: 'ip' },
          { key: 'max_users', label: '최대 사용자 수', kind: 'number' },
        ]}
        emptyText="풀이 없어요."
        onChange={(pools) => save({ ...services, dhcp: { ...dhcp, pools } })}
      />
      <h4>할당된 주소</h4>
      <table className="list-table">
        <thead>
          <tr>
            <th>IP 주소</th>
            <th>MAC</th>
            <th>풀</th>
          </tr>
        </thead>
        <tbody>
          {dhcp.leases.length === 0 && (
            <tr>
              <td colSpan={3} className="muted">
                아직 할당된 주소가 없어요.
              </td>
            </tr>
          )}
          {dhcp.leases.map((l) => (
            <tr key={l.mac}>
              <td className="mono">{l.ip}</td>
              <td className="mono">{l.mac}</td>
              <td>{l.pool}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

const PAGE_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/;

function HttpSection({ services, save }: SectionProps) {
  const http = services.http;
  const [current, setCurrent] = useState<string | null>(http.pages[0]?.name ?? null);
  const page = http.pages.find((p) => p.name === current) ?? null;
  const [draft, setDraft] = useState(page?.content ?? '');
  const [newName, setNewName] = useState('');
  const [error, setError] = useState<string | null>(null);

  // Show the saved text when another file is picked or it changes elsewhere.
  useEffect(() => setDraft(page?.content ?? ''), [current, page?.content]);

  const setPages = (pages: WebPage[]) => save({ ...services, http: { ...http, pages } });
  const create = () => {
    const name = newName.trim();
    if (!PAGE_NAME.test(name)) return setError('파일 이름은 영문, 숫자, . - _ 만 쓸 수 있어요. 예: about.html');
    if (http.pages.some((p) => p.name.toLowerCase() === name.toLowerCase())) return setError('이미 있는 파일이에요.');
    setError(null);
    setPages([...http.pages, { name, content: `<html>\n<head><title>${name}</title></head>\n<body>\n<h1>${name}</h1>\n</body>\n</html>\n` }]);
    setCurrent(name);
    setNewName('');
  };
  const dirty = page !== null && draft !== page.content;

  return (
    <>
      <ServiceHeader
        title="HTTP"
        hint="포트 80. PC의 웹 브라우저 탭에서 http://서버주소/파일이름 으로 열 수 있어요. / 는 index.html이에요."
        enabled={http.enabled}
        onToggle={(enabled) => save({ ...services, http: { ...http, enabled } })}
      />
      <div className="http-files">
        <div className="file-list">
          {http.pages.map((p) => (
            <button key={p.name} className={p.name === current ? 'active' : ''} onClick={() => setCurrent(p.name)}>
              {p.name}
            </button>
          ))}
          <div className="new-file">
            <input
              value={newName}
              placeholder="새 파일.html"
              spellCheck={false}
              onChange={(e) => setNewName(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && create()}
            />
            <button className="btn" onClick={create}>
              만들기
            </button>
          </div>
          {error && <p className="state down">{error}</p>}
        </div>
        <div className="file-editor">
          {page ? (
            <>
              <textarea className="mono" value={draft} spellCheck={false} onChange={(e) => setDraft(e.target.value)} />
              <div className="form-actions">
                <button
                  className="btn primary"
                  disabled={!dirty}
                  onClick={() => setPages(http.pages.map((p) => (p.name === page.name ? { ...p, content: draft } : p)))}
                >
                  저장
                </button>
                <button className="btn" disabled={!dirty} onClick={() => setDraft(page.content)}>
                  되돌리기
                </button>
                <button
                  className="btn"
                  onClick={() => {
                    setPages(http.pages.filter((p) => p.name !== page.name));
                    setCurrent(http.pages.find((p) => p.name !== page.name)?.name ?? null);
                  }}
                >
                  파일 삭제
                </button>
                <span className="muted">{dirty ? '저장하지 않은 변경이 있어요.' : `${new Blob([page.content]).size} bytes`}</span>
              </div>
            </>
          ) : (
            <p className="muted">파일을 만들거나 왼쪽에서 고르세요.</p>
          )}
        </div>
      </div>
    </>
  );
}

/** `2026-12-03T09:00:00` in the browser's time zone, for a datetime-local input. */
function localInput(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function NtpSection({ services, save }: SectionProps) {
  const ntp = services.ntp;
  const [now, setNow] = useState(() => Date.now());
  const [input, setInput] = useState<string | null>(null);

  // The server's clock keeps running: refresh the shown time every second.
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const serverTime = now + ntp.offset_ms;
  const setTime = () => {
    if (!input) return;
    const chosen = new Date(input).getTime();
    if (Number.isNaN(chosen)) return;
    save({ ...services, ntp: { ...ntp, offset_ms: chosen - Date.now() } });
    setInput(null);
  };

  return (
    <>
      <ServiceHeader
        title="NTP"
        hint="라우터에 ntp server 이 서버주소 를 설정하면 UDP 123으로 이 서버의 시각을 받아 시계를 맞춰요 (show clock, show ntp status)."
        enabled={ntp.enabled}
        onToggle={(enabled) => save({ ...services, ntp: { ...ntp, enabled } })}
      />
      <div className="ntp-clock">
        <span className="muted">서버 시각</span>
        <strong className="mono">{new Date(serverTime).toLocaleString('ko-KR', { hour12: false })}</strong>
        <span className="muted mono">UTC {new Date(serverTime).toISOString().replace('T', ' ').slice(0, 19)}</span>
        {ntp.offset_ms === 0 ? (
          <span className="state up">이 컴퓨터 시각과 같음</span>
        ) : (
          <span className="state blocking">이 컴퓨터 시각과 {Math.round(ntp.offset_ms / 1000).toLocaleString()}초 차이</span>
        )}
      </div>
      <div className="form-actions">
        <input
          type="datetime-local"
          step="1"
          className="mono"
          value={input ?? localInput(serverTime)}
          onFocus={() => setInput(localInput(serverTime))}
          onChange={(e) => setInput(e.target.value)}
        />
        <button className="btn primary" onClick={setTime} disabled={input === null}>
          이 시각으로 설정
        </button>
        <button className="btn" onClick={() => save({ ...services, ntp: { ...ntp, offset_ms: 0 } })} disabled={ntp.offset_ms === 0}>
          컴퓨터 시각으로 되돌리기
        </button>
      </div>
    </>
  );
}
