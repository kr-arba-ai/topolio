import { useState } from 'react';
import type { DeviceView, SnmpOp } from '../api/protocol';
import { useEditor } from '../store/editor';

/**
 * A PC's MIB browser: an SNMP v2c manager. Each request travels through the
 * simulated network as UDP 161 packets to the agent (a router, switch or
 * firewall with `snmp-server community`), and the varbinds of the answer are
 * listed here. Nothing leaves the simulation.
 */

/** Objects the simulated agents know, indented by depth. */
const TREE: { name: string; oid: string; depth: number; leaf?: boolean }[] = [
  { name: 'system', oid: '1.3.6.1.2.1.1', depth: 0 },
  { name: 'sysDescr', oid: '1.3.6.1.2.1.1.1', depth: 1, leaf: true },
  { name: 'sysObjectID', oid: '1.3.6.1.2.1.1.2', depth: 1, leaf: true },
  { name: 'sysUpTime', oid: '1.3.6.1.2.1.1.3', depth: 1, leaf: true },
  { name: 'sysContact', oid: '1.3.6.1.2.1.1.4', depth: 1, leaf: true },
  { name: 'sysName', oid: '1.3.6.1.2.1.1.5', depth: 1, leaf: true },
  { name: 'sysLocation', oid: '1.3.6.1.2.1.1.6', depth: 1, leaf: true },
  { name: 'sysServices', oid: '1.3.6.1.2.1.1.7', depth: 1, leaf: true },
  { name: 'interfaces', oid: '1.3.6.1.2.1.2', depth: 0 },
  { name: 'ifNumber', oid: '1.3.6.1.2.1.2.1', depth: 1, leaf: true },
  { name: 'ifTable', oid: '1.3.6.1.2.1.2.2', depth: 1 },
  { name: 'ifIndex', oid: '1.3.6.1.2.1.2.2.1.1', depth: 2 },
  { name: 'ifDescr', oid: '1.3.6.1.2.1.2.2.1.2', depth: 2 },
  { name: 'ifType', oid: '1.3.6.1.2.1.2.2.1.3', depth: 2 },
  { name: 'ifMtu', oid: '1.3.6.1.2.1.2.2.1.4', depth: 2 },
  { name: 'ifSpeed', oid: '1.3.6.1.2.1.2.2.1.5', depth: 2 },
  { name: 'ifPhysAddress', oid: '1.3.6.1.2.1.2.2.1.6', depth: 2 },
  { name: 'ifAdminStatus', oid: '1.3.6.1.2.1.2.2.1.7', depth: 2 },
  { name: 'ifOperStatus', oid: '1.3.6.1.2.1.2.2.1.8', depth: 2 },
  { name: 'ip', oid: '1.3.6.1.2.1.4', depth: 0 },
  { name: 'ipForwarding', oid: '1.3.6.1.2.1.4.1', depth: 1, leaf: true },
  { name: 'ipAddrTable', oid: '1.3.6.1.2.1.4.20', depth: 1 },
  { name: 'ipAdEntAddr', oid: '1.3.6.1.2.1.4.20.1.1', depth: 2 },
  { name: 'ipAdEntIfIndex', oid: '1.3.6.1.2.1.4.20.1.2', depth: 2 },
  { name: 'ipAdEntNetMask', oid: '1.3.6.1.2.1.4.20.1.3', depth: 2 },
];

const OPS: { op: SnmpOp; label: string }[] = [
  { op: 'get', label: 'Get' },
  { op: 'get_next', label: 'Get Next' },
  { op: 'get_bulk', label: 'Get Bulk' },
  { op: 'walk', label: 'Walk' },
  { op: 'set', label: 'Set' },
];

export function MibBrowser({ device }: { device: DeviceView }) {
  const state = useEditor((s) => s.mib[device.id]);
  const [target, setTarget] = useState('');
  const [community, setCommunity] = useState('public');
  const [op, setOp] = useState<SnmpOp>('walk');
  const [oid, setOid] = useState('system');
  const [value, setValue] = useState('');
  const [problem, setProblem] = useState<string | null>(null);
  const loading = state?.loading ?? false;
  const result = state?.result ?? null;

  /** Picking an object: a scalar gets `.0` for Get/Set, a table is walked. */
  const pick = (entry: (typeof TREE)[number]) => {
    if (entry.leaf && (op === 'get' || op === 'set')) {
      setOid(`${entry.name}.0`);
    } else {
      setOid(entry.name);
      if (!entry.leaf && (op === 'get' || op === 'set')) setOp('walk');
    }
  };

  const send = () => {
    const ip = target.trim();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
      setProblem('에이전트 IP 주소를 입력하세요. (예: 192.168.1.1)');
      return;
    }
    if (!oid.trim()) {
      setProblem('OID를 입력하세요.');
      return;
    }
    if (op === 'set' && !value.trim()) {
      setProblem('Set할 값을 입력하세요.');
      return;
    }
    setProblem(null);
    useEditor.getState().snmpRequest(device.id, {
      target: ip,
      community: community.trim(),
      op,
      oid: oid.trim(),
      value: op === 'set' ? value : null,
    });
  };

  const onEnter = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !loading) send();
  };
  const selected = oid.replace(/\.0$/, '');

  return (
    <div className="mib">
      <div className="mib-form">
        <label>
          <span>에이전트 주소</span>
          <input className="mono" value={target} placeholder="192.168.1.1" spellCheck={false}
            onChange={(e) => setTarget(e.target.value)} onKeyDown={onEnter} />
        </label>
        <label>
          <span>커뮤니티</span>
          <input className="mono" value={community} spellCheck={false}
            onChange={(e) => setCommunity(e.target.value)} onKeyDown={onEnter} />
        </label>
        <label>
          <span>OID</span>
          <input className="mono" value={oid} placeholder="sysName.0" spellCheck={false}
            onChange={(e) => setOid(e.target.value)} onKeyDown={onEnter} />
        </label>
        <label>
          <span>작업</span>
          <select value={op} onChange={(e) => setOp(e.target.value as SnmpOp)}>
            {OPS.map((o) => (
              <option key={o.op} value={o.op}>{o.label}</option>
            ))}
          </select>
        </label>
        {op === 'set' && (
          <label>
            <span>새 값 (숫자는 INTEGER, 그 외는 문자열)</span>
            <input className="mono" value={value} spellCheck={false}
              onChange={(e) => setValue(e.target.value)} onKeyDown={onEnter} />
          </label>
        )}
        <button className="btn primary" onClick={send} disabled={loading}>
          {loading ? '요청 중…' : '보내기'}
        </button>
      </div>
      {problem && <div className="mib-error">{problem}</div>}
      <div className="mib-body">
        <div className="mib-tree">
          {TREE.map((entry) => (
            <button
              key={entry.oid}
              className={entry.name === selected ? 'active' : undefined}
              style={{ paddingLeft: 8 + entry.depth * 14 }}
              title={entry.oid}
              onClick={() => pick(entry)}
            >
              {entry.leaf || entry.depth === 2 ? entry.name : `▸ ${entry.name}`}
            </button>
          ))}
        </div>
        <div className="mib-results">
          {result?.error && <div className="mib-error">{result.error}</div>}
          {result && !result.error && result.rows.length === 0 && (
            <div className="terminal-empty">응답에 값이 없어요.</div>
          )}
          {!result && !loading && (
            <div className="terminal-empty">
              왼쪽에서 객체를 고르거나 OID를 입력하고 보내기를 누르세요. 요청은 시뮬레이션 안의 UDP 161 패킷으로 전달돼요.
            </div>
          )}
          {result && result.rows.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>이름</th>
                  <th>OID</th>
                  <th>값</th>
                </tr>
              </thead>
              <tbody>
                {result.rows.map((row, i) => (
                  <tr key={`${row.oid}-${i}`}>
                    <td className="mono">{row.name}</td>
                    <td className="mono">{row.oid}</td>
                    <td className="mono">{row.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
