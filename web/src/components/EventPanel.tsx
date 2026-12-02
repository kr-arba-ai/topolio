import { useEffect, useMemo, useRef } from 'react';
import { formatTime, kindColor } from '../lib/packets';
import { KNOWN_PACKET_KINDS, useEditor } from '../store/editor';
import { useSettings } from '../store/settings';
import { Icon } from './Icon';

/**
 * Packet event list. Events accumulate in the browser only; the server
 * streams them and forgets them.
 */
export function EventPanel() {
  const events = useEditor((s) => s.events);
  const hiddenKinds = useEditor((s) => s.hiddenKinds);
  const animate = useSettings((s) => s.animate);
  const updateSettings = useSettings((s) => s.update);
  const selectedId = useEditor((s) => s.selectedEventId);
  const topology = useEditor((s) => s.topology);
  const { toggleKind, showAllKinds, clearEvents, selectEvent } = useEditor.getState();

  const names = useMemo(() => new Map(topology?.devices.map((d) => [d.id, d.name]) ?? []), [topology]);
  const kinds = useMemo(() => {
    const all = new Set(KNOWN_PACKET_KINDS);
    for (const e of events) all.add(e.kind);
    return [...all];
  }, [events]);
  const visible = useMemo(() => events.filter((e) => !hiddenKinds.includes(e.kind)), [events, hiddenKinds]);
  const selected = events.find((e) => e.id === selectedId) ?? null;

  // Keep the list pinned to the newest event unless the user scrolled up.
  const listRef = useRef<HTMLDivElement>(null);
  const pinned = useRef(true);
  useEffect(() => {
    const el = listRef.current;
    if (el && pinned.current) el.scrollTop = el.scrollHeight;
  }, [visible.length]);

  return (
    <aside className="events">
      <div className="events-head">
        <h2>
          <Icon name="swap_horiz" />
          패킷 이벤트
          <span className="count">{visible.length}</span>
        </h2>
        <label className="switch" title="케이블 위로 패킷이 움직이는 애니메이션">
          <input type="checkbox" checked={animate} onChange={(e) => updateSettings({ animate: e.target.checked })} />
          <span className="track" />
          애니메이션
        </label>
        <button className="icon-btn" title="목록 지우기" onClick={clearEvents}>
          <Icon name="delete_sweep" />
        </button>
      </div>

      <div className="filters">
        <button className={`chip ${hiddenKinds.length === 0 ? 'on' : ''}`} onClick={showAllKinds}>
          전체
        </button>
        {kinds.map((k) => (
          <button
            key={k}
            className={`chip ${hiddenKinds.includes(k) ? '' : 'on'}`}
            style={{ '--kind': kindColor(k) } as React.CSSProperties}
            onClick={() => toggleKind(k)}
          >
            <span className="swatch" />
            {k}
          </button>
        ))}
      </div>

      <div
        className="event-list"
        ref={listRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
      >
        <table>
          <thead>
            <tr>
              <th>시간(초)</th>
              <th>출발</th>
              <th>도착</th>
              <th>종류</th>
              <th>정보</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((e) => (
              <tr
                key={e.id}
                className={e.id === selectedId ? 'selected' : ''}
                onClick={() => selectEvent(e.id === selectedId ? null : e.id)}
              >
                <td className="mono">{formatTime(e.time_ms)}</td>
                <td>{names.get(e.from_device) ?? `#${e.from_device}`}</td>
                <td>{names.get(e.to_device) ?? `#${e.to_device}`}</td>
                <td>
                  <span className="kind" style={{ background: kindColor(e.kind) }}>
                    {e.kind}
                  </span>
                </td>
                <td className="summary" title={e.summary}>
                  {e.summary}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {visible.length === 0 && <p className="events-empty">라우터끼리 ping을 보내면 여기에 패킷이 쌓여요.</p>}
      </div>

      {selected && (
        <div className="event-detail">
          <div className="detail-head">
            <strong>#{selected.id}</strong>
            <span>
              {names.get(selected.from_device)} {selected.from_iface} → {names.get(selected.to_device)} {selected.to_iface}
            </span>
            <button className="icon-btn" onClick={() => selectEvent(null)} title="닫기">
              <Icon name="close" size={18} />
            </button>
          </div>
          {selected.layers.map((layer) => (
            <section key={layer.name} className="layer">
              <h3>{layer.name}</h3>
              <dl>
                {layer.fields.map(([k, v]) => (
                  <div key={k}>
                    <dt>{k}</dt>
                    <dd className="mono">{v}</dd>
                  </div>
                ))}
              </dl>
            </section>
          ))}
        </div>
      )}
    </aside>
  );
}
