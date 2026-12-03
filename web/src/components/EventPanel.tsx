import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { formatTime, kindColor } from '../lib/packets';
import { KNOWN_PACKET_KINDS, useEditor } from '../store/editor';
import { ANIM_SPEEDS, EVENTS_MAX_WIDTH, EVENTS_MIN_WIDTH, useSettings } from '../store/settings';
import { Icon } from './Icon';

/** Height of one row of the list in px (fixed in app.css). */
const ROW_HEIGHT = 28;
/** Extra rows drawn above and below the visible ones. */
const OVERSCAN = 10;

/**
 * Packet event list. Events accumulate in the browser only; the server
 * streams them and forgets them.
 */
export function EventPanel() {
  const events = useEditor((s) => s.events);
  const hiddenKinds = useEditor((s) => s.hiddenKinds);
  const capture = useSettings((s) => s.capture);
  const width = useSettings((s) => s.eventsWidth);
  const animate = useSettings((s) => s.animate);
  const animSpeed = useSettings((s) => s.animSpeed);
  const speedStep = nearestStep(animSpeed);
  const startResize = useWidthDrag();
  const selectedId = useEditor((s) => s.selectedEventId);
  const topology = useEditor((s) => s.topology);
  const { toggleKind, showAllKinds, clearEvents, selectEvent, setCapture } = useEditor.getState();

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
  const [scroll, setScroll] = useState({ top: 0, height: 600 });
  useLayoutEffect(() => {
    const el = listRef.current;
    if (!el) return;
    if (pinned.current) el.scrollTop = el.scrollHeight;
    setScroll({ top: el.scrollTop, height: el.clientHeight });
  }, [visible.length]);
  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setScroll({ top: el.scrollTop, height: el.clientHeight }));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const first = Math.max(0, Math.floor(scroll.top / ROW_HEIGHT) - OVERSCAN);
  const last = Math.min(visible.length, Math.ceil((scroll.top + scroll.height) / ROW_HEIGHT) + OVERSCAN);

  return (
    <aside className="events" style={{ width }}>
      <div className="events-resizer" title="끌어서 폭 조절" onMouseDown={startResize} />
      <div className="events-head">
        <h2>
          <Icon name="swap_horiz" />
          패킷 이벤트
          <span className="count">{visible.length}</span>
        </h2>
        <label className="switch" title="끄면 패킷을 기록하지 않아요 (서버도 패킷을 보내지 않음)">
          <input type="checkbox" checked={capture} onChange={(e) => setCapture(e.target.checked)} />
          <span className="track" />
          패킷 캡처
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

      <div className="anim-speed" title={animate ? '패킷 애니메이션 속도' : '설정에서 패킷 애니메이션이 꺼져 있어요'}>
        <Icon name="speed" size={18} />
        <span>애니메이션 속도</span>
        <input
          type="range"
          min={0}
          max={ANIM_SPEEDS.length - 1}
          step={1}
          value={speedStep}
          disabled={!animate}
          onChange={(e) => useSettings.getState().update({ animSpeed: ANIM_SPEEDS[Number(e.target.value)] })}
          onDoubleClick={() => useSettings.getState().update({ animSpeed: 1 })}
        />
        <span className="value mono">{ANIM_SPEEDS[speedStep]}×</span>
      </div>

      <div
        className="event-list"
        ref={listRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
          setScroll({ top: el.scrollTop, height: el.clientHeight });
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
            {/* Only the rows in view are drawn; spacers stand in for the rest. */}
            {first > 0 && <tr className="spacer" style={{ height: first * ROW_HEIGHT }} />}
            {visible.slice(first, last).map((e) => (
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
            {last < visible.length && <tr className="spacer" style={{ height: (visible.length - last) * ROW_HEIGHT }} />}
          </tbody>
        </table>
        {visible.length === 0 && (
          <p className="events-empty">
            {capture ? '장치끼리 ping을 보내면 여기에 패킷이 쌓여요.' : '패킷 캡처가 꺼져 있어요. 켜면 이때부터 패킷이 쌓여요.'}
          </p>
        )}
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

/** Index of the slider step closest to a saved speed. */
function nearestStep(speed: number): number {
  let best = 0;
  ANIM_SPEEDS.forEach((s, i) => {
    if (Math.abs(s - speed) < Math.abs(ANIM_SPEEDS[best] - speed)) best = i;
  });
  return best;
}

/**
 * Dragging the panel's left edge sets its width. The panel sits at the
 * right of the window, so the width is the distance from the mouse to the
 * window's right edge. It is saved with the other display settings.
 */
function useWidthDrag(): (e: React.MouseEvent) => void {
  const [dragging, setDragging] = useState(false);
  useEffect(() => {
    if (!dragging) return;
    const onMove = (e: MouseEvent) => {
      const width = Math.round(window.innerWidth - e.clientX);
      const clamped = Math.min(EVENTS_MAX_WIDTH, Math.max(EVENTS_MIN_WIDTH, width));
      useSettings.getState().update({ eventsWidth: clamped });
    };
    const onUp = () => setDragging(false);
    document.body.classList.add('resizing-columns');
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      document.body.classList.remove('resizing-columns');
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, [dragging]);
  return (e) => {
    if (e.button !== 0) return;
    e.preventDefault(); // no text selection while dragging
    setDragging(true);
  };
}
