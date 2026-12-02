import { useEffect, useRef, useState } from 'react';
import { GRID_SIZES, NODE_SIZE_MAX, NODE_SIZE_MIN, useSettings } from '../store/settings';
import { Icon } from './Icon';

/**
 * Display settings, opened from the gear button in the top bar. Frequently
 * used toggles (grid snap, port labels) also have buttons on the canvas
 * toolbar; this panel is the one place that lists everything.
 */
export function SettingsButton() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <div className="settings" ref={ref}>
      <button
        className={`icon-btn ${open ? 'active' : ''}`}
        onClick={() => setOpen(!open)}
        title="보기 설정"
        aria-label="보기 설정"
        aria-expanded={open}
        aria-haspopup="dialog"
      >
        <Icon name="settings" size={22} />
      </button>
      {open && <SettingsPanel />}
    </div>
  );
}

function SettingsPanel() {
  const s = useSettings();

  return (
    <div className="settings-panel" role="dialog" aria-label="보기 설정">
      <h3>보기 설정</h3>

      <div className="setting">
        <label htmlFor="node-size">노드 크기</label>
        <div className="setting-control">
          <input
            id="node-size"
            type="range"
            min={NODE_SIZE_MIN}
            max={NODE_SIZE_MAX}
            step={4}
            value={s.nodeSize}
            onChange={(e) => s.update({ nodeSize: Number(e.target.value) })}
          />
          <span className="value">{s.nodeSize}px</span>
        </div>
      </div>

      <ToggleRow
        id="show-grid"
        label="배경 격자 표시"
        checked={s.showGrid}
        onChange={(v) => s.update({ showGrid: v })}
      />

      <ToggleRow
        id="snap"
        label="격자에 맞춰 이동"
        hint="장치를 놓거나 옮길 때 격자점에 붙여요. 단축키 G"
        checked={s.snapToGrid}
        onChange={(v) => s.update({ snapToGrid: v })}
      />

      <div className="setting">
        <label htmlFor="grid-size">격자 간격</label>
        <div className="setting-control">
          <select id="grid-size" value={s.gridSize} onChange={(e) => s.update({ gridSize: Number(e.target.value) })}>
            {GRID_SIZES.map((g) => (
              <option key={g} value={g}>
                {g}px
              </option>
            ))}
          </select>
        </div>
      </div>

      <ToggleRow
        id="port-labels"
        label="포트 이름 표시"
        checked={s.showPortLabels}
        onChange={(v) => s.update({ showPortLabels: v })}
      />

      <ToggleRow
        id="animate"
        label="패킷 애니메이션"
        checked={s.animate}
        onChange={(v) => s.update({ animate: v })}
      />

      <button className="btn btn-quiet" onClick={s.reset}>
        기본값으로
      </button>
    </div>
  );
}

function ToggleRow(props: { id: string; label: string; hint?: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="setting">
      <div>
        <label htmlFor={props.id}>{props.label}</label>
        {props.hint && <p className="setting-hint">{props.hint}</p>}
      </div>
      <label className="switch">
        <input
          id={props.id}
          type="checkbox"
          role="switch"
          checked={props.checked}
          onChange={(e) => props.onChange(e.target.checked)}
        />
        <span className="track" />
      </label>
    </div>
  );
}
