import type { CableChoice } from '../api/protocol';
import { DEVICE_INFO, DEVICE_KINDS } from '../lib/devices';
import { useEditor } from '../store/editor';
import { DEVICE_DRAG_TYPE } from './Canvas';
import { Icon } from './Icon';
import { DeviceIcon } from './icons/DeviceIcon';

const CABLES: { cable: CableChoice; label: string; title: string }[] = [
  { cable: 'auto', label: '자동', title: '장치에 맞는 케이블을 자동으로 선택' },
  { cable: 'straight', label: '스트레이트', title: '구리 스트레이트 케이블 (스위치↔라우터, 스위치↔PC)' },
  { cable: 'crossover', label: '크로스오버', title: '구리 크로스오버 케이블 (같은 종류끼리, 라우터↔PC)' },
  { cable: 'console', label: '콘솔', title: '콘솔(롤오버) 케이블: PC의 RS 232 ↔ 장비의 Console 포트. PC의 Terminal 탭에서 장비 CLI를 써요' },
];

/** Device and cable picker at the bottom of the canvas. */
export function Palette() {
  const tool = useEditor((s) => s.tool);
  const setTool = useEditor((s) => s.setTool);

  return (
    <footer className="palette">
      <div className="palette-group">
        <div className="palette-title">장치</div>
        <div className="palette-items">
          {DEVICE_KINDS.map((kind) => {
            const info = DEVICE_INFO[kind];
            const active = tool.kind === 'place' && tool.device === kind;
            return (
              <button
                key={kind}
                className={`palette-item ${active ? 'active' : ''}`}
                draggable
                onDragStart={(e) => e.dataTransfer.setData(DEVICE_DRAG_TYPE, kind)}
                onClick={() => setTool({ kind: 'place', device: kind })}
                title={info.title}
              >
                <DeviceIcon kind={kind} size={36} tile={false} />
                <span>{info.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="palette-divider" />

      <div className="palette-group">
        <div className="palette-title">메모</div>
        <div className="palette-items">
          <button
            className={`palette-item ${tool.kind === 'note' ? 'active' : ''}`}
            onClick={() => setTool({ kind: 'note' })}
            title="캔버스에 글을 쓸 수 있는 텍스트 메모"
          >
            <DeviceIcon kind="note" size={36} tile={false} />
            <span>텍스트</span>
          </button>
        </div>
      </div>

      <div className="palette-divider" />

      <div className="palette-group">
        <div className="palette-title">연결</div>
        <div className="palette-items">
          {CABLES.map((c) => (
            <button
              key={c.cable}
              className={`palette-item ${tool.kind === 'cable' && tool.cable === c.cable ? 'active' : ''}`}
              onClick={() => setTool({ kind: 'cable', cable: c.cable })}
              title={c.title}
            >
              <CableIcon cable={c.cable} />
              <span>{c.label}</span>
            </button>
          ))}
        </div>
      </div>
    </footer>
  );
}

function CableIcon({ cable }: { cable: CableChoice }) {
  if (cable === 'auto') return <Icon name="bolt" size={30} />;
  if (cable === 'console') {
    return (
      <svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true">
        <path d="M4 26 C 12 26, 10 4, 26 4" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
      </svg>
    );
  }
  return (
    <svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true">
      <line
        x1="4"
        y1="26"
        x2="26"
        y2="4"
        stroke="currentColor"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeDasharray={cable === 'crossover' ? '4 4' : undefined}
      />
    </svg>
  );
}
