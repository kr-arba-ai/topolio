import type { CableChoice } from '../api/protocol';
import { useEditor } from '../store/editor';
import { DEVICE_DRAG_TYPE } from './Canvas';
import { Icon } from './Icon';

const CABLES: { cable: CableChoice; label: string; title: string }[] = [
  { cable: 'auto', label: '자동', title: '장치에 맞는 케이블을 자동으로 선택' },
  { cable: 'straight', label: '스트레이트', title: '구리 스트레이트 케이블 (라우터↔스위치)' },
  { cable: 'crossover', label: '크로스오버', title: '구리 크로스오버 케이블 (라우터↔라우터)' },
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
          <button
            className={`palette-item ${tool.kind === 'place' ? 'active' : ''}`}
            draggable
            onDragStart={(e) => e.dataTransfer.setData(DEVICE_DRAG_TYPE, 'router')}
            onClick={() => setTool({ kind: 'place', device: 'router' })}
            title="라우터 NR-1000 (기가비트 이더넷 3포트)"
          >
            <Icon name="router" size={30} />
            <span>라우터</span>
          </button>
          <button className="palette-item" disabled title="다음 단계에서 추가 예정">
            <Icon name="device_hub" size={30} />
            <span>스위치</span>
          </button>
          <button className="palette-item" disabled title="다음 단계에서 추가 예정">
            <Icon name="computer" size={30} />
            <span>PC</span>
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
