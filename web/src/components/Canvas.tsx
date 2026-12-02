import { useEffect, useRef, useState } from 'react';
import type { DeviceView, LinkView } from '../api/protocol';
import { along, alongOffset, type Point, svgPoint } from '../lib/geometry';
import { useEditor } from '../store/editor';
import { Icon } from './Icon';
import { InterfaceMenu } from './InterfaceMenu';
import { PacketLayer } from './PacketLayer';

const NODE = 64; // device tile size
const DRAG_THRESHOLD = 3;
export const DEVICE_DRAG_TYPE = 'application/x-netsim-device';

interface Drag {
  id: number;
  start: Point;
  offset: Point;
  pos: Point;
  moved: boolean;
}

interface MenuState {
  device: DeviceView;
  screen: Point;
}

/**
 * The topology canvas. Interaction follows the usual simulator pattern:
 * pick a device in the palette and click to place it; pick a cable, click
 * a device, choose a port, click the other device, choose its port.
 */
export function Canvas() {
  const svgRef = useRef<SVGSVGElement>(null);
  const topology = useEditor((s) => s.topology);
  const tool = useEditor((s) => s.tool);
  const selection = useEditor((s) => s.selection);
  const showPortLabels = useEditor((s) => s.showPortLabels);
  const { edit, setTool, select, openConsole, togglePortLabels } = useEditor.getState();

  const [drag, setDrag] = useState<Drag | null>(null);
  const [mouse, setMouse] = useState<Point | null>(null);
  const [menu, setMenu] = useState<MenuState | null>(null);

  const devices = topology?.devices ?? [];
  const links = topology?.links ?? [];

  const position = (d: DeviceView): Point => (drag?.id === d.id ? drag.pos : { x: d.x, y: d.y });
  const positions = new Map(devices.map((d) => [d.id, position(d)]));

  // Esc cancels the current tool, Delete removes the selection.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const typing = (e.target as HTMLElement).closest('input, textarea');
      if (typing) return;
      const s = useEditor.getState();
      if (e.key === 'Escape') {
        setMenu(null);
        s.setTool({ kind: 'select' });
      } else if ((e.key === 'Delete' || e.key === 'Backspace') && s.selection) {
        if (s.selection.kind === 'device') s.edit({ type: 'delete_device', id: s.selection.id });
        else s.edit({ type: 'delete_link', id: s.selection.id });
        s.select(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const toSvg = (e: { clientX: number; clientY: number }) => svgPoint(svgRef.current!, e.clientX, e.clientY);

  // ----- background ------------------------------------------------------

  const onBackgroundClick = (e: React.MouseEvent) => {
    setMenu(null);
    if (tool.kind === 'place') {
      const p = toSvg(e);
      edit({ type: 'add_device', kind: tool.device, x: p.x, y: p.y });
      if (!e.ctrlKey) setTool({ kind: 'select' }); // hold Ctrl to place several
    } else if (tool.kind === 'select') {
      select(null);
    }
  };

  const onMouseMove = (e: React.MouseEvent) => {
    const p = toSvg(e);
    if (tool.kind === 'cable' && tool.from) setMouse(p);
    if (!drag) return;
    const moved = drag.moved || Math.hypot(e.clientX - drag.start.x, e.clientY - drag.start.y) > DRAG_THRESHOLD;
    setDrag({ ...drag, moved, pos: { x: p.x - drag.offset.x, y: p.y - drag.offset.y } });
  };

  const onMouseUp = () => {
    if (drag?.moved) edit({ type: 'move_device', id: drag.id, x: drag.pos.x, y: drag.pos.y });
    setDrag(null);
  };

  const onDrop = (e: React.DragEvent) => {
    const kind = e.dataTransfer.getData(DEVICE_DRAG_TYPE);
    if (kind !== 'router') return;
    e.preventDefault();
    const p = toSvg(e);
    edit({ type: 'add_device', kind, x: p.x, y: p.y });
  };

  // ----- devices ---------------------------------------------------------

  const onDeviceMouseDown = (e: React.MouseEvent, d: DeviceView) => {
    if (tool.kind !== 'select' || e.button !== 0) return;
    const p = toSvg(e);
    setDrag({ id: d.id, start: { x: e.clientX, y: e.clientY }, offset: { x: p.x - d.x, y: p.y - d.y }, pos: { x: d.x, y: d.y }, moved: false });
  };

  const onDeviceClick = (e: React.MouseEvent, d: DeviceView) => {
    e.stopPropagation();
    switch (tool.kind) {
      case 'delete':
        edit({ type: 'delete_device', id: d.id });
        break;
      case 'cable':
        if (tool.from?.device === d.id) return;
        setMenu({ device: d, screen: { x: e.clientX, y: e.clientY } });
        break;
      case 'select':
        select({ kind: 'device', id: d.id });
        break;
    }
  };

  const onPickInterface = (iface: number) => {
    if (!menu || tool.kind !== 'cable') return;
    const end = { device: menu.device.id, iface };
    setMenu(null);
    if (!tool.from) {
      setTool({ ...tool, from: end });
      setMouse(positions.get(menu.device.id) ?? null);
    } else {
      edit({ type: 'connect', a: tool.from, b: end, cable: tool.cable });
      setTool({ kind: 'select' });
      setMouse(null);
    }
  };

  const onLinkClick = (e: React.MouseEvent, l: LinkView) => {
    e.stopPropagation();
    if (tool.kind === 'delete') edit({ type: 'delete_link', id: l.id });
    else if (tool.kind === 'select') select({ kind: 'link', id: l.id });
  };

  // ----- render ------------------------------------------------------------

  const rubberFrom = tool.kind === 'cable' && tool.from ? positions.get(tool.from.device) : undefined;

  return (
    <div className={`canvas-wrap tool-${tool.kind}`}>
      <svg
        ref={svgRef}
        className="canvas"
        onClick={onBackgroundClick}
        onMouseMove={onMouseMove}
        onMouseUp={onMouseUp}
        onMouseLeave={onMouseUp}
        onDragOver={(e) => e.preventDefault()}
        onDrop={onDrop}
        onContextMenu={(e) => {
          e.preventDefault();
          setMenu(null);
          setTool({ kind: 'select' });
        }}
      >
        <defs>
          <pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <circle cx="1" cy="1" r="1" className="grid-dot" />
          </pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#grid)" />

        <g>
          {links.map((l) => {
            const a = positions.get(l.a.device);
            const b = positions.get(l.b.device);
            if (!a || !b) return null;
            const selected = selection?.kind === 'link' && selection.id === l.id;
            return (
              <g key={l.id} className={`link ${selected ? 'selected' : ''}`} onClick={(e) => onLinkClick(e, l)}>
                <line className="link-hit" x1={a.x} y1={a.y} x2={b.x} y2={b.y} />
                <line
                  className={`link-line ${l.cable === 'crossover' ? 'crossover' : ''}`}
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                />
                <PortEnd at={a} toward={b} up={l.a.up} label={showPortLabels ? l.a.short_name : null} />
                <PortEnd at={b} toward={a} up={l.b.up} label={showPortLabels ? l.b.short_name : null} />
              </g>
            );
          })}
        </g>

        {rubberFrom && mouse && (
          <line
            className={`rubber ${tool.kind === 'cable' && tool.cable === 'crossover' ? 'crossover' : ''}`}
            x1={rubberFrom.x}
            y1={rubberFrom.y}
            x2={mouse.x}
            y2={mouse.y}
          />
        )}

        <g>
          {devices.map((d) => {
            const p = position(d);
            const selected = selection?.kind === 'device' && selection.id === d.id;
            return (
              <g
                key={d.id}
                className={`node ${selected ? 'selected' : ''}`}
                transform={`translate(${p.x} ${p.y})`}
                onMouseDown={(e) => onDeviceMouseDown(e, d)}
                onClick={(e) => onDeviceClick(e, d)}
                onDoubleClick={(e) => {
                  e.stopPropagation();
                  if (tool.kind === 'select') openConsole(d.id);
                }}
              >
                <title>{`${d.name} (${d.model})\nhostname: ${d.hostname}`}</title>
                <rect className="node-tile" x={-NODE / 2} y={-NODE / 2} width={NODE} height={NODE} rx={14} />
                <text className="node-icon" x={0} y={1}>
                  router
                </text>
                <text className="node-label" x={0} y={NODE / 2 + 18}>
                  {d.name}
                </text>
              </g>
            );
          })}
        </g>

        <PacketLayer positions={positions} />
      </svg>

      <div className="canvas-tools">
        <ToolButton icon="arrow_selector_tool" label="선택 (Esc)" active={tool.kind === 'select'} onClick={() => setTool({ kind: 'select' })} />
        <ToolButton icon="delete" label="삭제" active={tool.kind === 'delete'} onClick={() => setTool({ kind: 'delete' })} />
        <ToolButton icon="label" label="포트 이름 표시" active={showPortLabels} onClick={togglePortLabels} />
      </div>

      <div className="hint">{hintFor(tool, devices)}</div>

      {devices.length === 0 && (
        <div className="empty">
          <Icon name="router" size={40} />
          <p>아래 팔레트에서 라우터를 끌어다 놓거나, 클릭한 뒤 캔버스를 클릭하세요.</p>
        </div>
      )}

      {menu && (
        <InterfaceMenu
          device={menu.device}
          at={menu.screen}
          onPick={onPickInterface}
          onClose={() => setMenu(null)}
        />
      )}
    </div>
  );
}

/** Link-status dot and port name near one end of a cable. */
function PortEnd({ at, toward, up, label }: { at: Point; toward: Point; up: boolean; label: string | null }) {
  const dot = along(at, toward, 44);
  const text = alongOffset(at, toward, 66, -12);
  return (
    <>
      <circle className={`port-dot ${up ? 'up' : 'down'}`} cx={dot.x} cy={dot.y} r={5} />
      {label && (
        <text className="port-label" x={text.x} y={text.y}>
          {label}
        </text>
      )}
    </>
  );
}

function ToolButton(props: { icon: string; label: string; active: boolean; onClick: () => void }) {
  return (
    <button className={`tool-btn ${props.active ? 'active' : ''}`} title={props.label} onClick={props.onClick}>
      <Icon name={props.icon} />
    </button>
  );
}

function hintFor(tool: ReturnType<typeof useEditor.getState>['tool'], devices: DeviceView[]): string {
  switch (tool.kind) {
    case 'place':
      return '캔버스를 클릭해 라우터를 놓으세요. Ctrl을 누르고 클릭하면 여러 대를 놓을 수 있어요. (Esc: 취소)';
    case 'cable': {
      if (!tool.from) return '케이블을 연결할 첫 번째 장치를 클릭하고 포트를 고르세요. (Esc: 취소)';
      const name = devices.find((d) => d.id === tool.from?.device)?.name ?? '';
      return `${name}에서 시작했어요. 연결할 두 번째 장치를 클릭하세요. (Esc: 취소)`;
    }
    case 'delete':
      return '지울 장치나 케이블을 클릭하세요.';
    case 'select':
      return '장치를 더블클릭하면 CLI가 열려요. 끌어서 옮기고, Delete 키로 지울 수 있어요.';
  }
}
