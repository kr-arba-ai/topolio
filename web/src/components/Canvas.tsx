import { useEffect, useRef, useState } from 'react';
import type { DeviceView, LinkView, NoteView } from '../api/protocol';
import { DEVICE_INFO, isDeviceKind } from '../lib/devices';
import { along, alongOffset, type Point, shiftPair, svgPoint } from '../lib/geometry';
import { linkOffsets } from '../lib/links';
import { groupSelection, selectedDevices, selectedNotes, useEditor } from '../store/editor';
import { snap, useSettings } from '../store/settings';
import { Icon } from './Icon';
import { DeviceIcon } from './icons/DeviceIcon';
import { InterfaceMenu } from './InterfaceMenu';
import { NoteLayer, newNoteSize } from './NoteLayer';
import { PacketLayer } from './PacketLayer';

const DRAG_THRESHOLD = 3;
/** Same limits as the server (crates/sim/src/topology.rs). */
const NODE_SIZE_MIN = 40;
const NODE_SIZE_MAX = 160;
/** Longest device name (DEVICE_NAME_MAX in crates/sim/src/topology.rs). */
const DEVICE_NAME_MAX = 40;
const MIN_ZOOM = 0.25;
const MAX_ZOOM = 3;

/** Canvas pan and zoom: screen = world * k + (x, y). */
interface View {
  x: number;
  y: number;
  k: number;
}

interface Pan {
  start: Point;
  from: View;
  moved: boolean;
}

const clampZoom = (k: number) => Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, k));
export const DEVICE_DRAG_TYPE = 'application/x-topolio-device';

/** Devices (and text notes) being dragged: one, or the whole multi-selection. */
export interface Drag {
  ids: number[];
  /**
   * Where the item under the mouse started (a device's centre or a note's
   * top-left corner); it snaps to the grid and the rest follow.
   */
  anchor: Point;
  start: Point;
  offset: Point;
  /** Where each dragged device was when the drag started. */
  origin: Map<number, Point>;
  /** Where each dragged text note (top-left corner) was. */
  noteOrigin: Map<number, Point>;
  delta: Point;
  moved: boolean;
}

/**
 * Node sizes go in whole grid steps (48, 72, 96… on a 24px grid) so that
 * resized devices line up with each other and with the grid.
 */
function snapNodeSize(size: number, step: number): number {
  const smallest = Math.ceil(NODE_SIZE_MIN / step) * step;
  const largest = Math.floor(NODE_SIZE_MAX / step) * step;
  return Math.min(largest, Math.max(smallest, Math.round(size / step) * step));
}

/** A node being resized with its bottom-right handle. */
interface Resize {
  id: number;
  center: Point;
  from: number;
  size: number;
}

/** The Ctrl+drag selection box, in canvas coordinates. */
interface Marquee {
  from: Point;
  to: Point;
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
  const { edit, moveDevices, resizeDevice, setTool, select, openConsole } = useEditor.getState();
  const showResizeHandles = useSettings((s) => s.showResizeHandles);
  const showPortLabels = useSettings((s) => s.showPortLabels);
  const snapToGrid = useSettings((s) => s.snapToGrid);
  const gridSize = useSettings((s) => s.gridSize);
  const showGrid = useSettings((s) => s.showGrid);
  const iconSet = useSettings((s) => s.deviceIconSet);
  const updateSettings = useSettings((s) => s.update);

  const [drag, setDrag] = useState<Drag | null>(null);
  const [mouse, setMouse] = useState<Point | null>(null);
  const [menu, setMenu] = useState<MenuState | null>(null);
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 1 });
  const [pan, setPan] = useState<Pan | null>(null);
  const [marquee, setMarquee] = useState<Marquee | null>(null);
  const [resize, setResize] = useState<Resize | null>(null);
  /** The device whose name is being edited in place (F2). */
  const [renaming, setRenaming] = useState<number | null>(null);
  // The click that ends a pan, a selection box or a device drag must not
  // deselect, place a device or collapse the selection. Cleared on the
  // next mouse down in case no click follows (e.g. released off-canvas).
  const swallowClick = useRef(false);
  const selectedIds = selectedDevices(selection);
  const selectedNoteIds = selectedNotes(selection);

  const devices = topology?.devices ?? [];
  const links = topology?.links ?? [];
  const notes = topology?.notes ?? [];
  const offsets = linkOffsets(links);

  const position = (d: DeviceView): Point => {
    const from = drag?.origin.get(d.id);
    return from ? { x: from.x + drag!.delta.x, y: from.y + drag!.delta.y } : { x: d.x, y: d.y };
  };
  const positions = new Map(devices.map((d) => [d.id, position(d)]));
  /** Tile size, following the handle while a node is being resized. */
  const sizeOf = (d: DeviceView): number => (resize?.id === d.id ? resize.size : d.size);
  const sizes = new Map(devices.map((d) => [d.id, sizeOf(d)]));

  // Keyboard: Esc cancels the tool, Delete removes the selection, G toggles grid snap,
  // F2 renames the selected device or edits the selected text note.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const typing = (e.target as HTMLElement).closest('input, textarea, select');
      if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
      const s = useEditor.getState();
      if (e.key === 'F2') {
        e.preventDefault();
        if (s.tool.kind !== 'select') return;
        if (s.selection?.kind === 'device') setRenaming(s.selection.id);
        else if (s.selection?.kind === 'note') useEditor.setState({ editNoteRequest: s.selection.id });
      } else if (e.key === 'Escape') {
        setMenu(null);
        s.setTool({ kind: 'select' });
      } else if ((e.key === 'Delete' || e.key === 'Backspace') && s.selection) {
        if (s.selection.kind === 'link') s.edit({ type: 'delete_link', id: s.selection.id });
        else s.deleteItems(selectedDevices(s.selection), selectedNotes(s.selection));
        s.select(null);
      } else if (e.key.toLowerCase() === 'g') {
        const settings = useSettings.getState();
        settings.update({ snapToGrid: !settings.snapToGrid });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  // Mouse wheel zooms around the cursor. Registered by hand because React's
  // wheel listener is passive and could not stop the page from scrolling.
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const p = svgPoint(svg, e.clientX, e.clientY);
      setView((v) => zoomAt(v, p, v.k * Math.exp(-e.deltaY * 0.0015)));
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, []);

  /** Zooms in or out keeping the middle of the canvas in place. */
  const zoomBy = (factor: number) => {
    const rect = svgRef.current!.getBoundingClientRect();
    setView((v) => zoomAt(v, { x: rect.width / 2, y: rect.height / 2 }, v.k * factor));
  };

  /** Shows every device. */
  const fitAll = () => {
    const rect = svgRef.current!.getBoundingClientRect();
    if (devices.length === 0) return setView({ x: 0, y: 0, k: 1 });
    const margin = 60;
    const minX = Math.min(...devices.map((d) => d.x - d.size / 2)) - margin;
    const maxX = Math.max(...devices.map((d) => d.x + d.size / 2)) + margin;
    const minY = Math.min(...devices.map((d) => d.y - d.size / 2)) - margin;
    const maxY = Math.max(...devices.map((d) => d.y + d.size / 2)) + margin;
    const k = clampZoom(Math.min(1.5, rect.width / (maxX - minX), rect.height / (maxY - minY)));
    setView({ k, x: rect.width / 2 - ((minX + maxX) / 2) * k, y: rect.height / 2 - ((minY + maxY) / 2) * k });
  };

  /** Mouse position in canvas (world) coordinates. */
  const toSvg = (e: { clientX: number; clientY: number }) => {
    const p = svgPoint(svgRef.current!, e.clientX, e.clientY);
    return { x: (p.x - view.x) / view.k, y: (p.y - view.y) / view.k };
  };
  const snapped = (p: Point): Point => ({ x: snap(p.x), y: snap(p.y) });

  // ----- background ------------------------------------------------------

  // Dragging the empty background (or with the middle button anywhere) pans;
  // with Ctrl held it draws a box that selects the devices it touches.
  const onBackgroundMouseDown = (e: React.MouseEvent) => {
    swallowClick.current = false;
    const onBackground = e.target === svgRef.current || (e.target as Element).classList.contains('grid-bg');
    if (e.button === 0 && onBackground && tool.kind === 'select' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      const p = toSvg(e);
      setMarquee({ from: p, to: p });
      return;
    }
    if (e.button === 1 || (e.button === 0 && onBackground && tool.kind !== 'place' && tool.kind !== 'note')) {
      e.preventDefault(); // no text selection or middle-button autoscroll while panning
      setPan({ start: { x: e.clientX, y: e.clientY }, from: view, moved: false });
    }
  };

  const onBackgroundClick = (e: React.MouseEvent) => {
    if (swallowClick.current) {
      swallowClick.current = false;
      return;
    }
    setMenu(null);
    if (tool.kind === 'note') {
      const p = snapped(toSvg(e));
      useEditor.setState({ editNoteAfter: Math.max(0, ...notes.map((n) => n.id)) });
      edit({ type: 'add_note', x: p.x, y: p.y, ...newNoteSize(), text: '' });
      setTool({ kind: 'select' });
    } else if (tool.kind === 'place') {
      const p = snapped(toSvg(e));
      edit({ type: 'add_device', kind: tool.device, x: p.x, y: p.y });
      if (!e.ctrlKey) setTool({ kind: 'select' }); // hold Ctrl to place several
    } else if (tool.kind === 'select') {
      select(null);
    }
  };

  const onMouseMove = (e: React.MouseEvent) => {
    if (resize) {
      // The tile stays centred, so the corner is half the size away.
      const p = toSvg(e);
      const corner = Math.max(p.x - resize.center.x, p.y - resize.center.y);
      const size = snapNodeSize(corner * 2, useSettings.getState().gridSize);
      if (size !== resize.size) setResize({ ...resize, size });
      return;
    }
    if (marquee) {
      setMarquee({ ...marquee, to: toSvg(e) });
      return;
    }
    if (pan) {
      const dx = e.clientX - pan.start.x;
      const dy = e.clientY - pan.start.y;
      if (pan.moved || Math.hypot(dx, dy) > DRAG_THRESHOLD) {
        if (!pan.moved) setPan({ ...pan, moved: true });
        setView({ ...pan.from, x: pan.from.x + dx, y: pan.from.y + dy });
      }
      return;
    }
    const p = toSvg(e);
    if (tool.kind === 'cable' && tool.from) setMouse(p);
    if (!drag) return;
    const moved = drag.moved || Math.hypot(e.clientX - drag.start.x, e.clientY - drag.start.y) > DRAG_THRESHOLD;
    if (!moved) return;
    const grabbedAt = snapped({ x: p.x - drag.offset.x, y: p.y - drag.offset.y });
    setDrag({ ...drag, moved, delta: { x: grabbedAt.x - drag.anchor.x, y: grabbedAt.y - drag.anchor.y } });
  };

  const onMouseUp = () => {
    if (resize) {
      if (resize.size !== resize.from) resizeDevice(resize.id, resize.size);
      swallowClick.current = true;
      setResize(null);
    }
    if (marquee) {
      finishMarquee(marquee);
      setMarquee(null);
    }
    if (pan) {
      swallowClick.current = pan.moved;
      setPan(null);
    }
    if (drag?.moved) {
      const { delta } = drag;
      const shift = ([id, from]: [number, Point]) => ({ id, x: from.x + delta.x, y: from.y + delta.y });
      moveDevices([...drag.origin].map(shift), [...drag.noteOrigin].map(shift));
      // A device dragged on its own ends up selected, a group stays selected.
      if (drag.ids.length === 1 && drag.noteOrigin.size === 0) select({ kind: 'device', id: drag.ids[0] });
      swallowClick.current = true;
    }
    setDrag(null);
  };

  /** Selects every device and text note the box touches. */
  const finishMarquee = (m: Marquee) => {
    const [x1, x2] = [Math.min(m.from.x, m.to.x), Math.max(m.from.x, m.to.x)];
    const [y1, y2] = [Math.min(m.from.y, m.to.y), Math.max(m.from.y, m.to.y)];
    // A Ctrl+click without dragging falls through to the click (deselect).
    if ((x2 - x1) * view.k < DRAG_THRESHOLD && (y2 - y1) * view.k < DRAG_THRESHOLD) return;
    const touches = (d: DeviceView) => {
      const half = d.size / 2;
      return d.x + half >= x1 && d.x - half <= x2 && d.y + half >= y1 && d.y - half <= y2;
    };
    const touchesNote = (n: NoteView) => n.x + n.w >= x1 && n.x <= x2 && n.y + n.h >= y1 && n.y <= y2;
    select(groupSelection(devices.filter(touches).map((d) => d.id), notes.filter(touchesNote).map((n) => n.id)));
    swallowClick.current = true;
  };

  const onDrop = (e: React.DragEvent) => {
    const kind = e.dataTransfer.getData(DEVICE_DRAG_TYPE);
    if (!isDeviceKind(kind)) return;
    e.preventDefault();
    const p = snapped(toSvg(e));
    edit({ type: 'add_device', kind, x: p.x, y: p.y });
  };

  // ----- devices ---------------------------------------------------------

  const onDeviceMouseDown = (e: React.MouseEvent, d: DeviceView) => {
    if (tool.kind !== 'select' || e.button !== 0) return;
    e.preventDefault(); // dragging a device must not select page text
    if (e.ctrlKey || e.metaKey) return; // Ctrl+click adds or removes it (see onDeviceClick)
    // Grabbing a device of the multi-selection drags all of it.
    const inGroup = selectedIds.includes(d.id);
    startGroupDrag(e, { x: d.x, y: d.y }, inGroup ? selectedIds : [d.id], inGroup ? selectedNoteIds : []);
  };

  /** Starts dragging devices and notes together; `anchor` is the grabbed item's position. */
  const startGroupDrag = (e: React.MouseEvent, anchor: Point, ids: number[], noteIds: number[]) => {
    const origin = new Map<number, Point>();
    for (const other of devices) if (ids.includes(other.id)) origin.set(other.id, { x: other.x, y: other.y });
    const noteOrigin = new Map<number, Point>();
    for (const n of notes) if (noteIds.includes(n.id)) noteOrigin.set(n.id, { x: n.x, y: n.y });
    const p = toSvg(e);
    setDrag({
      ids,
      anchor,
      start: { x: e.clientX, y: e.clientY },
      offset: { x: p.x - anchor.x, y: p.y - anchor.y },
      origin,
      noteOrigin,
      delta: { x: 0, y: 0 },
      moved: false,
    });
  };

  /** A note of a multi-selection was grabbed: drag the whole group. */
  const onGroupNoteMouseDown = (e: React.MouseEvent, n: NoteView) => {
    swallowClick.current = false;
    startGroupDrag(e, { x: n.x, y: n.y }, selectedIds, selectedNoteIds);
  };

  const onResizeMouseDown = (e: React.MouseEvent, d: DeviceView) => {
    if (e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation(); // not a device drag or a selection box
    swallowClick.current = false;
    setResize({ id: d.id, center: { x: d.x, y: d.y }, from: d.size, size: d.size });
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
        if (swallowClick.current) {
          swallowClick.current = false;
        } else if (e.ctrlKey || e.metaKey) {
          const ids = selectedIds.includes(d.id) ? selectedIds.filter((id) => id !== d.id) : [...selectedIds, d.id];
          select(groupSelection(ids, selectedNoteIds));
        } else {
          select({ kind: 'device', id: d.id });
        }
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
  const halfOf = (id: number) => (sizes.get(id) ?? 64) / 2;

  return (
    <div className={`canvas-wrap tool-${tool.kind} ${pan?.moved ? 'panning' : ''}`}>
      <svg
        ref={svgRef}
        className="canvas"
        onMouseDown={onBackgroundMouseDown}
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
        {showGrid && (
          <>
            <defs>
              <pattern
                id="grid"
                width={gridSize}
                height={gridSize}
                patternUnits="userSpaceOnUse"
                patternTransform={`translate(${view.x} ${view.y}) scale(${view.k})`}
              >
                <circle cx="0" cy="0" r={1.25} className="grid-dot" />
              </pattern>
            </defs>
            <rect className="grid-bg" width="100%" height="100%" fill="url(#grid)" />
          </>
        )}

        {/* Everything below pans and zooms together. */}
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          <NoteLayer
            notes={notes}
            toWorld={toSvg}
            groupDrag={drag?.moved ? drag : null}
            onGroupMouseDown={onGroupNoteMouseDown}
          />
          <g>
            {links.map((l) => {
              const pa = positions.get(l.a.device);
              const pb = positions.get(l.b.device);
              if (!pa || !pb) return null;
              // Parallel cables between the same two devices are spread apart.
              const [a, b] = shiftPair(pa, pb, offsets.get(l.id) ?? 0);
              const selected = selection?.kind === 'link' && selection.id === l.id;
              return (
                <g key={l.id} className={`link ${selected ? 'selected' : ''}`} onClick={(e) => onLinkClick(e, l)}>
                  <line className="link-hit" x1={a.x} y1={a.y} x2={b.x} y2={b.y} />
                  <line
                    className={`link-line ${l.cable === 'crossover' || l.cable === 'console' ? l.cable : ''}`}
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                  />
                  <PortEnd at={a} toward={b} state={portState(l.a)} label={showPortLabels ? l.a.short_name : null} half={halfOf(l.a.device)} />
                  <PortEnd at={b} toward={a} state={portState(l.b)} label={showPortLabels ? l.b.short_name : null} half={halfOf(l.b.device)} />
                </g>
              );
            })}
          </g>

          {rubberFrom && mouse && (
            <line
              className={`rubber ${tool.kind === 'cable' && (tool.cable === 'crossover' || tool.cable === 'console') ? tool.cable : ''}`}
              x1={rubberFrom.x}
              y1={rubberFrom.y}
              x2={mouse.x}
              y2={mouse.y}
            />
          )}

          <g>
            {devices.map((d) => {
              const p = position(d);
              const selected = selectedIds.includes(d.id);
              const size = sizeOf(d);
              const half = size / 2;
              // Topolio 3D icons are drawn on their own 80px tile grid, so they take the whole tile.
              const solid = iconSet === 'topolio3d';
              const iconSize = solid ? size : Math.round(size * 0.62);
              return (
                <g
                  key={d.id}
                  className={`node ${selected ? 'selected' : ''} ${drag?.moved && drag.origin.has(d.id) ? 'dragging' : ''} ${resize?.id === d.id ? 'resizing' : ''}`}
                  transform={`translate(${p.x} ${p.y})`}
                  onMouseDown={(e) => onDeviceMouseDown(e, d)}
                  onClick={(e) => onDeviceClick(e, d)}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    if (tool.kind === 'select') openConsole(d.id);
                  }}
                >
                  <title>{d.kind === 'pc' || d.kind === 'server' ? `${d.name} (${d.model})` : `${d.name} (${d.model})\nhostname: ${d.hostname}`}</title>
                  <rect className="node-tile" x={-half} y={-half} width={size} height={size} rx={size * (solid ? 0.275 : 0.22)} />
                  <DeviceIcon kind={d.kind} size={iconSize} x={-iconSize / 2} y={-iconSize / 2} tile={false} className="node-icon" />
                  {renaming === d.id ? (
                    <NameEditor
                      initial={d.name}
                      y={half + 4}
                      onDone={(name) => {
                        setRenaming(null);
                        if (name !== null && name !== d.name) useEditor.getState().renameDevice(d.id, name);
                      }}
                    />
                  ) : (
                    <text className="node-label" x={0} y={half + 18}>
                      {d.name}
                    </text>
                  )}
                  {showResizeHandles && tool.kind === 'select' && (
                    <rect
                      className="node-resize"
                      x={half - 6}
                      y={half - 6}
                      width={12}
                      height={12}
                      rx={3}
                      onMouseDown={(e) => onResizeMouseDown(e, d)}
                    >
                      <title>끌어서 크기 조절 ({size}px)</title>
                    </rect>
                  )}
                </g>
              );
            })}
          </g>

          <PacketLayer positions={positions} offsets={offsets} />
          {marquee && (
            <rect
              className="marquee"
              x={Math.min(marquee.from.x, marquee.to.x)}
              y={Math.min(marquee.from.y, marquee.to.y)}
              width={Math.abs(marquee.to.x - marquee.from.x)}
              height={Math.abs(marquee.to.y - marquee.from.y)}
            />
          )}
        </g>
      </svg>

      <div className="zoom-tools" role="toolbar" aria-label="확대/축소">
        <button className="tool-btn" title="축소" aria-label="축소" onClick={() => zoomBy(1 / 1.2)}>
          <Icon name="remove" />
        </button>
        <button className="zoom-level" title="100%로 보기" onClick={() => setView((v) => ({ ...v, k: 1 }))}>
          {Math.round(view.k * 100)}%
        </button>
        <button className="tool-btn" title="확대" aria-label="확대" onClick={() => zoomBy(1.2)}>
          <Icon name="add" />
        </button>
        <button className="tool-btn" title="모든 장치가 보이게 맞추기" aria-label="화면에 맞추기" onClick={fitAll}>
          <Icon name="fit_screen" />
        </button>
      </div>

      <div className="canvas-tools" role="toolbar" aria-label="캔버스 도구">
        <ToolButton icon="arrow_selector_tool" label="선택 (Esc)" active={tool.kind === 'select'} onClick={() => setTool({ kind: 'select' })} />
        <ToolButton icon="delete" label="삭제" active={tool.kind === 'delete'} onClick={() => setTool({ kind: 'delete' })} />
        <div className="tool-sep" />
        <ToolButton icon="grid_4x4" label="배경 격자 표시" active={showGrid} toggle onClick={() => updateSettings({ showGrid: !showGrid })} />
        <ToolButton icon="straighten" label="격자에 맞춰 이동 (G)" active={snapToGrid} toggle onClick={() => updateSettings({ snapToGrid: !snapToGrid })} />
        <ToolButton icon="label" label="포트 이름 표시" active={showPortLabels} toggle onClick={() => updateSettings({ showPortLabels: !showPortLabels })} />
      </div>

      <div className="hint">{hintFor(tool, devices)}</div>

      {devices.length === 0 && (
        <div className="empty">
          <DeviceIcon kind="router" size={48} tile={false} />
          <p>아래 팔레트에서 라우터, 스위치, PC를 끌어다 놓거나, 클릭한 뒤 캔버스를 클릭하세요.</p>
        </div>
      )}

      {menu && (
        <InterfaceMenu
          device={menu.device}
          at={menu.screen}
          consoleCable={tool.kind === 'cable' && tool.cable === 'console'}
          onPick={onPickInterface}
          onClose={() => setMenu(null)}
        />
      )}
    </div>
  );
}

/**
 * The text box that replaces a device's label while it is renamed (F2).
 * Enter or a click elsewhere saves, Esc cancels. `onDone` gets the trimmed
 * name, or null when cancelled or left blank.
 */
function NameEditor({ initial, y, onDone }: { initial: string; y: number; onDone: (name: string | null) => void }) {
  const [draft, setDraft] = useState(initial);
  const inputRef = useRef<HTMLInputElement>(null);
  // Ends editing once; blur, Enter, Esc and an outside click can all fire.
  const done = useRef(false);
  const finish = (name: string | null) => {
    if (done.current) return;
    done.current = true;
    const trimmed = name?.trim() ?? '';
    onDone(trimmed ? trimmed : null);
  };
  const draftRef = useRef(draft);
  draftRef.current = draft;

  useEffect(() => {
    inputRef.current?.select();
    // The canvas cancels its own mousedown (for panning), so blur alone
    // would not fire when the user clicks the canvas.
    const onDown = (e: MouseEvent) => {
      if (inputRef.current && !inputRef.current.contains(e.target as Node)) finish(draftRef.current);
    };
    window.addEventListener('mousedown', onDown, true);
    return () => window.removeEventListener('mousedown', onDown, true);
  }, []);

  const width = 168;
  return (
    <foreignObject x={-width / 2} y={y} width={width} height={26}>
      <input
        ref={inputRef}
        className="node-name-input"
        autoFocus
        value={draft}
        maxLength={DEVICE_NAME_MAX}
        aria-label="장치 이름"
        spellCheck={false}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={() => finish(draftRef.current)}
        onMouseDown={(e) => e.stopPropagation()}
        onClick={(e) => e.stopPropagation()}
        onDoubleClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          e.stopPropagation(); // Delete, G and Esc are for the text box here, not the canvas
          if (e.key === 'Enter') {
            e.preventDefault();
            finish(draft);
          } else if (e.key === 'Escape') {
            e.preventDefault();
            finish(null);
          }
        }}
      />
    </foreignObject>
  );
}

type PortState = 'up' | 'down' | 'blocking' | 'errdisabled';

/**
 * Green when forwarding, amber when spanning tree blocks it, red when down,
 * dark red with a ring when port security shut it down (err-disabled).
 */
function portState(end: LinkView['a']): PortState {
  if (end.err_disabled) return 'errdisabled';
  if (!end.up) return 'down';
  return end.blocking ? 'blocking' : 'up';
}

/** Link-status dot and port name near one end of a cable. */
/**
 * A port's status dot and name, placed just outside the tile where the
 * cable leaves it. The tile is square, so a cable leaving diagonally
 * crosses its edge further from the centre than a straight one.
 */
function PortEnd(props: { at: Point; toward: Point; state: PortState; label: string | null; half: number }) {
  const dx = props.toward.x - props.at.x;
  const dy = props.toward.y - props.at.y;
  const length = Math.hypot(dx, dy) || 1;
  const edge = props.half / Math.max(Math.abs(dx) / length, Math.abs(dy) / length, 0.01);
  const dot = along(props.at, props.toward, edge + 10);
  const text = alongOffset(props.at, props.toward, edge + 30, -12);
  return (
    <>
      <circle className={`port-dot ${props.state}`} cx={dot.x} cy={dot.y} r={5}>
        {props.state === 'blocking' && <title>스패닝 트리가 루프를 막으려고 차단한 포트</title>}
        {props.state === 'errdisabled' && (
          <title>err-disabled: 포트 보안 위반으로 꺼진 포트 (shutdown → no shutdown 으로 복구)</title>
        )}
      </circle>
      {props.label && (
        <text className="port-label" x={text.x} y={text.y}>
          {props.label}
        </text>
      )}
    </>
  );
}

function ToolButton(props: { icon: string; label: string; active: boolean; toggle?: boolean; onClick: () => void }) {
  return (
    <button
      className={`tool-btn ${props.active ? 'active' : ''}`}
      title={props.label}
      aria-label={props.label}
      aria-pressed={props.toggle ? props.active : undefined}
      onClick={props.onClick}
    >
      <Icon name={props.icon} />
    </button>
  );
}

function hintFor(tool: ReturnType<typeof useEditor.getState>['tool'], devices: DeviceView[]): string {
  switch (tool.kind) {
    case 'note':
      return '캔버스를 클릭해 텍스트 메모를 놓으세요. 바로 글을 쓸 수 있어요. (Esc: 취소)';
    case 'place':
      return `캔버스를 클릭해 ${DEVICE_INFO[tool.device].label}를 놓으세요. Ctrl을 누르고 클릭하면 여러 대를 놓을 수 있어요. (Esc: 취소)`;
    case 'cable': {
      if (!tool.from) return '케이블을 연결할 첫 번째 장치를 클릭하고 포트를 고르세요. (Esc: 취소)';
      const name = devices.find((d) => d.id === tool.from?.device)?.name ?? '';
      return `${name}에서 시작했어요. 연결할 두 번째 장치를 클릭하세요. (Esc: 취소)`;
    }
    case 'delete':
      return '지울 장치나 케이블을 클릭하세요.';
    case 'select':
      return '더블클릭: 설정 창 · F2: 이름 바꾸기 · 빈 곳 끌기: 화면 이동 · Ctrl+끌기: 여러 개 선택 · 휠: 확대/축소 · Delete: 지우기';
  }
}

/** New view with zoom `k`, keeping screen point `p` over the same spot. */
function zoomAt(v: View, p: Point, k: number): View {
  const next = clampZoom(k);
  return { k: next, x: p.x - ((p.x - v.x) * next) / v.k, y: p.y - ((p.y - v.y) * next) / v.k };
}
