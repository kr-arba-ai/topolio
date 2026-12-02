import { useEffect, useRef, useState } from 'react';
import type { NoteId, NoteView } from '../api/protocol';
import type { Point } from '../lib/geometry';
import { NOTE_COLORS, noteColorClass } from '../lib/notes';
import { groupSelection, selectedDevices, selectedNotes, useEditor } from '../store/editor';
import { Icon } from './Icon';
import { snap, useSettings } from '../store/settings';

/** Smallest note in px (the server clamps too). */
const NOTE_MIN = 48;

interface NoteDrag {
  id: NoteId;
  mode: 'move' | 'resize';
  start: Point;
  from: NoteView;
}

/** A group drag running on the canvas: notes in `noteOrigin` follow it. */
interface GroupDrag {
  noteOrigin: Map<number, Point>;
  delta: Point;
}

const PALETTE_W = NOTE_COLORS.length * 26 + 12;
const PALETTE_H = 38;

/**
 * Text notes on the canvas, drawn under the cables. Drag to move, drag
 * the corner to resize, double-click (or F2) to edit; Esc or a click elsewhere
 * ends editing and keeps the text. The palette button in a selected note
 * offers its colours. Ctrl+click adds a note to a multi-selection, and a
 * note of a multi-selection drags the whole group. Every change is one
 * undo step.
 */
export function NoteLayer({
  notes,
  toWorld,
  groupDrag,
  onGroupMouseDown,
}: {
  notes: NoteView[];
  toWorld: (e: { clientX: number; clientY: number }) => Point;
  groupDrag: GroupDrag | null;
  onGroupMouseDown: (e: React.MouseEvent, note: NoteView) => void;
}) {
  const tool = useEditor((s) => s.tool);
  const selection = useEditor((s) => s.selection);
  const { edit, select } = useEditor.getState();
  const [drag, setDrag] = useState<(NoteDrag & { frame: NoteView }) | null>(null);
  const [editing, setEditing] = useState<{ id: NoteId; draft: string } | null>(null);
  /** The note whose colour palette is open. */
  const [paletteFor, setPaletteFor] = useState<NoteId | null>(null);
  const groupNotes = selectedNotes(selection);
  const single = selection?.kind === 'note' ? selection.id : null;

  // The palette closes when its note is no longer the one selected.
  useEffect(() => {
    if (paletteFor !== null && paletteFor !== single) setPaletteFor(null);
  }, [paletteFor, single]);

  const setColor = (id: NoteId, color: string) => {
    const topology = useEditor.getState().topology;
    if (topology) {
      const updated = topology.notes.map((n) => (n.id === id ? { ...n, color } : n));
      useEditor.setState({ topology: { ...topology, notes: updated } });
    }
    edit({ type: 'note_color', id, color });
  };
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  // A note just placed opens for typing once the server has created it.
  const placedAfter = useEditor((s) => s.editNoteAfter);
  useEffect(() => {
    if (placedAfter === null) return;
    const placed = notes.find((n) => n.id > placedAfter);
    if (placed) {
      useEditor.setState({ editNoteAfter: null });
      select({ kind: 'note', id: placed.id });
      setEditing({ id: placed.id, draft: placed.text });
    }
  }, [notes, placedAfter, select]);

  // F2 on the selected note (see Canvas) opens it for typing.
  const editRequest = useEditor((s) => s.editNoteRequest);
  useEffect(() => {
    if (editRequest === null) return;
    useEditor.setState({ editNoteRequest: null });
    const note = notes.find((n) => n.id === editRequest);
    if (note && tool.kind === 'select') setEditing({ id: note.id, draft: note.text });
  }, [editRequest, notes, tool.kind]);

  // Moving and resizing follow the mouse anywhere on the page.
  useEffect(() => {
    if (!drag) return;
    const onMove = (e: MouseEvent) => {
      const p = toWorld(e);
      const dx = p.x - drag.start.x;
      const dy = p.y - drag.start.y;
      const f = drag.from;
      const frame =
        drag.mode === 'move'
          ? { ...f, x: snap(f.x + dx), y: snap(f.y + dy) }
          : { ...f, w: Math.max(NOTE_MIN, snap(f.x + f.w + dx) - f.x), h: Math.max(NOTE_MIN, snap(f.y + f.h + dy) - f.y) };
      setDrag({ ...drag, frame });
    };
    const onUp = () => {
      const { frame, from } = drag;
      if (frame.x !== from.x || frame.y !== from.y || frame.w !== from.w || frame.h !== from.h) {
        // Show the new frame until the server's snapshot arrives.
        const topology = useEditor.getState().topology;
        if (topology) {
          const updated = topology.notes.map((n) => (n.id === frame.id ? { ...n, ...frame } : n));
          useEditor.setState({ topology: { ...topology, notes: updated } });
        }
        edit({ type: 'note_frame', id: frame.id, x: frame.x, y: frame.y, w: frame.w, h: frame.h });
      }
      select({ kind: 'note', id: frame.id });
      setDrag(null);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, [drag, toWorld, edit, select]);

  const startDrag = (e: React.MouseEvent, note: NoteView, mode: NoteDrag['mode']) => {
    if (tool.kind !== 'select' || e.button !== 0 || editing?.id === note.id) return;
    e.preventDefault();
    e.stopPropagation(); // not a canvas pan
    if (mode === 'move' && (e.ctrlKey || e.metaKey)) {
      // Ctrl+click adds the note to the selection or takes it out.
      const others = groupNotes.filter((id) => id !== note.id);
      const notesNow = others.length === groupNotes.length ? [...groupNotes, note.id] : others;
      select(groupSelection(selectedDevices(selection), notesNow));
      return;
    }
    if (mode === 'move' && selection?.kind === 'devices' && groupNotes.includes(note.id)) {
      onGroupMouseDown(e, note);
      return;
    }
    setDrag({ id: note.id, mode, start: toWorld(e), from: note, frame: note });
  };

  // Leaving edit mode always keeps what was typed. The latest draft is read
  // through a ref so blur, Esc and an outside click can't save it twice.
  const editingRef = useRef(editing);
  editingRef.current = editing;
  const finishEditing = () => {
    const current = editingRef.current;
    if (!current) return;
    editingRef.current = null;
    const note = notes.find((n) => n.id === current.id);
    if (note && note.text !== current.draft) edit({ type: 'note_text', id: current.id, text: current.draft });
    setEditing(null);
  };

  // A click anywhere outside the text box ends editing. The canvas cancels
  // its own mousedown (for panning), so blur alone would not fire there.
  const isEditing = editing !== null;
  useEffect(() => {
    if (!isEditing) return;
    const onDown = (e: MouseEvent) => {
      if (textareaRef.current && !textareaRef.current.contains(e.target as Node)) finishEditing();
    };
    window.addEventListener('mousedown', onDown, true);
    return () => window.removeEventListener('mousedown', onDown, true);
  });

  return (
    <g className="notes">
      {notes.map((stored) => {
        const groupFrom = groupDrag?.noteOrigin.get(stored.id);
        const n =
          drag?.id === stored.id
            ? drag.frame
            : groupFrom
              ? { ...stored, x: groupFrom.x + groupDrag!.delta.x, y: groupFrom.y + groupDrag!.delta.y }
              : stored;
        const selected = groupNotes.includes(n.id);
        const editingThis = editing?.id === n.id;
        const tools = single === n.id && !editingThis && tool.kind === 'select';
        return (
          <g key={n.id} className={`note ${selected ? 'selected' : ''}`}>
            <foreignObject x={n.x} y={n.y} width={n.w} height={n.h}>
              <div
                className={`note-box ${noteColorClass(n.color)}`}
                onMouseDown={(e) => startDrag(e, n, 'move')}
                onClick={(e) => {
                  e.stopPropagation();
                  if (tool.kind === 'delete') edit({ type: 'delete_note', id: n.id });
                }}
                onDoubleClick={(e) => {
                  e.stopPropagation();
                  if (tool.kind === 'select') setEditing({ id: n.id, draft: n.text });
                }}
              >
                {editingThis ? (
                  <textarea
                    ref={textareaRef}
                    autoFocus
                    value={editing.draft}
                    maxLength={4000}
                    onFocus={(e) => {
                      // Continue writing after the existing text.
                      const end = e.target.value.length;
                      e.target.setSelectionRange(end, end);
                    }}
                    onChange={(e) => setEditing({ id: n.id, draft: e.target.value })}
                    onBlur={finishEditing}
                    onMouseDown={(e) => e.stopPropagation()}
                    onKeyDown={(e) => {
                      if (e.key === 'Escape' || (e.key === 'Enter' && (e.ctrlKey || e.metaKey))) {
                        e.preventDefault();
                        e.stopPropagation(); // Esc must not also clear the canvas selection
                        finishEditing();
                      }
                    }}
                    placeholder="메모를 입력하세요"
                  />
                ) : n.text ? (
                  <div className="note-text">{n.text}</div>
                ) : (
                  <div className="note-text note-empty">더블클릭해서 글 쓰기</div>
                )}
                {tools && (
                  <button
                    className={`note-color-btn ${paletteFor === n.id ? 'open' : ''}`}
                    title="색 바꾸기"
                    aria-label="색 바꾸기"
                    onMouseDown={(e) => e.stopPropagation()}
                    onDoubleClick={(e) => e.stopPropagation()}
                    onClick={(e) => {
                      e.stopPropagation();
                      setPaletteFor(paletteFor === n.id ? null : n.id);
                    }}
                  >
                    <Icon name="palette" size={16} />
                  </button>
                )}
                {tools && (
                  // Inside the HTML box: an SVG handle on top of a foreignObject
                  // does not reliably get the mouse.
                  <div className="note-resize" title="끌어서 크기 조절" onMouseDown={(e) => startDrag(e, n, 'resize')} />
                )}
              </div>
            </foreignObject>
          </g>
        );
      })}
      {(() => {
        // Drawn after every note so that no other note covers it.
        const n = paletteFor !== null && single === paletteFor ? notes.find((x) => x.id === paletteFor) : undefined;
        if (!n || tool.kind !== 'select') return null;
        return (
          <foreignObject x={n.x + n.w - PALETTE_W} y={n.y - PALETTE_H - 6} width={PALETTE_W} height={PALETTE_H}>
            <div
              className="note-palette"
              role="toolbar"
              aria-label="메모 색"
              onMouseDown={(e) => e.stopPropagation()}
              onClick={(e) => e.stopPropagation()}
            >
              {NOTE_COLORS.map((c) => (
                <button
                  key={c.id}
                  className={`note-swatch ${noteColorClass(c.id)} ${n.color === c.id ? 'current' : ''}`}
                  title={c.label}
                  aria-label={c.label}
                  onClick={() => {
                    if (n.color !== c.id) setColor(n.id, c.id);
                    setPaletteFor(null);
                  }}
                />
              ))}
            </div>
          </foreignObject>
        );
      })()}
    </g>
  );
}

/** Size of a new note: a whole number of grid steps. */
export function newNoteSize(): { w: number; h: number } {
  const g = useSettings.getState().gridSize;
  return { w: Math.round(192 / g) * g, h: Math.round(96 / g) * g };
}
