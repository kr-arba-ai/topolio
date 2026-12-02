import { useEffect, useRef, useState } from 'react';
import type { NoteId, NoteView } from '../api/protocol';
import type { Point } from '../lib/geometry';
import { useEditor } from '../store/editor';
import { snap, useSettings } from '../store/settings';

/** Smallest note in px (the server clamps too). */
const NOTE_MIN = 48;

interface NoteDrag {
  id: NoteId;
  mode: 'move' | 'resize';
  start: Point;
  from: NoteView;
}

/**
 * Text notes on the canvas, drawn under the cables. Drag to move, drag
 * the corner to resize, double-click to edit; Esc or a click elsewhere
 * ends editing and keeps the text. Every change is one undo step.
 */
export function NoteLayer({ notes, toWorld }: { notes: NoteView[]; toWorld: (e: { clientX: number; clientY: number }) => Point }) {
  const tool = useEditor((s) => s.tool);
  const selection = useEditor((s) => s.selection);
  const { edit, select } = useEditor.getState();
  const [drag, setDrag] = useState<(NoteDrag & { frame: NoteView }) | null>(null);
  const [editing, setEditing] = useState<{ id: NoteId; draft: string } | null>(null);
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
        const n = drag?.id === stored.id ? drag.frame : stored;
        const selected = selection?.kind === 'note' && selection.id === n.id;
        const editingThis = editing?.id === n.id;
        return (
          <g key={n.id} className={`note ${selected ? 'selected' : ''}`}>
            <foreignObject x={n.x} y={n.y} width={n.w} height={n.h}>
              <div
                className="note-box"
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
                {selected && !editingThis && tool.kind === 'select' && (
                  // Inside the HTML box: an SVG handle on top of a foreignObject
                  // does not reliably get the mouse.
                  <div className="note-resize" title="끌어서 크기 조절" onMouseDown={(e) => startDrag(e, n, 'resize')} />
                )}
              </div>
            </foreignObject>
          </g>
        );
      })}
    </g>
  );
}

/** Size of a new note: a whole number of grid steps. */
export function newNoteSize(): { w: number; h: number } {
  const g = useSettings.getState().gridSize;
  return { w: Math.round(192 / g) * g, h: Math.round(96 / g) * g };
}
