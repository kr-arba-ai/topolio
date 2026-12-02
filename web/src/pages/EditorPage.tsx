import { useEffect } from 'react';
import { useParams } from 'react-router';
import { Connection, topologySocketUrl } from '../api/connection';
import { Canvas } from '../components/Canvas';
import { ConsoleWindows } from '../components/ConsoleWindow';
import { EventPanel } from '../components/EventPanel';
import { Palette } from '../components/Palette';
import { TopBar } from '../components/TopBar';
import { useEditor } from '../store/editor';

/** The topology editor: canvas, palette, packet events and console windows. */
export function EditorPage() {
  const { workspace = 'default', topology = 'default' } = useParams();

  useEffect(() => {
    const { receive, setStatus } = useEditor.getState();
    const conn = new Connection(topologySocketUrl(workspace, topology), receive, setStatus);
    useEditor.setState({
      send: (msg) => {
        if (!conn.send(msg)) useEditor.getState().showToast('서버에 연결되어 있지 않습니다.');
      },
      topology: null,
      events: [],
      consoles: {},
      windows: [],
    });
    return () => conn.close();
  }, [workspace, topology]);

  // Ctrl+S saves; Ctrl+Z / Ctrl+Y (or Ctrl+Shift+Z) undo and redo canvas
  // edits, except while typing in a field, where they edit the text.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
      const key = e.key.toLowerCase();
      const { send } = useEditor.getState();
      if (key === 's') {
        e.preventDefault();
        send({ type: 'save' });
        return;
      }
      const typing = (e.target as HTMLElement).closest('input, textarea, select, [contenteditable]');
      if (typing) return;
      if (key === 'z' && !e.shiftKey) {
        e.preventDefault();
        send({ type: 'undo' });
      } else if (key === 'y' || (key === 'z' && e.shiftKey)) {
        e.preventDefault();
        send({ type: 'redo' });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  return (
    <div className="app">
      <TopBar />
      <main className="layout">
        <section className="stage">
          <Canvas />
          <Palette />
        </section>
        <EventPanel />
      </main>
      <ConsoleWindows />
      <Toast />
    </div>
  );
}

function Toast() {
  const toast = useEditor((s) => s.toast);
  return toast ? <div className="toast">{toast}</div> : null;
}
