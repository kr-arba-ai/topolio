import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router';
import { Connection, topologySocketUrl } from '../api/connection';
import { api, ApiError } from '../api/rest';
import { AnswerKeyLayer, useAnswerUi } from '../components/AnswerKey';
import { Canvas } from '../components/Canvas';
import { ConsoleWindows } from '../components/ConsoleWindow';
import { EventPanel } from '../components/EventPanel';
import { Icon } from '../components/Icon';
import { AppShell } from '../components/topolio/AppShell';
import { Palette } from '../components/Palette';
import { TopBar } from '../components/TopBar';
import { useEditor } from '../store/editor';

/** The topology editor: canvas, palette, packet events and console windows. */
export function EditorPage() {
  const { workspace = 'default', topology = 'default' } = useParams();
  // Checked over HTTP first, so a workspace that does not exist (or belongs
  // to someone else) shows a message instead of a socket that keeps failing.
  const [access, setAccess] = useState<'checking' | 'ok' | 'missing'>('checking');

  useEffect(() => {
    let current = true;
    setAccess('checking');
    api.workspace(workspace).then(
      () => current && setAccess('ok'),
      (e) => current && setAccess(e instanceof ApiError && (e.status === 404 || e.status === 400) ? 'missing' : 'ok'),
    );
    return () => {
      current = false;
    };
  }, [workspace]);

  useEffect(() => {
    if (access !== 'ok') return;
    const { receive, setStatus } = useEditor.getState();
    const conn = new Connection(topologySocketUrl(workspace, topology), receive, setStatus);
    useEditor.getState().clearEvents();
    useAnswerUi.setState({ dialog: null });
    useAnswerUi.getState().closeCheck();
    useEditor.setState({
      send: (msg) => {
        if (!conn.send(msg)) useEditor.getState().showToast('서버에 연결되어 있지 않습니다.');
      },
      topology: null,
      consoles: {},
      windows: [],
    });
    return () => conn.close();
  }, [workspace, topology, access]);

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

  if (access === 'missing') return <WorkspaceMissing />;
  if (access === 'checking') return <div className="page-loading">불러오는 중…</div>;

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
      <AnswerKeyLayer />
      <Toast />
    </div>
  );
}

function WorkspaceMissing() {
  return (
    <AppShell>
      <div className="tp-ws-missing tp-app-in">
        <span className="tp-ws-missing-icon">
          <Icon name="folder_off" size={26} />
        </span>
        <h1>작업공간을 찾을 수 없어요</h1>
        <p className="tp-muted">없는 작업공간이거나 다른 사용자의 작업공간이에요.</p>
        <Link to="/workspaces" className="tp-btn tp-btn-sm">
          내 작업공간으로
          <Icon name="arrow_forward" size={18} className="tp-btn-arrow" />
        </Link>
      </div>
    </AppShell>
  );
}

function Toast() {
  const toast = useEditor((s) => s.toast);
  return toast ? <div className="toast">{toast}</div> : null;
}
