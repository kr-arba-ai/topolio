import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiError, api } from '../api/rest';
import { useEditor } from '../store/editor';
import { Icon } from './Icon';
import { SettingsButton } from './SettingsPanel';
import { UserMenu } from './SiteParts';
import { TopolioBrand } from './topolio/TopolioBrand';

const STATUS_LABEL = { connecting: '연결 중', open: '연결됨', closed: '연결 끊김' } as const;

export function TopBar() {
  const status = useEditor((s) => s.status);
  const saveState = useEditor((s) => s.saveState);
  const topology = useEditor((s) => s.topology);
  const topologyId = useEditor((s) => s.topologyId);
  const send = useEditor((s) => s.send);
  const canUndo = useEditor((s) => s.canUndo);
  const canRedo = useEditor((s) => s.canRedo);

  return (
    <header className="topbar">
      {/* Same brand as the main, login and workspace pages; links back to the workspace list. */}
      <div className="topbar-brand">
        <TopolioBrand to="/workspaces" />
      </div>
      <nav className="crumbs">
        <Link to="/workspaces" className="crumb-link">
          내 작업공간
        </Link>
        <Icon name="chevron_right" size={18} />
        <WorkspaceTitle />
        {/* A workspace normally holds one topology ("default"), named like the workspace. */}
        {topology && topologyId !== 'default' && (
          <>
            <Icon name="chevron_right" size={18} />
            <span>{topology.name}</span>
          </>
        )}
      </nav>
      <div className="history-btns">
        <button className="icon-btn" disabled={!canUndo} onClick={() => send({ type: 'undo' })} title="되돌리기 (Ctrl+Z)" aria-label="되돌리기">
          <Icon name="undo" size={20} />
        </button>
        <button className="icon-btn" disabled={!canRedo} onClick={() => send({ type: 'redo' })} title="다시 실행 (Ctrl+Y)" aria-label="다시 실행">
          <Icon name="redo" size={20} />
        </button>
      </div>
      <div className="spacer" />
      <span className={`pill pill-${status}`}>
        <span className="dot" />
        {STATUS_LABEL[status]}
      </span>
      <span className="save-state">{saveState === 'saved' ? '저장됨' : '저장 안 됨'}</span>
      <button className="btn" onClick={() => send({ type: 'save' })} title="저장 (Ctrl+S)">
        <Icon name="save" size={18} />
        저장
      </button>
      <SettingsButton />
      <UserMenu />
    </header>
  );
}

/**
 * The workspace name. Double-click it (or the pencil) to rename it in place:
 * Enter saves; Esc or clicking anywhere else cancels.
 */
function WorkspaceTitle() {
  const workspace = useEditor((s) => s.workspace);
  const name = useEditor((s) => s.workspaceName);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const [saving, setSaving] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  // A click anywhere outside the field cancels. Listening in the capture
  // phase catches clicks the canvas handles itself (it keeps the focus, so
  // the field would never blur).
  useEffect(() => {
    if (!editing) return;
    const onDown = (e: PointerEvent) => {
      if (!inputRef.current?.contains(e.target as Node)) setEditing(false);
    };
    window.addEventListener('pointerdown', onDown, true);
    return () => window.removeEventListener('pointerdown', onDown, true);
  }, [editing]);

  const startEdit = () => {
    if (!workspace) return;
    setDraft(name);
    setEditing(true);
  };

  const save = async () => {
    if (saving) return;
    const trimmed = draft.trim();
    if (!trimmed || trimmed === name) {
      setEditing(false);
      return;
    }
    setSaving(true);
    try {
      const ws = await api.renameWorkspace(workspace, trimmed);
      useEditor.setState({ workspaceName: ws.name });
      setEditing(false);
    } catch (err) {
      useEditor.getState().showToast(err instanceof ApiError ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  if (editing) {
    return (
      <input
        ref={inputRef}
        className="title-input"
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        onKeyDown={(e) => {
          e.stopPropagation(); // keep canvas shortcuts (Delete, F2, ...) out of the field
          if (e.key === 'Enter') {
            e.preventDefault();
            void save();
          } else if (e.key === 'Escape') {
            setEditing(false);
          }
        }}
        onBlur={() => !saving && setEditing(false)}
        maxLength={40}
        aria-label="작업공간 이름"
        disabled={saving}
        autoFocus
        onFocus={(e) => e.target.select()}
      />
    );
  }

  return (
    <span className="crumb-title">
      <strong onDoubleClick={startEdit} title="두 번 클릭해서 이름 바꾸기">
        {name || '…'}
      </strong>
      <button className="icon-btn title-edit" onClick={startEdit} title="이름 바꾸기" aria-label="작업공간 이름 바꾸기">
        <Icon name="edit" size={16} />
      </button>
    </span>
  );
}
