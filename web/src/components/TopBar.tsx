import { Link } from 'react-router';
import { useEditor } from '../store/editor';
import { Icon } from './Icon';
import { SettingsButton } from './SettingsPanel';
import { UserMenu } from './SiteParts';

const STATUS_LABEL = { connecting: '연결 중', open: '연결됨', closed: '연결 끊김' } as const;

export function TopBar() {
  const status = useEditor((s) => s.status);
  const saveState = useEditor((s) => s.saveState);
  const workspaceName = useEditor((s) => s.workspaceName);
  const topology = useEditor((s) => s.topology);
  const send = useEditor((s) => s.send);
  const canUndo = useEditor((s) => s.canUndo);
  const canRedo = useEditor((s) => s.canRedo);

  return (
    <header className="topbar">
      <Link to="/workspaces" className="brand" title="작업공간 목록">
        <Icon name="hub" size={22} />
        <span>NetSim</span>
      </Link>
      <nav className="crumbs">
        <Link to="/workspaces" className="crumb-link">
          {workspaceName || '…'}
        </Link>
        <Icon name="chevron_right" size={18} />
        <strong>{topology?.name ?? '…'}</strong>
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
