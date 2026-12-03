import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { ApiError, api, editorPath, type Workspace } from '../api/rest';
import { Icon } from '../components/Icon';
import { AppShell } from '../components/topolio/AppShell';
import { useSession } from '../store/session';

const createdLabel = (ws: Workspace) => `${new Date(ws.created_at * 1000).toLocaleDateString('ko-KR')} 만듦`;

/** The logged-in user's workspaces: open one or add a new one. */
export function WorkspacesPage() {
  const user = useSession((s) => s.user);
  const [list, setList] = useState<Workspace[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');

  useEffect(() => {
    api.workspaces().then(setList, (e) => setError(e instanceof ApiError ? e.message : String(e)));
  }, []);

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const ws = await api.createWorkspace(name);
      setList([...(list ?? []), ws]);
      setName('');
      setAdding(false);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    }
  };

  const renamed = (ws: Workspace) => setList((old) => old?.map((w) => (w.id === ws.id ? ws : w)) ?? null);

  return (
    <AppShell>
      <div className="tp-ws-head tp-app-in">
        <div>
          <span className="tp-kicker">WORKSPACES</span>
          <h1>
            작업공간
            {list && <span className="tp-ws-count">{list.length}</span>}
          </h1>
          <p className="tp-muted">{user?.display_name}님의 작업공간이에요. 눌러서 들어가면 토폴로지 편집 화면이 열려요.</p>
        </div>
        {!adding && (
          <button className="tp-btn tp-btn-sm" onClick={() => setAdding(true)}>
            <Icon name="add" size={18} />새 작업공간
          </button>
        )}
      </div>

      {adding && (
        <form className="tp-ws-new tp-app-in" onSubmit={create}>
          <span className="tp-input">
            <Icon name="folder" size={18} />
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => e.key === 'Escape' && setAdding(false)}
              placeholder="작업공간 이름 (예: CCNA 2주차 VLAN 실습)"
              maxLength={40}
              aria-label="새 작업공간 이름"
              autoFocus
            />
          </span>
          <button type="submit" className="tp-btn tp-btn-sm" disabled={!name.trim()}>
            만들기
          </button>
          <button type="button" className="tp-btn tp-btn-ghost tp-btn-sm" onClick={() => setAdding(false)}>
            취소
          </button>
        </form>
      )}

      {error && (
        <div className="tp-auth-error tp-ws-error" role="alert">
          <Icon name="error" size={18} />
          {error}
        </div>
      )}

      {list === null && !error && (
        <div className="tp-ws-grid" aria-label="불러오는 중">
          {[0, 1, 2].map((i) => (
            <div key={i} className="tp-ws-card tp-ws-skeleton" />
          ))}
        </div>
      )}

      {list && (
        <div className="tp-ws-grid tp-app-in" style={{ '--d': '0.06s' } as React.CSSProperties}>
          {list.map((ws) => (
            <WorkspaceCard key={ws.id} ws={ws} onRenamed={renamed} onError={setError} />
          ))}
          {!adding && (
            <button className="tp-ws-card tp-ws-add" onClick={() => setAdding(true)}>
              <span className="tp-ws-add-icon">
                <Icon name="add" size={22} />
              </span>
              <span>새 작업공간</span>
              {list.length === 0 && <small className="tp-muted">첫 토폴로지를 만들어 보세요</small>}
            </button>
          )}
        </div>
      )}
    </AppShell>
  );
}

/** Card thumbnail: a quiet dot grid with the workspace icon. */
function Thumb() {
  return (
    <span className="tp-ws-thumb">
      <span className="tp-ws-icon">
        <Icon name="lan" size={22} />
      </span>
    </span>
  );
}

/** One workspace: click to open it, or use the pencil button to rename it in place. */
function WorkspaceCard({
  ws,
  onRenamed,
  onError,
}: {
  ws: Workspace;
  onRenamed: (ws: Workspace) => void;
  onError: (message: string | null) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(ws.name);
  const [saving, setSaving] = useState(false);
  // Esc closes the input, which also blurs it; this keeps that blur from saving.
  const cancelled = useRef(false);

  const startEdit = () => {
    setName(ws.name);
    cancelled.current = false;
    onError(null);
    setEditing(true);
  };

  const save = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (saving || cancelled.current) return;
    const trimmed = name.trim();
    if (!trimmed || trimmed === ws.name) {
      setEditing(false);
      return;
    }
    setSaving(true);
    try {
      onRenamed(await api.renameWorkspace(ws.id, trimmed));
      setEditing(false);
    } catch (err) {
      onError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  if (editing) {
    return (
      <form className="tp-ws-card tp-ws-editing" onSubmit={save}>
        <Thumb />
        <span className="tp-ws-body">
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                cancelled.current = true;
                setEditing(false);
              }
            }}
            onBlur={() => save()}
            maxLength={40}
            aria-label="작업공간 이름"
            disabled={saving}
            autoFocus
            onFocus={(e) => e.target.select()}
          />
          <span className="tp-ws-meta">Enter로 저장 · Esc로 취소</span>
        </span>
      </form>
    );
  }

  return (
    <div className="tp-ws-item">
      <Link to={editorPath(ws.id)} className="tp-ws-card">
        <Thumb />
        <span className="tp-ws-body">
          <strong>{ws.name}</strong>
          <span className="tp-ws-meta">{createdLabel(ws)}</span>
        </span>
        <Icon name="arrow_forward" size={18} className="tp-ws-go" />
      </Link>
      <button className="tp-ws-rename" onClick={startEdit} title="이름 바꾸기" aria-label={`${ws.name} 이름 바꾸기`}>
        <Icon name="edit" size={16} />
      </button>
    </div>
  );
}
