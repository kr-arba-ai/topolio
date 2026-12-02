import { useEffect, useState } from 'react';
import { Link } from 'react-router';
import { ApiError, api, editorPath, type Workspace } from '../api/rest';
import { Icon } from '../components/Icon';
import { Brand, UserMenu } from '../components/SiteParts';
import { useSession } from '../store/session';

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

  return (
    <div className="site site-app">
      <header className="site-header">
        <Brand to="/workspaces" />
        <nav className="site-nav">
          <UserMenu />
        </nav>
      </header>

      <main className="ws-main">
        <div className="ws-head">
          <div>
            <h1>작업공간</h1>
            <p className="muted">{user?.display_name}님의 작업공간이에요. 눌러서 들어가면 토폴로지 편집 화면이 열려요.</p>
          </div>
          {!adding && (
            <button className="sbtn sbtn-primary" onClick={() => setAdding(true)}>
              <Icon name="add" size={18} />새 작업공간
            </button>
          )}
        </div>

        {adding && (
          <form className="ws-new" onSubmit={create}>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="작업공간 이름 (예: CCNA 2주차 VLAN 실습)" maxLength={40} autoFocus />
            <button type="submit" className="sbtn sbtn-primary" disabled={!name.trim()}>
              만들기
            </button>
            <button type="button" className="sbtn sbtn-ghost" onClick={() => setAdding(false)}>
              취소
            </button>
          </form>
        )}

        {error && (
          <div className="auth-error" role="alert">
            <Icon name="error" size={18} />
            {error}
          </div>
        )}

        {list === null && !error && <p className="muted">불러오는 중…</p>}

        {list && (
          <div className="ws-grid">
            {list.map((ws) => (
              <Link key={ws.id} to={editorPath(ws.id)} className="ws-card">
                <span className="ws-card-icon">
                  <Icon name="lan" size={22} />
                </span>
                <strong>{ws.name}</strong>
                <span className="muted">{new Date(ws.created_at * 1000).toLocaleDateString('ko-KR')} 만듦</span>
              </Link>
            ))}
            {!adding && (
              <button className="ws-card ws-card-add" onClick={() => setAdding(true)}>
                <Icon name="add" size={28} />
                <span>새 작업공간</span>
              </button>
            )}
          </div>
        )}
      </main>
    </div>
  );
}
