import { useEffect, useRef, useState } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router';
import { useSession } from '../store/session';
import { Icon } from './Icon';

/** Logo + name, linking to the main page. */
export function Brand({ to = '/' }: { to?: string }) {
  return (
    <Link to={to} className="site-brand">
      <span className="site-logo">
        <Icon name="hub" size={20} />
      </span>
      Topolio
    </Link>
  );
}

/** Round avatar with the user's initial and a small menu. */
export function UserMenu() {
  const user = useSession((s) => s.user);
  const logout = useSession((s) => s.logout);
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    window.addEventListener('mousedown', close);
    return () => window.removeEventListener('mousedown', close);
  }, [open]);

  if (!user) return null;
  return (
    <div className="user-menu" ref={ref}>
      <button className="avatar" onClick={() => setOpen(!open)} aria-label="계정 메뉴" aria-expanded={open} title={user.display_name}>
        {user.display_name.slice(0, 1).toUpperCase()}
      </button>
      {open && (
        <div className="user-dropdown" role="menu">
          <div className="user-dropdown-head">
            <strong>{user.display_name}</strong>
            <span className="muted">@{user.id}</span>
          </div>
          <button role="menuitem" onClick={() => navigate('/workspaces')}>
            <Icon name="grid_view" size={18} />
            작업공간
          </button>
          <button
            role="menuitem"
            onClick={async () => {
              await logout();
              navigate('/');
            }}
          >
            <Icon name="logout" size={18} />
            로그아웃
          </button>
        </div>
      )}
    </div>
  );
}

/** Renders the page only for a logged-in user; otherwise goes to the login page. */
export function RequireAuth({ children }: { children: React.ReactNode }) {
  const user = useSession((s) => s.user);
  const location = useLocation();
  if (user === undefined) return <div className="page-loading">불러오는 중…</div>;
  if (user === null) {
    const next = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/login?next=${next}`} replace />;
  }
  return <>{children}</>;
}
