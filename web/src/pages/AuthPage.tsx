import { useState } from 'react';
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router';
import { ApiError, api } from '../api/rest';
import { Icon } from '../components/Icon';
import { Brand } from '../components/SiteParts';
import { useSession } from '../store/session';

/** Where to go after logging in: `?next=` if it is a local path. */
function useNext(): string {
  const [params] = useSearchParams();
  const next = params.get('next') ?? '';
  return next.startsWith('/') && !next.startsWith('//') ? next : '/workspaces';
}

/** Login and sign-up share one split-screen layout. */
export function AuthPage({ mode }: { mode: 'login' | 'signup' }) {
  const user = useSession((s) => s.user);
  const setUser = useSession((s) => s.setUser);
  const navigate = useNavigate();
  const next = useNext();
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to={next} replace />;

  const signup = mode === 'signup';
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const u = signup ? await api.signup(username, password, displayName) : await api.login(username, password);
      setUser(u);
      navigate(next, { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : '알 수 없는 오류가 났어요.');
    } finally {
      setBusy(false);
    }
  };

  const otherLink = `${signup ? '/login' : '/signup'}${next !== '/workspaces' ? `?next=${encodeURIComponent(next)}` : ''}`;

  return (
    <div className="auth">
      <aside className="auth-side">
        <Brand />
        <div className="auth-side-copy">
          <h2>네트워크를 직접 만들고
            <br />
            패킷이 흐르는 걸 확인하세요</h2>
          <ul>
            <li>
              <Icon name="check_circle" size={18} /> 라우터 · 스위치 · PC를 끌어다 놓기
            </li>
            <li>
              <Icon name="check_circle" size={18} /> VLAN, RSTP, DHCP까지 IOS 스타일 CLI
            </li>
            <li>
              <Icon name="check_circle" size={18} /> 작업공간에 자동 저장
            </li>
          </ul>
        </div>
        <span className="auth-side-foot">학습용 네트워크 시뮬레이터</span>
      </aside>

      <main className="auth-main">
        <div className="auth-top">
          <span className="muted">{signup ? '이미 계정이 있나요?' : '계정이 없나요?'}</span>
          <Link to={otherLink} className="sbtn sbtn-outline">
            {signup ? '로그인' : '회원가입'}
          </Link>
        </div>

        <form className="auth-card" onSubmit={submit} noValidate>
          <h1>{signup ? '계정 만들기' : '다시 오신 걸 환영해요'}</h1>
          <p className="muted">{signup ? '아이디와 비밀번호만 있으면 바로 시작할 수 있어요.' : '아이디와 비밀번호로 로그인하세요.'}</p>

          {!signup && (
            <div className="auth-hint" role="note">
              <Icon name="info" size={18} />
              <span>
                테스트 계정: <b>user1</b> ~ <b>user10</b> / 비밀번호 <b>1234</b>
              </span>
            </div>
          )}

          <label className="auth-field">
            <span>아이디</span>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              placeholder={signup ? '영문 소문자로 시작, 3~32자' : 'user1'}
              autoFocus
              required
            />
          </label>
          {signup && (
            <label className="auth-field">
              <span>
                표시 이름 <em>(선택)</em>
              </span>
              <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} autoComplete="nickname" placeholder="홍길동" />
            </label>
          )}
          <label className="auth-field">
            <span>비밀번호</span>
            <div className="auth-password">
              <input
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete={signup ? 'new-password' : 'current-password'}
                placeholder={signup ? '4자 이상' : '••••'}
                required
              />
              <button type="button" onClick={() => setShowPassword(!showPassword)} aria-label={showPassword ? '비밀번호 숨기기' : '비밀번호 보기'}>
                <Icon name={showPassword ? 'visibility_off' : 'visibility'} size={18} />
              </button>
            </div>
          </label>

          {error && (
            <div className="auth-error" role="alert">
              <Icon name="error" size={18} />
              {error}
            </div>
          )}

          <button type="submit" className="sbtn sbtn-primary sbtn-block sbtn-lg" disabled={busy || !username || !password}>
            {busy ? '잠시만요…' : signup ? '가입하고 시작하기' : '로그인'}
          </button>

          <p className="auth-switch muted">
            {signup ? '이미 계정이 있나요? ' : '처음이신가요? '}
            <Link to={otherLink}>{signup ? '로그인' : '회원가입'}</Link>
          </p>
        </form>
      </main>
    </div>
  );
}
