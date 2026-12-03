import { useEffect, useState } from 'react';
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router';
import { ApiError, api, type AuthProvider } from '../api/rest';
import { Icon } from '../components/Icon';
import { LiveTopology } from '../components/topolio/LiveTopology';
import { NetworkBackdrop } from '../components/topolio/NetworkBackdrop';
import { TopolioBrand } from '../components/topolio/TopolioBrand';
import { useSession } from '../store/session';
import '../styles/topolio.css';

/** Where to go after logging in: `?next=` if it is a local path. */
function useNext(): string {
  const [params] = useSearchParams();
  const next = params.get('next') ?? '';
  return next.startsWith('/') && !next.startsWith('//') ? next : '/workspaces';
}

const HIGHLIGHTS = [
  { icon: 'lan', text: '라우터 · L2/L3 스위치 · PC · 서버 · 방화벽' },
  { icon: 'terminal', text: 'VLAN부터 OSPF, NAT, ACL까지 IOS 스타일 CLI' },
  { icon: 'conversion_path', text: '케이블 위를 움직이는 패킷과 계층별 캡처' },
  { icon: 'cloud_done', text: '작업공간에 자동 저장' },
];

/** Login and sign-up share one layout: a live showcase on the left, the form on the right. */
export function AuthPage({ mode }: { mode: 'login' | 'signup' }) {
  const user = useSession((s) => s.user);
  const setUser = useSession((s) => s.setUser);
  const navigate = useNavigate();
  const next = useNext();
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  // A failed SNS login comes back as /login?error=...
  const [params] = useSearchParams();
  const [error, setError] = useState<string | null>(params.get('error'));
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<AuthProvider[]>([]);

  useEffect(() => {
    api.providers().then(setProviders, () => setProviders([]));
  }, []);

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
    <div className="tp tp-auth">
      <NetworkBackdrop />

      <header className="tp-auth-top">
        <TopolioBrand />
        <span className="tp-auth-top-switch">
          <span className="tp-muted">{signup ? '이미 계정이 있나요?' : '계정이 없나요?'}</span>
          <Link to={otherLink} className="tp-btn tp-btn-ghost tp-btn-sm">
            {signup ? '로그인' : '회원가입'}
          </Link>
        </span>
      </header>

      <main className="tp-auth-body">
        <section className="tp-auth-showcase">
          <span className="tp-badge tp-rise" style={{ '--d': '0.05s' } as React.CSSProperties}>
            <span className="tp-pulse-dot" />
            {signup ? '1분이면 시작해요' : '실습을 이어서 해요'}
          </span>
          <h2 className="tp-rise" style={{ '--d': '0.12s' } as React.CSSProperties}>
            네트워크를 직접 만들고
            <br />
            <span className="tp-grad">패킷이 흐르는 걸 확인하세요</span>
          </h2>
          <ul className="tp-auth-highlights tp-rise" style={{ '--d': '0.2s' } as React.CSSProperties}>
            {HIGHLIGHTS.map((h) => (
              <li key={h.text}>
                <span>
                  <Icon name={h.icon} size={18} />
                </span>
                {h.text}
              </li>
            ))}
          </ul>
          <div className="tp-auth-visual tp-rise" style={{ '--d': '0.28s' } as React.CSSProperties}>
            <LiveTopology tilt={false} />
          </div>
        </section>

        <section className="tp-auth-panel tp-rise" style={{ '--d': '0.18s' } as React.CSSProperties}>
          <div className="tp-auth-glow">
            <form className="tp-auth-card" onSubmit={submit} noValidate>
              <h1>{signup ? 'Topolio 계정 만들기' : '다시 오신 걸 환영해요'}</h1>
              <p className="tp-muted">
                {signup ? '아이디와 비밀번호만 있으면 바로 시작할 수 있어요.' : '아이디와 비밀번호로 로그인하세요.'}
              </p>

              <label className="tp-field">
                <span>아이디</span>
                <span className="tp-input">
                  <Icon name="person" size={18} />
                  <input
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    placeholder={signup ? '영문 소문자로 시작, 3~32자' : '아이디'}
                    autoFocus
                    required
                  />
                </span>
              </label>
              {signup && (
                <label className="tp-field">
                  <span>
                    표시 이름 <em>(선택)</em>
                  </span>
                  <span className="tp-input">
                    <Icon name="badge" size={18} />
                    <input
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      autoComplete="nickname"
                      placeholder="홍길동"
                    />
                  </span>
                </label>
              )}
              <label className="tp-field">
                <span>비밀번호</span>
                <span className="tp-input">
                  <Icon name="lock" size={18} />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete={signup ? 'new-password' : 'current-password'}
                    placeholder={signup ? '4자 이상' : '••••'}
                    required
                  />
                  <button
                    type="button"
                    className="tp-input-action"
                    onClick={() => setShowPassword(!showPassword)}
                    aria-label={showPassword ? '비밀번호 숨기기' : '비밀번호 보기'}
                  >
                    <Icon name={showPassword ? 'visibility_off' : 'visibility'} size={18} />
                  </button>
                </span>
              </label>

              {error && (
                <div className="tp-auth-error" role="alert">
                  <Icon name="error" size={18} />
                  {error}
                </div>
              )}

              <button type="submit" className="tp-btn tp-btn-block" disabled={busy || !username || !password}>
                {busy ? '잠시만요…' : signup ? '가입하고 시작하기' : '로그인'}
                {!busy && <Icon name="arrow_forward" size={18} className="tp-btn-arrow" />}
              </button>

              {providers.length > 0 && (
                <>
                  <div className="tp-auth-divider">
                    <span>또는</span>
                  </div>
                  <div className="tp-auth-sns">
                    {providers.map((p) => (
                      // A full page load: the server redirects to the provider.
                      <a
                        key={p.id}
                        className={`tp-btn tp-btn-ghost tp-btn-block sns-${p.id}`}
                        href={`/api/auth/oauth/${encodeURIComponent(p.id)}/start?next=${encodeURIComponent(next)}`}
                      >
                        {p.name}로 계속하기
                      </a>
                    ))}
                  </div>
                </>
              )}

              <p className="tp-auth-switch tp-muted">
                {signup ? '이미 계정이 있나요? ' : '처음이신가요? '}
                <Link to={otherLink}>{signup ? '로그인' : '회원가입'}</Link>
              </p>
            </form>
          </div>
        </section>
      </main>
    </div>
  );
}
