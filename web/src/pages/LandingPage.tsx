import { Link } from 'react-router';
import { Brand, UserMenu } from '../components/SiteParts';
import { Icon } from '../components/Icon';
import { useSession } from '../store/session';

const FEATURES = [
  { icon: 'lan', title: '라우터 · L2/L3 스위치 · PC', text: '끌어다 놓고 케이블로 연결하면 링크 상태가 바로 보여요.' },
  { icon: 'terminal', title: 'IOS 스타일 CLI', text: '약어, ? 도움말, Tab 완성까지. VLAN, 서브인터페이스, DHCP, RSTP, LACP, SVI, HSRP를 설정해 보세요.' },
  { icon: 'conversion_path', title: '패킷 흐름 보기', text: 'ARP, ICMP, DHCP, BPDU, LACP, HSRP가 케이블 위를 움직이고 계층별 내용을 열어 볼 수 있어요.' },
];

/** The public main page. */
export function LandingPage() {
  const user = useSession((s) => s.user);
  return (
    <div className="site">
      <header className="site-header">
        <Brand />
        <nav className="site-nav">
          {user ? (
            <>
              <Link to="/workspaces" className="sbtn sbtn-ghost">
                작업공간
              </Link>
              <UserMenu />
            </>
          ) : (
            <>
              <Link to="/login" className="sbtn sbtn-ghost">
                로그인
              </Link>
              <Link to="/signup" className="sbtn sbtn-primary">
                회원가입
              </Link>
            </>
          )}
        </nav>
      </header>

      <main className="hero">
        <div className="hero-text">
          <span className="eyebrow">브라우저에서 바로 쓰는 네트워크 실습</span>
          <h1>
            설치 없이 그리고, 설정하고,
            <br />
            <span className="grad">패킷이 움직이는 걸 보세요</span>
          </h1>
          <p className="lead">
            NetSim은 라우터와 스위치를 캔버스에 놓고 CLI로 설정하는 웹 네트워크 시뮬레이터예요. 실습은 작업공간에 저장돼서 어디서든 이어서 할 수
            있어요.
          </p>
          <div className="hero-cta">
            <Link to={user ? '/workspaces' : '/signup'} className="sbtn sbtn-primary sbtn-lg">
              {user ? '작업공간 열기' : '무료로 시작하기'}
              <Icon name="arrow_forward" size={18} />
            </Link>
            {!user && (
              <Link to="/login" className="sbtn sbtn-outline sbtn-lg">
                로그인
              </Link>
            )}
          </div>
        </div>
        <HeroDiagram />
      </main>

      <section className="features">
        {FEATURES.map((f) => (
          <div key={f.title} className="feature">
            <span className="feature-icon">
              <Icon name={f.icon} size={22} />
            </span>
            <h3>{f.title}</h3>
            <p>{f.text}</p>
          </div>
        ))}
      </section>

      <footer className="site-footer">© NetSim · 학습용 네트워크 시뮬레이터</footer>
    </div>
  );
}

/** A small decorative topology with a packet travelling along it. */
function HeroDiagram() {
  const nodes = [
    { x: 210, y: 60, icon: 'router' },
    { x: 210, y: 170, icon: 'device_hub' },
    { x: 80, y: 280, icon: 'computer' },
    { x: 210, y: 280, icon: 'computer' },
    { x: 340, y: 280, icon: 'computer' },
  ];
  const links = [
    [0, 1],
    [1, 2],
    [1, 3],
    [1, 4],
  ];
  return (
    <div className="hero-art" aria-hidden="true">
      <svg viewBox="0 0 420 340">
        {links.map(([a, b]) => (
          <line key={`${a}-${b}`} x1={nodes[a].x} y1={nodes[a].y} x2={nodes[b].x} y2={nodes[b].y} className="hero-link" />
        ))}
        <circle r="7" className="hero-packet">
          <animateMotion dur="3.2s" repeatCount="indefinite" path="M80,280 L210,170 L210,60 L210,170 L340,280" />
        </circle>
        {nodes.map((n, i) => (
          <g key={i} transform={`translate(${n.x - 28} ${n.y - 28})`}>
            <rect width="56" height="56" rx="14" className="hero-node" />
            <text x="28" y="30" className="ms hero-icon">
              {n.icon}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}
