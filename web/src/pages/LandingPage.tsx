import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { Icon } from '../components/Icon';
import { UserMenu } from '../components/SiteParts';
import { LiveTopology } from '../components/topolio/LiveTopology';
import { NetworkBackdrop } from '../components/topolio/NetworkBackdrop';
import { Reveal } from '../components/topolio/Reveal';
import { TopolioBrand } from '../components/topolio/TopolioBrand';
import { TypingLine } from '../components/topolio/TypingLine';
import { moveSpotlight } from '../lib/motion';
import type { TypedLine } from '../lib/motion';
import { useSession } from '../store/session';
import '../styles/topolio.css';

const HERO_CLI: TypedLine[] = [
  { prompt: 'R1#', command: 'show ip route' },
  { prompt: 'R1(config)#', command: 'router ospf 1' },
  { prompt: 'R1(config-router)#', command: 'network 10.0.0.0 0.0.0.255 area 0' },
  { prompt: 'PC1>', command: 'ping 192.168.10.100' },
];

const SWITCH_CLI: TypedLine[] = [
  { prompt: 'SW1(config)#', command: 'vlan 10' },
  { prompt: 'SW1(config-vlan)#', command: 'name SALES' },
  { prompt: 'SW1(config)#', command: 'spanning-tree mode rapid-pvst' },
  { prompt: 'SW1#', command: 'show vlan brief' },
];

const PROTOCOLS: [string, string][] = [
  ['ARP', '#f59e0b'],
  ['ICMP', '#7c3aed'],
  ['DHCP', '#10b981'],
  ['DNS', '#06b6d4'],
  ['HTTP', '#2563eb'],
  ['BPDU', '#0ea5e9'],
  ['LACP', '#4f46e5'],
  ['HSRP', '#ec4899'],
  ['OSPF', '#f97316'],
];

const DEVICES = [
  { icon: 'router', name: '라우터' },
  { icon: 'device_hub', name: 'L2 스위치' },
  { icon: 'hub', name: 'L3 스위치' },
  { icon: 'computer', name: 'PC' },
  { icon: 'dns', name: '서버' },
  { icon: 'shield', name: '방화벽' },
];

const STEPS = [
  { icon: 'drag_pan', title: '장비 놓기', text: '팔레트에서 라우터, 스위치, PC, 서버, 방화벽을 캔버스로 끌어 놓아요.' },
  { icon: 'cable', title: '케이블 연결', text: '포트끼리 케이블을 이으면 링크 불빛으로 연결 상태가 바로 보여요.' },
  { icon: 'terminal', title: '설정하고 확인', text: 'CLI로 설정하고 ping을 보내면 패킷이 케이블 위를 따라 움직여요.' },
];

/** The public main page. */
export function LandingPage() {
  const user = useSession((s) => s.user);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [scrolled, setScrolled] = useState(false);

  // The header gets a border and a stronger glass once the page scrolls.
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const onScroll = () => setScrolled(el.scrollTop > 8);
    el.addEventListener('scroll', onScroll, { passive: true });
    return () => el.removeEventListener('scroll', onScroll);
  }, []);

  const startLink = user ? '/workspaces' : '/signup';

  return (
    <div className="tp" ref={scrollRef}>
      <NetworkBackdrop />

      <header className={`tp-header${scrolled ? ' scrolled' : ''}`}>
        <div className="tp-container tp-header-row">
          <TopolioBrand />
          <nav className="tp-nav">
            {user ? (
              <>
                <Link to="/workspaces" className="tp-nav-link">
                  작업공간
                </Link>
                <UserMenu />
              </>
            ) : (
              <>
                <Link to="/login" className="tp-nav-link">
                  로그인
                </Link>
                <Link to="/signup" className="tp-btn tp-btn-sm">
                  회원가입
                </Link>
              </>
            )}
          </nav>
        </div>
      </header>

      <main className="tp-container">
        <section className="tp-hero">
          <div className="tp-hero-copy">
            <span className="tp-badge tp-rise" style={{ '--d': '0.05s' } as React.CSSProperties}>
              <span className="tp-pulse-dot" />
              브라우저에서 바로 쓰는 네트워크 실습
            </span>
            <h1 className="tp-rise" style={{ '--d': '0.15s' } as React.CSSProperties}>
              설치 없이 그리고, 설정하고,
              <br />
              <span className="tp-grad">패킷이 흐르는 걸 보세요</span>
            </h1>
            <p className="tp-lead tp-rise" style={{ '--d': '0.25s' } as React.CSSProperties}>
              <strong>Topolio(토폴리오)</strong>는 라우터와 스위치, PC, 서버를 캔버스에 놓고 IOS 스타일 CLI로 설정하는 웹 네트워크
              시뮬레이터예요. 실습은 작업공간에 저장돼서 언제든 이어서 할 수 있어요.
            </p>
            <div className="tp-cta-row tp-rise" style={{ '--d': '0.35s' } as React.CSSProperties}>
              <Link to={startLink} className="tp-btn">
                {user ? '작업공간 열기' : '무료로 시작하기'}
                <Icon name="arrow_forward" size={18} className="tp-btn-arrow" />
              </Link>
              {!user && (
                <Link to="/login" className="tp-btn tp-btn-ghost">
                  로그인
                </Link>
              )}
            </div>
            <div className="tp-cli-pill tp-rise" style={{ '--d': '0.45s' } as React.CSSProperties}>
              <TypingLine lines={HERO_CLI} startDelay={1200} />
            </div>
          </div>

          <div className="tp-hero-visual tp-rise" style={{ '--d': '0.3s' } as React.CSSProperties}>
            <LiveTopology />
          </div>
        </section>

        <Reveal className="tp-device-strip">
          {DEVICES.map((d) => (
            <span key={d.name} className="tp-device">
              <Icon name={d.icon} size={20} />
              {d.name}
            </span>
          ))}
        </Reveal>

        <section className="tp-section">
          <Reveal className="tp-section-head">
            <span className="tp-kicker">FEATURES</span>
            <h2>
              실제 장비를 만지듯,
              <br />
              <span className="tp-grad">눈으로 보며 배우는 네트워크</span>
            </h2>
          </Reveal>

          <div className="tp-features">
            <Reveal delay={0}>
              <article className="tp-fcard" onPointerMove={moveSpotlight}>
                <span className="tp-ficon">
                  <Icon name="lan" size={22} />
                </span>
                <h3>라우터 · L2/L3 스위치 · PC · 서버 · 방화벽</h3>
                <p>팔레트에서 끌어다 놓고 케이블로 연결하면 포트 상태가 바로 보여요.</p>
                <div className="tp-fviz">
                  <div className="tp-ports">
                    <div className="tp-port">
                      <i />
                      R1 Gi0/0<em>up / up</em>
                    </div>
                    <div className="tp-port">
                      <i />
                      SW1 Gi1/0/1<em>up / up</em>
                    </div>
                    <div className="tp-port down">
                      <i />
                      FW1 Gi0/2<em>down</em>
                    </div>
                  </div>
                </div>
              </article>
            </Reveal>

            <Reveal delay={0.1}>
              <article className="tp-fcard" onPointerMove={moveSpotlight}>
                <span className="tp-ficon">
                  <Icon name="terminal" size={22} />
                </span>
                <h3>IOS 스타일 CLI</h3>
                <p>약어, ? 도움말, Tab 완성까지. 콘솔 케이블이나 Telnet/SSH로 다른 장비에 접속할 수도 있어요.</p>
                <div className="tp-fviz">
                  <div className="tp-mini-term">
                    <div className="tp-dots">
                      <i />
                      <i />
                      <i />
                    </div>
                    <TypingLine lines={SWITCH_CLI} startDelay={600} />
                  </div>
                </div>
              </article>
            </Reveal>

            <Reveal delay={0.2}>
              <article className="tp-fcard" onPointerMove={moveSpotlight}>
                <span className="tp-ficon">
                  <Icon name="conversion_path" size={22} />
                </span>
                <h3>패킷 흐름 보기</h3>
                <p>패킷이 케이블 위를 움직이는 걸 보고, 캡처를 켜면 계층별 내용을 열어 볼 수 있어요.</p>
                <div className="tp-fviz">
                  <div className="tp-marquee">
                    <div className="tp-marquee-track">
                      {[...PROTOCOLS, ...PROTOCOLS].map(([name, color], i) => (
                        <span
                          key={i}
                          className="tp-chip on"
                          style={{ '--c': color } as React.CSSProperties}
                          aria-hidden={i >= PROTOCOLS.length}
                        >
                          <i />
                          {name}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="tp-wire" />
                </div>
              </article>
            </Reveal>

            <Reveal delay={0}>
              <article className="tp-fcard" onPointerMove={moveSpotlight}>
                <span className="tp-ficon">
                  <Icon name="dns" size={22} />
                </span>
                <h3>DNS · DHCP · HTTP · NTP 서버</h3>
                <p>서버에 서비스를 켜고 PC의 웹 브라우저와 nslookup으로 직접 확인해요.</p>
                <div className="tp-fviz">
                  <div className="tp-browser">
                    <div className="tp-browser-bar">
                      <Icon name="lock" size={14} />
                      http://www.topolio.lab
                    </div>
                    <div className="tp-browser-load" />
                    <div className="tp-browser-body">
                      <b />
                      <span />
                      <span />
                    </div>
                  </div>
                </div>
              </article>
            </Reveal>

            <Reveal delay={0.1}>
              <article className="tp-fcard" onPointerMove={moveSpotlight}>
                <span className="tp-ficon">
                  <Icon name="alt_route" size={22} />
                </span>
                <h3>라우팅과 보안</h3>
                <p>OSPF, RIP, NAT/PAT, ACL, GRE/IPsec, 방화벽 정책까지 설정하고 결과를 확인해요.</p>
                <div className="tp-fviz">
                  <div className="tp-routes">
                    <div>
                      <b>O</b> 10.1.0.0/24 <em>[110/2] via 10.0.12.2</em>
                    </div>
                    <div>
                      <b>R</b> 172.16.0.0/16 <em>[120/1] via 10.0.13.3</em>
                    </div>
                    <div>
                      <b>S*</b> 0.0.0.0/0 <em>via 203.0.113.1</em>
                    </div>
                  </div>
                </div>
              </article>
            </Reveal>

            <Reveal delay={0.2}>
              <article className="tp-fcard" onPointerMove={moveSpotlight}>
                <span className="tp-ficon">
                  <Icon name="cloud_done" size={22} />
                </span>
                <h3>작업공간에 자동 저장</h3>
                <p>실습은 계정별 작업공간에 저장돼요. 실행 취소와 다시 실행도 돼요.</p>
                <div className="tp-fviz">
                  <div className="tp-saves">
                    <div>
                      <Icon name="folder" size={16} />
                      OSPF 멀티 에어리어<em>저장됨</em>
                    </div>
                    <div>
                      <Icon name="folder" size={16} />
                      VLAN 기본 실습<em>저장됨</em>
                    </div>
                    <div className="saving">
                      <Icon name="folder" size={16} />새 작업공간<em>저장 중</em>
                    </div>
                  </div>
                </div>
              </article>
            </Reveal>
          </div>
        </section>

        <section className="tp-section">
          <Reveal className="tp-section-head">
            <span className="tp-kicker">HOW IT WORKS</span>
            <h2>세 단계면 첫 패킷이 흘러요</h2>
          </Reveal>
          <div className="tp-steps-row">
            <div className="tp-steps-wire" aria-hidden="true" />
            {STEPS.map((s, i) => (
              <Reveal key={s.title} className="tp-step" delay={i * 0.12}>
                <span className="tp-step-num">
                  <Icon name={s.icon} size={24} />
                  <small>{i + 1}</small>
                </span>
                <h3>{s.title}</h3>
                <p>{s.text}</p>
              </Reveal>
            ))}
          </div>
        </section>

        <Reveal as="section" className="tp-final">
          <div className="tp-final-inner">
            <h2>지금 바로 첫 토폴로지를 만들어 보세요</h2>
            <p>설치도, 장비도 필요 없어요. 브라우저만 있으면 돼요.</p>
            <Link to={startLink} className="tp-btn tp-btn-light">
              {user ? '작업공간 열기' : '무료로 시작하기'}
              <Icon name="arrow_forward" size={18} className="tp-btn-arrow" />
            </Link>
          </div>
        </Reveal>
      </main>

      <footer className="tp-footer">© Topolio (토폴리오) · 학습용 네트워크 시뮬레이터</footer>
    </div>
  );
}
