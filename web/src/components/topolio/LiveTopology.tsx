import { useEffect, useRef, useState } from 'react';
import { Icon } from '../Icon';
import { sleep, usePrefersReducedMotion } from '../../lib/motion';

// A small, made-up lab drawn in a 480 × 400 box. It is only an illustration:
// the packets follow scripted scenarios, nothing talks to the simulator.

const VIEW_W = 480;
const VIEW_H = 400;

type NodeId = 'R1' | 'SW1' | 'PC1' | 'SRV1' | 'PC2';

interface TopoNode {
  id: NodeId;
  icon: string;
  x: number;
  y: number;
  core?: boolean;
}

const NODES: TopoNode[] = [
  { id: 'R1', icon: 'router', x: 240, y: 62 },
  { id: 'SW1', icon: 'device_hub', x: 240, y: 190, core: true },
  { id: 'PC1', icon: 'computer', x: 96, y: 326 },
  { id: 'SRV1', icon: 'dns', x: 240, y: 326 },
  { id: 'PC2', icon: 'computer', x: 384, y: 326 },
];

type Point = [number, number];

interface TopoLink {
  ends: [NodeId, NodeId];
  /** Cubic Bézier from ends[0] to ends[1]: start, control 1, control 2, end. */
  curve: [Point, Point, Point, Point];
}

const LINKS = {
  r1: {
    ends: ['R1', 'SW1'],
    curve: [
      [240, 62],
      [240, 62],
      [240, 190],
      [240, 190],
    ],
  },
  pc1: {
    ends: ['SW1', 'PC1'],
    curve: [
      [240, 190],
      [240, 265],
      [96, 250],
      [96, 326],
    ],
  },
  srv1: {
    ends: ['SW1', 'SRV1'],
    curve: [
      [240, 190],
      [240, 190],
      [240, 326],
      [240, 326],
    ],
  },
  pc2: {
    ends: ['SW1', 'PC2'],
    curve: [
      [240, 190],
      [240, 265],
      [384, 250],
      [384, 326],
    ],
  },
} satisfies Record<string, TopoLink>;

type LinkId = keyof typeof LINKS;

function curvePath([[x0, y0], [x1, y1], [x2, y2], [x3, y3]]: TopoLink['curve']): string {
  return `M${x0},${y0} C${x1},${y1} ${x2},${y2} ${x3},${y3}`;
}

/** The point at `t` (0..1) along a cubic Bézier. */
function pointOnCurve([p0, p1, p2, p3]: TopoLink['curve'], t: number): Point {
  const u = 1 - t;
  const a = u * u * u;
  const b = 3 * u * u * t;
  const c = 3 * u * t * t;
  const d = t * t * t;
  return [a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0], a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]];
}

const easeInOut = (t: number) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);

interface Step {
  title: string;
  detail: string;
  /** Packets that travel at the same time: [link, node they leave from]. */
  moves: [LinkId, NodeId][];
}

interface Scenario {
  proto: string;
  color: string;
  steps: Step[];
}

const SCENARIOS: Scenario[] = [
  {
    proto: 'DHCP',
    color: '#10b981',
    steps: [
      { title: 'DHCP Discover', detail: 'PC2 · 0.0.0.0 → 255.255.255.255 (UDP 67)', moves: [['pc2', 'PC2']] },
      {
        title: 'DHCP Discover · 브로드캐스트',
        detail: 'SW1 → 들어온 포트를 뺀 모든 포트로',
        moves: [
          ['r1', 'SW1'],
          ['pc1', 'SW1'],
          ['srv1', 'SW1'],
        ],
      },
      { title: 'DHCP Offer', detail: 'SRV1 → PC2 · 192.168.10.12 제안', moves: [['srv1', 'SRV1']] },
      { title: 'DHCP Offer', detail: 'SW1 → PC2 · 주소 받기 완료', moves: [['pc2', 'SW1']] },
    ],
  },
  {
    proto: 'DNS',
    color: '#06b6d4',
    steps: [
      { title: 'DNS Query · www.topolio.lab', detail: 'PC1 → 192.168.10.100 (UDP 53)', moves: [['pc1', 'PC1']] },
      { title: 'DNS Query', detail: 'SW1 → SRV1 · MAC 테이블을 보고 전달', moves: [['srv1', 'SW1']] },
      { title: 'DNS Response', detail: 'SRV1 → PC1 · A 192.168.10.100', moves: [['srv1', 'SRV1']] },
      { title: 'DNS Response', detail: 'SW1 → PC1 · 이름 풀이 완료', moves: [['pc1', 'SW1']] },
    ],
  },
  {
    proto: 'HTTP',
    color: '#2563eb',
    steps: [
      { title: 'HTTP GET /', detail: 'PC1 → www.topolio.lab (TCP 80)', moves: [['pc1', 'PC1']] },
      { title: 'HTTP GET /', detail: 'SW1 → SRV1', moves: [['srv1', 'SW1']] },
      { title: 'HTTP 200 OK', detail: 'SRV1 → PC1 · 웹 페이지 응답', moves: [['srv1', 'SRV1']] },
      { title: 'HTTP 200 OK', detail: 'SW1 → PC1 · 브라우저에 표시', moves: [['pc1', 'SW1']] },
    ],
  },
  {
    proto: 'ICMP',
    color: '#7c3aed',
    steps: [
      { title: 'ICMP Echo Request', detail: 'PC2 → 10.0.0.1 · ping', moves: [['pc2', 'PC2']] },
      { title: 'ICMP Echo Request', detail: 'SW1 → R1 · 라우팅 테이블을 보고 전달', moves: [['r1', 'SW1']] },
      { title: 'ICMP Echo Reply', detail: '10.0.0.1 → 192.168.10.12', moves: [['r1', 'R1']] },
      { title: 'ICMP Echo Reply', detail: 'SW1 → PC2 · ping 성공', moves: [['pc2', 'SW1']] },
    ],
  },
];

const SVG_NS = 'http://www.w3.org/2000/svg';
/** The packet is a bright head with a fading tail; `lag` is how far each part trails. */
const PACKET_PARTS = [
  { r: 14, opacity: 0.16, lag: 0 },
  { r: 3, opacity: 0.25, lag: 3 },
  { r: 4, opacity: 0.4, lag: 2 },
  { r: 5, opacity: 0.65, lag: 1 },
  { r: 6.5, opacity: 1, lag: 0 },
];
const PACKET_DURATION = 950;

/**
 * A card showing a little lab where DHCP, DNS, HTTP and ICMP packets take
 * turns travelling between devices, with a caption explaining each hop.
 */
export function LiveTopology({ tilt = true }: { tilt?: boolean }) {
  const reduced = usePrefersReducedMotion();
  const [scenarioIndex, setScenarioIndex] = useState(3);
  const [stepIndex, setStepIndex] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);
  const frameRef = useRef<HTMLDivElement>(null);
  const packetLayerRef = useRef<SVGGElement>(null);

  // Runs the scenarios one after another, for as long as the card is shown.
  useEffect(() => {
    if (reduced) {
      setScenarioIndex(3);
      setStepIndex(0);
      return;
    }
    const abort = new AbortController();
    const { signal } = abort;

    const flash = (id: NodeId, color: string) => {
      const el = rootRef.current?.querySelector<HTMLElement>(`[data-node="${id}"]`);
      if (!el) return;
      el.style.setProperty('--hit', color);
      el.classList.add('hit');
      window.setTimeout(() => el.classList.remove('hit'), 600);
    };

    const sendPacket = (linkId: LinkId, from: NodeId, color: string) =>
      new Promise<void>((resolve) => {
        const layer = packetLayerRef.current;
        if (!layer) return resolve();
        const link: TopoLink = LINKS[linkId];
        const forward = from === link.ends[0];
        const to = forward ? link.ends[1] : link.ends[0];

        const group = document.createElementNS(SVG_NS, 'g');
        const parts = PACKET_PARTS.map((spec) => {
          const circle = document.createElementNS(SVG_NS, 'circle');
          circle.setAttribute('r', String(spec.r));
          circle.setAttribute('fill', color);
          circle.setAttribute('opacity', String(spec.opacity));
          if (spec.opacity === 1) circle.style.filter = `drop-shadow(0 0 5px ${color})`;
          group.appendChild(circle);
          return { circle, lag: spec.lag };
        });
        layer.appendChild(group);
        flash(from, color);

        const start = performance.now();
        const tick = (now: number) => {
          if (signal.aborted) {
            group.remove();
            return resolve();
          }
          const progress = Math.min(1, (now - start) / PACKET_DURATION);
          const eased = easeInOut(progress);
          for (const { circle, lag } of parts) {
            const along = Math.max(0, eased - lag * 0.035);
            const [x, y] = pointOnCurve(link.curve, forward ? along : 1 - along);
            circle.setAttribute('cx', String(x));
            circle.setAttribute('cy', String(y));
          }
          if (progress < 1) {
            requestAnimationFrame(tick);
          } else {
            group.remove();
            flash(to, color);
            resolve();
          }
        };
        requestAnimationFrame(tick);
      });

    (async () => {
      await sleep(900, signal);
      for (;;) {
        for (let s = 0; s < SCENARIOS.length; s++) {
          const scenario = SCENARIOS[s];
          for (let i = 0; i < scenario.steps.length; i++) {
            setScenarioIndex(s);
            setStepIndex(i);
            await Promise.all(scenario.steps[i].moves.map(([link, from]) => sendPacket(link, from, scenario.color)));
            await sleep(260, signal);
          }
          await sleep(700, signal);
        }
      }
    })().catch(() => {
      // Aborted on unmount.
    });
    return () => abort.abort();
  }, [reduced]);

  // A gentle 3D tilt that follows the pointer (mouse only).
  const canTilt = tilt && !reduced && window.matchMedia('(hover: hover)').matches;
  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const frame = frameRef.current;
    if (!canTilt || !frame) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = (e.clientX - rect.left) / rect.width - 0.5;
    const y = (e.clientY - rect.top) / rect.height - 0.5;
    frame.style.transform = `rotateY(${x * 6}deg) rotateX(${-y * 5}deg)`;
  };
  const onPointerLeave = () => {
    if (frameRef.current) frameRef.current.style.transform = '';
  };

  const scenario = SCENARIOS[scenarioIndex];
  const step = scenario.steps[stepIndex];

  return (
    <div className="tp-topo-tilt" ref={rootRef} onPointerMove={onPointerMove} onPointerLeave={onPointerLeave}>
      <div className="tp-topo-frame" ref={frameRef}>
        <div className="tp-topo-inner">
          <div className="tp-topo-head">
            <span className="tp-live">
              <span className="tp-pulse-dot" />
              LIVE 시뮬레이션
            </span>
            <span className="tp-legend">
              {SCENARIOS.map((s) => (
                <span
                  key={s.proto}
                  className={`tp-chip${s.proto === scenario.proto ? ' on' : ''}`}
                  style={{ '--c': s.color } as React.CSSProperties}
                >
                  <i />
                  {s.proto}
                </span>
              ))}
            </span>
          </div>

          <div className="tp-topo-canvas">
            <div className="tp-ripple">
              <i />
              <i />
              <i />
            </div>
            <svg viewBox={`0 0 ${VIEW_W} ${VIEW_H}`} preserveAspectRatio="none" aria-hidden="true">
              {Object.entries(LINKS).map(([id, link]) => (
                <path key={id} className="tp-link-base" d={curvePath(link.curve as TopoLink['curve'])} />
              ))}
              {Object.entries(LINKS).map(([id, link]) => (
                <path key={id} className="tp-link-flow" d={curvePath(link.curve as TopoLink['curve'])} />
              ))}
              <g ref={packetLayerRef} />
            </svg>
            {NODES.map((n) => (
              <div
                key={n.id}
                data-node={n.id}
                className={`tp-node${n.core ? ' core' : ''}`}
                style={{ left: `${(n.x / VIEW_W) * 100}%`, top: `${(n.y / VIEW_H) * 100}%` }}
              >
                <Icon name={n.icon} size={26} />
                <i className="tp-led" />
                <span className="tp-node-label">{n.id}</span>
              </div>
            ))}
          </div>

          <div className="tp-inspector" style={{ '--c': scenario.color } as React.CSSProperties}>
            <div key={`${scenarioIndex}-${stepIndex}-badge`} className="tp-proto-badge tp-swap">
              {scenario.proto}
            </div>
            <div key={`${scenarioIndex}-${stepIndex}-text`} className="tp-inspector-text tp-swap">
              <div className="tp-inspector-title">{step.title}</div>
              <div className="tp-inspector-detail">{step.detail}</div>
            </div>
            <div className="tp-steps">
              {scenario.steps.map((_, i) => (
                <i key={i} className={i === stepIndex ? 'on' : ''} />
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
