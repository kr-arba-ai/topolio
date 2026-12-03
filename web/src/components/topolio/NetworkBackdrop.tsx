import { useEffect, useRef } from 'react';
import { usePrefersReducedMotion } from '../../lib/motion';

/** Packet colours, as "r,g,b" so the alpha can change. */
const PACKET_COLORS = ['37,99,235', '124,58,237', '6,182,212', '16,185,129', '245,158,11'];
/** Two dots closer than this (px) are joined by a faint cable. */
const LINK_DISTANCE = 150;
/** Cables to the mouse pointer reach this far (px). */
const POINTER_DISTANCE = 170;
const MAX_PACKETS = 22;
/** A new packet sets off at most this often (ms). */
const SPAWN_EVERY = 320;

interface Dot {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
}

interface Packet {
  from: Dot;
  to: Dot;
  /** 0 at `from`, 1 at `to`. */
  t: number;
  speed: number;
  color: string;
}

/**
 * The page background: drifting dots joined by faint cables, with coloured
 * packets travelling along them and cables reaching towards the pointer.
 * Drawn on one fixed canvas; with reduced motion it is drawn once and stays still.
 */
export function NetworkBackdrop() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const reduced = usePrefersReducedMotion();

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx) return;

    let width = 0;
    let height = 0;
    let dots: Dot[] = [];
    let packets: Packet[] = [];
    let lastSpawn = 0;
    let frameId = 0;
    const pointer = { x: -9999, y: -9999 };

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      // Fewer dots on small screens keeps phones fast.
      const count = Math.round(Math.min(70, Math.max(22, (width * height) / 24000)));
      dots = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.28,
        vy: (Math.random() - 0.5) * 0.28,
        r: 1.4 + Math.random() * 1.6,
      }));
      packets = [];
    };

    const draw = (now: number) => {
      ctx.clearRect(0, 0, width, height);

      for (const d of dots) {
        d.x += d.vx;
        d.y += d.vy;
        if (d.x < 0 || d.x > width) d.vx *= -1;
        if (d.y < 0 || d.y > height) d.vy *= -1;
      }

      // Cables between nearby dots, and towards the pointer.
      const cables: [Dot, Dot][] = [];
      ctx.lineWidth = 1;
      for (let i = 0; i < dots.length; i++) {
        const a = dots[i];
        for (let j = i + 1; j < dots.length; j++) {
          const b = dots[j];
          const dist = Math.hypot(a.x - b.x, a.y - b.y);
          if (dist < LINK_DISTANCE) {
            ctx.strokeStyle = `rgba(79,70,229,${(1 - dist / LINK_DISTANCE) * 0.2})`;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
            cables.push([a, b]);
          }
        }
        const toPointer = Math.hypot(a.x - pointer.x, a.y - pointer.y);
        if (toPointer < POINTER_DISTANCE) {
          ctx.strokeStyle = `rgba(37,99,235,${(1 - toPointer / POINTER_DISTANCE) * 0.35})`;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(pointer.x, pointer.y);
          ctx.stroke();
        }
      }

      // Send a new packet down a random cable now and then.
      if (now - lastSpawn > SPAWN_EVERY && cables.length > 0 && packets.length < MAX_PACKETS) {
        const [from, to] = cables[Math.floor(Math.random() * cables.length)];
        const color = PACKET_COLORS[Math.floor(Math.random() * PACKET_COLORS.length)];
        packets.push({ from, to, t: 0, speed: 0.008 + Math.random() * 0.01, color });
        lastSpawn = now;
      }

      // Move packets; drop them when they arrive or their cable stretches too far.
      packets = packets.filter((p) => {
        p.t += p.speed;
        const stretched = Math.hypot(p.from.x - p.to.x, p.from.y - p.to.y) > LINK_DISTANCE * 1.25;
        if (p.t >= 1 || stretched) return false;
        const x = p.from.x + (p.to.x - p.from.x) * p.t;
        const y = p.from.y + (p.to.y - p.from.y) * p.t;
        ctx.fillStyle = `rgba(${p.color},.16)`;
        ctx.beginPath();
        ctx.arc(x, y, 7, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = `rgba(${p.color},.9)`;
        ctx.beginPath();
        ctx.arc(x, y, 2.6, 0, Math.PI * 2);
        ctx.fill();
        return true;
      });

      ctx.fillStyle = 'rgba(99,102,241,.45)';
      for (const d of dots) {
        ctx.beginPath();
        ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
        ctx.fill();
      }

      if (!reduced) frameId = requestAnimationFrame(draw);
    };

    const onResize = () => {
      resize();
      if (reduced) draw(0);
    };
    const onPointerMove = (e: PointerEvent) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    };
    const onPointerLeave = () => {
      pointer.x = -9999;
      pointer.y = -9999;
    };

    resize();
    frameId = requestAnimationFrame(draw);
    window.addEventListener('resize', onResize);
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    document.addEventListener('pointerleave', onPointerLeave);
    return () => {
      cancelAnimationFrame(frameId);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onPointerMove);
      document.removeEventListener('pointerleave', onPointerLeave);
    };
  }, [reduced]);

  return (
    <div className="tp-backdrop" aria-hidden="true">
      <canvas ref={canvasRef} className="tp-backdrop-canvas" />
      <div className="tp-orb tp-orb-a" />
      <div className="tp-orb tp-orb-b" />
      <div className="tp-orb tp-orb-c" />
    </div>
  );
}
