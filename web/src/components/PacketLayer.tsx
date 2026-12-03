import { useEffect, useRef, useState } from 'react';
import type { DeviceId, LinkId, PacketEvent } from '../api/protocol';
import { lerp, type Point, shiftPair } from '../lib/geometry';
import { kindColor } from '../lib/packets';
import { useEditor } from '../store/editor';
import { useSettings } from '../store/settings';

/** At 1× a packet takes this many times the server's duration_ms to cross a cable. */
const BASE_SLOWDOWN = 2;
/** Playback never falls further behind the simulation than this (ms on screen). */
const MAX_LAG_MS = 4000;

/** Screen ms per simulated ms at the current speed setting. */
function animScale(): number {
  return BASE_SLOWDOWN / (useSettings.getState().animSpeed || 1);
}

interface Flight {
  event: PacketEvent;
  /** Screen time the flight starts; may be in the future (waiting its turn). */
  startedAt: number;
  /** On-screen travel time: duration_ms × animScale(). */
  duration: number;
}

/**
 * Maps simulation time to screen time: sim time `sim` is shown at screen
 * time `real`, and later sim times are stretched by `scale`. Every packet
 * goes through it, so hops keep their order and spacing at any speed.
 */
interface Timeline {
  real: number;
  sim: number;
  scale: number;
}

/**
 * Envelopes travelling along cables. Only this layer re-renders every
 * animation frame; it listens to the store for newly arrived packets.
 */
export function PacketLayer({ positions, offsets }: { positions: Map<DeviceId, Point>; offsets: Map<LinkId, number> }) {
  const links = useEditor((s) => s.topology?.links);
  const [flights, setFlights] = useState<Flight[]>([]);
  const [now, setNow] = useState(() => performance.now());
  const frame = useRef<number | undefined>(undefined);
  const timeline = useRef<Timeline | null>(null);
  /** Screen time when the last scheduled flight ends. */
  const playedUntil = useRef(0);

  // Start a flight for each new packet that passes the filter.
  useEffect(
    () =>
      useEditor.subscribe((state, prev) => {
        if (state.events === prev.events || !useSettings.getState().animate) return;
        const lastSeen = prev.events.at(-1)?.id ?? 0;
        const fresh = state.events.filter((e) => e.id > lastSeen && !state.hiddenKinds.includes(e.kind));
        if (fresh.length === 0) return;
        const now = performance.now();
        const scale = animScale();
        let tl = timeline.current;
        // Nothing playing or the speed changed: start a new timeline here.
        if (!tl || tl.scale !== scale || playedUntil.current <= now) {
          tl = { real: now, sim: fresh[0].time_ms, scale };
        }
        const added = fresh.map((event) => {
          let startedAt = tl!.real + (event.time_ms - tl!.sim) * scale;
          // Too far behind (busy network, slow speed): skip ahead to now.
          if (startedAt - now > MAX_LAG_MS) {
            tl = { real: now, sim: event.time_ms, scale };
            startedAt = now;
          }
          startedAt = Math.max(startedAt, now);
          const duration = event.duration_ms * scale;
          playedUntil.current = Math.max(playedUntil.current, startedAt + duration);
          return { event, startedAt, duration };
        });
        timeline.current = tl;
        setFlights((f) => [...f, ...added]);
      }),
    [],
  );

  // Clear flights when animation is switched off.
  const animate = useSettings((s) => s.animate);
  useEffect(() => {
    if (!animate) {
      setFlights([]);
      timeline.current = null;
      playedUntil.current = 0;
    }
  }, [animate]);

  // Drive the animation while anything is in flight.
  useEffect(() => {
    if (flights.length === 0) return;
    const step = () => {
      const t = performance.now();
      setNow(t);
      setFlights((f) => f.filter((x) => t - x.startedAt < x.duration));
      frame.current = requestAnimationFrame(step);
    };
    frame.current = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame.current!);
  }, [flights.length > 0]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <g pointerEvents="none">
      {flights.map(({ event, startedAt, duration }) => {
        const link = links?.find((l) => l.id === event.link);
        const pa = link && positions.get(link.a.device);
        const pb = link && positions.get(link.b.device);
        if (now < startedAt || !link || !pa || !pb) return null;
        // Follow the cable as drawn (parallel cables are shifted sideways).
        const [a, b] = shiftPair(pa, pb, offsets.get(link.id) ?? 0);
        const [from, to] = event.from_device === link.a.device ? [a, b] : [b, a];
        const t = Math.min(1, Math.max(0, (now - startedAt) / duration));
        // A dropped packet (access list, port security, firewall) does not
        // travel: a red cross appears at the device that threw it away.
        if (event.kind === 'DROP' || event.kind === 'FIREWALL') {
          const at = event.from_device === link.a.device ? a : b;
          return <DropMarker key={event.id} at={lerp(at, event.from_device === link.a.device ? b : a, 0.22)} fade={t} />;
        }
        const p = lerp(from, to, t);
        return <Envelope key={event.id} at={p} color={kindColor(event.kind)} />;
      })}
    </g>
  );
}

function DropMarker({ at, fade }: { at: Point; fade: number }) {
  return (
    <g transform={`translate(${at.x} ${at.y})`} opacity={1 - fade * 0.6}>
      <circle r={11} fill="#dc2626" stroke="#fff" strokeWidth={1.5} />
      <path d="M-5 -5 L5 5 M5 -5 L-5 5" stroke="#fff" strokeWidth={2.4} strokeLinecap="round" />
    </g>
  );
}

function Envelope({ at, color }: { at: Point; color: string }) {
  return (
    <g transform={`translate(${at.x - 12} ${at.y - 8})`}>
      <rect width={24} height={16} rx={3} fill={color} stroke="#fff" strokeWidth={1.5} />
      <polyline points="2,3 12,10 22,3" fill="none" stroke="#fff" strokeWidth={1.5} />
    </g>
  );
}
