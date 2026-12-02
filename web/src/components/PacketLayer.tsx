import { useEffect, useRef, useState } from 'react';
import type { DeviceId, PacketEvent } from '../api/protocol';
import { lerp, type Point } from '../lib/geometry';
import { kindColor } from '../lib/packets';
import { useEditor } from '../store/editor';

interface Flight {
  event: PacketEvent;
  startedAt: number;
}

/**
 * Envelopes travelling along cables. Only this layer re-renders every
 * animation frame; it listens to the store for newly arrived packets.
 */
export function PacketLayer({ positions }: { positions: Map<DeviceId, Point> }) {
  const [flights, setFlights] = useState<Flight[]>([]);
  const [now, setNow] = useState(() => performance.now());
  const frame = useRef<number | undefined>(undefined);

  // Start a flight for each new packet that passes the filter.
  useEffect(
    () =>
      useEditor.subscribe((state, prev) => {
        if (state.events === prev.events || !state.animate) return;
        const lastSeen = prev.events.at(-1)?.id ?? 0;
        const fresh = state.events.filter((e) => e.id > lastSeen && !state.hiddenKinds.includes(e.kind));
        if (fresh.length === 0) return;
        const t = performance.now();
        setFlights((f) => [...f, ...fresh.map((event) => ({ event, startedAt: t }))]);
      }),
    [],
  );

  // Clear flights when animation is switched off.
  const animate = useEditor((s) => s.animate);
  useEffect(() => {
    if (!animate) setFlights([]);
  }, [animate]);

  // Drive the animation while anything is in flight.
  useEffect(() => {
    if (flights.length === 0) return;
    const step = () => {
      const t = performance.now();
      setNow(t);
      setFlights((f) => f.filter((x) => t - x.startedAt < x.event.duration_ms));
      frame.current = requestAnimationFrame(step);
    };
    frame.current = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame.current!);
  }, [flights.length > 0]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <g pointerEvents="none">
      {flights.map(({ event, startedAt }) => {
        const from = positions.get(event.from_device);
        const to = positions.get(event.to_device);
        if (!from || !to) return null;
        const t = Math.min(1, Math.max(0, (now - startedAt) / event.duration_ms));
        const p = lerp(from, to, t);
        return <Envelope key={event.id} at={p} color={kindColor(event.kind)} />;
      })}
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
