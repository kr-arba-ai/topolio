// Small helpers for the animated public pages (main, login, sign-up).

import { useEffect, useRef, useState } from 'react';

const REDUCED_QUERY = '(prefers-reduced-motion: reduce)';

/** True when the user asked the OS for less motion. Follows changes live. */
export function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(() => window.matchMedia(REDUCED_QUERY).matches);
  useEffect(() => {
    const query = window.matchMedia(REDUCED_QUERY);
    const update = () => setReduced(query.matches);
    query.addEventListener('change', update);
    return () => query.removeEventListener('change', update);
  }, []);
  return reduced;
}

/** Resolves after `ms`, or rejects early when `signal` is aborted. */
export function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(signal.reason);
    const timer = window.setTimeout(resolve, ms);
    signal.addEventListener(
      'abort',
      () => {
        window.clearTimeout(timer);
        reject(signal.reason);
      },
      { once: true },
    );
  });
}

/**
 * Adds the class `in` to the element the first time it scrolls into view,
 * so CSS can fade it in. Use with the `.tp-reveal` class.
 */
export function useReveal<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          el.classList.add('in');
          observer.disconnect();
        }
      },
      { threshold: 0.15 },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  return ref;
}

/** Pointer handler that moves a card's spotlight (`--mx`, `--my`) under the cursor. */
export function moveSpotlight(e: React.PointerEvent<HTMLElement>) {
  const card = e.currentTarget;
  const rect = card.getBoundingClientRect();
  card.style.setProperty('--mx', `${e.clientX - rect.left}px`);
  card.style.setProperty('--my', `${e.clientY - rect.top}px`);
}

/** One line for a typing animation: the prompt is shown at once, the command is typed. */
export interface TypedLine {
  prompt: string;
  command: string;
}

/**
 * Types each line's command letter by letter, waits, erases it and moves on, forever.
 * With reduced motion it simply shows the first line.
 */
export function useTypewriter(lines: TypedLine[], startDelay = 0): { prompt: string; text: string } {
  const reduced = usePrefersReducedMotion();
  const [state, setState] = useState({ prompt: lines[0].prompt, text: reduced ? lines[0].command : '' });

  useEffect(() => {
    if (reduced) {
      setState({ prompt: lines[0].prompt, text: lines[0].command });
      return;
    }
    const abort = new AbortController();
    const { signal } = abort;
    (async () => {
      await sleep(startDelay, signal);
      for (let i = 0; ; i = (i + 1) % lines.length) {
        const { prompt, command } = lines[i];
        for (let k = 0; k <= command.length; k++) {
          setState({ prompt, text: command.slice(0, k) });
          await sleep(45 + Math.random() * 45, signal);
        }
        await sleep(1600, signal);
        for (let k = command.length; k >= 0; k--) {
          setState({ prompt, text: command.slice(0, k) });
          await sleep(14, signal);
        }
        await sleep(260, signal);
      }
    })().catch(() => {
      // Aborted on unmount.
    });
    return () => abort.abort();
    // `lines` is a constant array in every caller.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reduced, startDelay]);

  return state;
}
