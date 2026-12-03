import { useTypewriter, type TypedLine } from '../../lib/motion';

/** A CLI prompt that keeps typing the given commands, with a blinking caret. */
export function TypingLine({ lines, startDelay = 0, className = '' }: { lines: TypedLine[]; startDelay?: number; className?: string }) {
  const { prompt, text } = useTypewriter(lines, startDelay);
  return (
    <span className={`tp-typing ${className}`}>
      <span className="tp-typing-prompt">{prompt}</span>
      <span className="tp-typing-text">{text}</span>
      <span className="tp-caret" aria-hidden="true" />
    </span>
  );
}
