import { useReveal } from '../../lib/motion';

/** A block that fades and slides in the first time it scrolls into view. */
export function Reveal({
  as: Tag = 'div',
  delay = 0,
  className = '',
  style,
  children,
  ...rest
}: {
  as?: 'div' | 'section' | 'article';
  delay?: number;
  className?: string;
  children: React.ReactNode;
} & Omit<React.HTMLAttributes<HTMLElement>, 'className' | 'children'>) {
  const ref = useReveal<HTMLElement>();
  return (
    <Tag
      ref={ref as React.Ref<never>}
      className={`tp-reveal ${className}`}
      {...rest}
      style={{ '--d': `${delay}s`, ...style } as React.CSSProperties}
    >
      {children}
    </Tag>
  );
}
