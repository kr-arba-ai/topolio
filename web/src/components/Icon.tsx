/** A Material Symbols icon, e.g. <Icon name="router" />. */
export function Icon({ name, size = 20, className = '' }: { name: string; size?: number; className?: string }) {
  return (
    <span className={`ms ${className}`} style={{ fontSize: size }} aria-hidden="true">
      {name}
    </span>
  );
}
