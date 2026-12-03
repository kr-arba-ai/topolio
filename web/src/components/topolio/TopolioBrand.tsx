import { Link } from 'react-router';

/** The Topolio mark: a hub with six linked nodes around it. */
export function TopolioMark({ size = 20 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="2.2" />
      <circle cx="12" cy="4.5" r="1.7" />
      <circle cx="19" cy="9" r="1.7" />
      <circle cx="19" cy="16" r="1.7" />
      <circle cx="12" cy="20" r="1.7" />
      <circle cx="5" cy="16" r="1.7" />
      <circle cx="5" cy="9" r="1.7" />
      <path d="M12 9.8V6.2M17.6 10l-3.6 1.3M17.6 15l-3.6-1.7M12 14.2v4.1M6.4 15l3.6-1.7M6.4 10l3.6 1.3" />
    </svg>
  );
}

/**
 * Logo + "Topolio" for the main, login and sign-up pages.
 * (The rest of the app still uses the old `Brand` until the full rename.)
 */
export function TopolioBrand({ to = '/' }: { to?: string }) {
  return (
    <Link to={to} className="tp-brand" aria-label="Topolio 홈">
      <span className="tp-brand-mark">
        <TopolioMark />
      </span>
      <span className="tp-brand-name">
        Topolio
        <small>토폴리오</small>
      </span>
    </Link>
  );
}
