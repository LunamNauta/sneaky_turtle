/**
 * @file Logo.tsx
 * @brief SneakyTurtle mark: a turtle shell (hexagon plates) with a little head.
 */

interface LogoProps {
  size?: number;
}

export function Logo({ size = 40 }: LogoProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-label="SneakyTurtle">
      <defs>
        <linearGradient id="st-logo-grad" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="var(--st-accent)" />
          <stop offset="1" stopColor="var(--st-accent-strong)" />
        </linearGradient>
      </defs>
      <circle cx="32" cy="8.5" r="6" fill="url(#st-logo-grad)" />
      <path d="M32 12 L53 24 V46 L32 58 L11 46 V24 Z" fill="url(#st-logo-grad)" />
      <path
        d="M32 24 L42 30 V42 L32 48 L22 42 V30 Z M32 24 V12 M42 30 L53 24 M42 42 L53 46 M32 48 V58 M22 42 L11 46 M22 30 L11 24"
        fill="none"
        stroke="var(--st-on-accent)"
        strokeOpacity="0.55"
        strokeWidth="2"
        strokeLinejoin="round"
      />
    </svg>
  );
}
