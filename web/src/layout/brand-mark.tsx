import { useId } from 'react';

export function BrandMark({ className }: { className?: string }) {
  const gradId = useId();
  return (
    <svg className={className} viewBox="48 48 416 416" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id={gradId} x1="96" y1="432" x2="416" y2="80" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#4A51BF" />
          <stop offset="100%" stopColor="#818CF8" />
        </linearGradient>
      </defs>
      <g className="brand-shell" stroke={`url(#${gradId})`} strokeWidth="18" strokeLinejoin="round">
        <path d="M 94.9 230.0 L 94.9 185.0 Q 94.9 163.0 114.0 152.0 L 236.9 81.0 Q 256.0 70.0 275.1 81.0 L 398.0 152.0 Q 417.1 163.0 417.1 185.0 L 417.1 230.0 L 366.9 230.0 L 366.9 206.0 Q 366.9 192.0 354.7 185.0 L 268.1 135.0 Q 256.0 128.0 243.9 135.0 L 157.3 185.0 Q 145.1 192.0 145.1 206.0 L 145.1 230.0 Z" />
        <path d="M 94.9 282.0 L 94.9 327.0 Q 94.9 349.0 114.0 360.0 L 236.9 431.0 Q 256.0 442.0 275.1 431.0 L 398.0 360.0 Q 417.1 349.0 417.1 327.0 L 417.1 282.0 L 366.9 282.0 L 366.9 306.0 Q 366.9 320.0 354.7 327.0 L 268.1 377.0 Q 256.0 384.0 243.9 377.0 L 157.3 327.0 Q 145.1 320.0 145.1 306.0 L 145.1 282.0 Z" />
      </g>
      <path d="M 198 214 L 242 256 L 198 298" stroke="currentColor" strokeWidth="22" strokeLinecap="butt" strokeLinejoin="miter" />
      <rect x="258" y="284" width="62" height="20" fill="currentColor" />
    </svg>
  );
}
