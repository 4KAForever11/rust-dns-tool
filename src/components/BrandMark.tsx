export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      className={className}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <rect width="32" height="32" rx="7" fill="var(--accent)" />
      <path
        d="M8.5 19.5L16 10.5L23.5 16.5"
        stroke="rgba(255,255,255,0.45)"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M8.5 19.5L16 21.5L23.5 10.5"
        stroke="#FFFFFF"
        strokeWidth="2.1"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="8.5" cy="19.5" r="2.4" fill="#FFFFFF" />
      <circle cx="16" cy="21.5" r="2.4" fill="#FFFFFF" />
      <circle cx="23.5" cy="10.5" r="2.8" fill="#FFFFFF" />
      <circle cx="16" cy="10.5" r="1.8" fill="var(--accent)" stroke="#FFFFFF" strokeWidth="1.5" />
    </svg>
  );
}
