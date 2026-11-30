import React, { useId } from "react";

interface Props {
  className?: string;
}

/**
 * Detonate brand mark: Split Hex Core — a containment hexagon cleaved by a
 * 45° negative-space channel around an emerald core.
 */
export function DetonateLogo({ className = "w-5 h-5" }: Props) {
  const maskId = useId();

  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <mask id={maskId}>
          <rect width="32" height="32" fill="white" />
          <line x1="4" y1="28" x2="28" y2="4" stroke="black" strokeWidth="2.8" />
          <polygon points="16,10.2 21.8,16 16,21.8 10.2,16" fill="black" />
        </mask>
      </defs>
      <polygon
        points="16,3 27.26,9.5 27.26,22.5 16,29 4.74,22.5 4.74,9.5"
        fill="currentColor"
        mask={`url(#${maskId})`}
      />
      <polygon points="16,12.8 19.2,16 16,19.2 12.8,16" fill="#10b981" />
    </svg>
  );
}
