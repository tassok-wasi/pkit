import type { SVGProps } from "react";

export function PkitLogo({ className, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="64 52 136 152"
      width="256"
      height="256"
      role="img"
      aria-label="pkit logo"
      className={className}
      {...props}
    >
      <defs>
        <linearGradient id="bg-r1" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#1E1E20" />
          <stop offset="100%" stop-color="#111113" />
        </linearGradient>
        <linearGradient id="stroke-r1" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#FFFFFF" />
          <stop offset="100%" stop-color="#B4B4BC" />
        </linearGradient>
      </defs>

      <g fill="none" stroke-linecap="square" stroke-linejoin="miter">
        <path
          d="M 74 196 V 60 H 164 C 180 60 190 70 190 86 V 118 C 190 134 180 144 164 144 H 106 V 196 H 74"
          stroke="url(#stroke-r1)"
          stroke-width="10"
        />

        <path
          d="M 90 180 V 76 H 158 C 169 76 174 81 174 92 V 112 C 174 123 169 128 158 128 H 106"
          stroke="#FFFFFF"
          stroke-opacity="0.4"
          stroke-width="3.5"
        />

        <rect
          x="114"
          y="90"
          width="44"
          height="24"
          stroke="#FFFFFF"
          stroke-width="5.5"
        />

        <line
          x1="90"
          y1="158"
          x2="90"
          y2="180"
          stroke="#FFFFFF"
          stroke-opacity="0.7"
          stroke-width="4"
        />
      </g>
    </svg>
  );
}
