// SPDX-License-Identifier: GPL-3.0-or-later

export function NettleLogo({ size = 20 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
    >
      <path d="M12 2.5c1.1 1.7 2.4 2.7 4 3.2-.5 1.3-.3 2.3.5 3.3-1.4.4-2.1 1.2-2.2 2.4 1.3-.2 2.3.2 3.1 1.1-1.3.7-2 1.7-2 3 1.1-.1 2 .3 2.7 1.1-1.6 1.5-3.6 2.4-5.4 2.6V21.5h-1.4v-2.3c-1.8-.2-3.8-1.1-5.4-2.6.7-.8 1.6-1.2 2.7-1.1 0-1.3-.7-2.3-2-3 .8-.9 1.8-1.3 3.1-1.1-.1-1.2-.8-2-2.2-2.4.8-1 1-2 .5-3.3 1.6-.5 2.9-1.5 4-3.2Z" />
    </svg>
  );
}
