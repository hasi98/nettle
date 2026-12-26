// SPDX-License-Identifier: GPL-3.0-or-later

const picture = (color: string, shape: string) =>
  `data:image/svg+xml,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="4" y="4" width="56" height="56" rx="14" fill="${color}"/><path d="${shape}" fill="#fff"/></svg>`)}`;

/** Made-up icons for some programs. The others show their letter, as programs without a desktop entry do. */
const ICONS: Record<string, string> = {
  "/usr/lib/firefox/firefox": picture("#e8590c", "M32 14a18 18 0 1 0 18 18c0-4-2-8-4-10 0 4-2 6-4 6 1-6-4-12-10-14z"),
  "/usr/bin/git": picture("#c2410c", "M32 14l18 18-18 18-18-18zM29 24v16h6V24z"),
  "/snap/snapd/21759/usr/lib/snapd/snapd": picture("#be4b1f", "M16 18l18 8-6 6zM36 26h12l-8 10-4-4zM30 34l6 6-14 12z"),
  "/usr/bin/python3.12": picture("#1d4ed8", "M22 16h14a6 6 0 0 1 6 6v8H26v4H16V24h12v-2h-6zM42 48H28a6 6 0 0 1-6-6v-6h16v-4h10v10H36v2h6z"),
};

export const appIcons = (paths: readonly string[]): Record<string, string | null> => Object.fromEntries(paths.map((p) => [p, ICONS[p] ?? null]));
