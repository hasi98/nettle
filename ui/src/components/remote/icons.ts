// SPDX-License-Identifier: GPL-3.0-or-later

// App icons from another PC. They are loaded one at a time, so that they never hold up the live speeds.

import { remote } from "../../remoteApi";

/** At a few KB each, this stays around 1 MB. */
const MAX_ICONS = 300;
const icons = new Map<string, string | null>();
const queues = new Map<string, Promise<unknown>>();
const keyOf = (id: string, path: string) => `${id}\n${path}`;

export const savedIcon = (id: string, path: string) => icons.get(keyOf(id, path)) ?? null;

/** `wanted` is asked when it is this icon's turn, so rows that were scrolled away or closed cost nothing. */
export function loadIcon(id: string, path: string, wanted: () => boolean): Promise<string | null> {
  const key = keyOf(id, path);
  const turn = (queues.get(id) ?? Promise.resolve()).then(async () => {
    if (icons.has(key)) return icons.get(key) ?? null;
    if (!wanted()) return null;
    try {
      const icon = await remote.icon(id, path);
      if (icons.size >= MAX_ICONS) icons.delete(icons.keys().next().value!);
      icons.set(key, icon);
      return icon;
    } catch {
      return null; // An older Nettle, or the connection ended. The letter stays.
    }
  });
  queues.set(id, turn);
  return turn;
}
