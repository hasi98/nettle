// SPDX-License-Identifier: GPL-3.0-or-later

// Which system each paired PC runs, kept so that the list shows the right mark while a PC is off.

import type { RemoteDevice, RemoteHello } from "../../remoteTypes";

type Os = RemoteHello["os"];
const KEY = "nettle:remote-systems";
let saved: Record<string, Os> | null = null;

function systems(): Record<string, Os> {
  if (saved) return saved;
  saved = {};
  try {
    const read: unknown = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    for (const [id, os] of Object.entries(read ?? {})) if (os === "linux" || os === "windows") saved[id] = os;
  } catch { /* Storage unavailable */ }
  return saved;
}

export const knownOs = (id: string): Os | null => systems()[id] ?? null;

/** Remembers what the connected PCs run and forgets PCs that were removed. */
export function rememberSystems(devices: RemoteDevice[]): void {
  const before = systems();
  const next: Record<string, Os> = {};
  for (const { id, kind, status } of devices) {
    const os = status.state === "connected" ? status.hello.os : before[id];
    if (kind === "pc" && os) next[id] = os;
  }
  if (JSON.stringify(next) === JSON.stringify(before)) return;
  saved = next;
  try { localStorage.setItem(KEY, JSON.stringify(next)); } catch { /* Storage unavailable */ }
}
