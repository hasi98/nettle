// SPDX-License-Identifier: GPL-3.0-or-later
// Icons of the programs on this computer. The desktop app looks them up from the path of the program.

import { invoke, isTauri } from "@tauri-apps/api/core";
import { useEffect, useSyncExternalStore } from "react";
import { preview } from "./api";

const BATCH = 100;
/** A program can get an icon later, for example when it is installed again. */
const ASK_AGAIN_MS = 10 * 60_000;
const RETRY_MS = 5000;

interface Known { icon: string | null; at: number }

const known = new Map<string, Known>();
const wanted = new Set<string>();
const listeners = new Set<() => void>();
let timer: ReturnType<typeof setTimeout> | undefined;
let tries = 0;

/** Only pictures inside the answer itself, never an address on the internet. */
export const isPicture = (value: unknown): value is string => typeof value === "string" && /^data:image\/(png|svg\+xml)[;,]/.test(value);

async function lookUp(paths: string[]): Promise<Record<string, string | null>> {
  if (import.meta.env.DEV && preview) return (await import("./sample/icons")).appIcons(paths);
  return isTauri() ? invoke<Record<string, string | null>>("app_icons", { paths }) : {};
}

async function askNow(): Promise<void> {
  timer = undefined;
  const paths = [...wanted].slice(0, BATCH);
  if (!paths.length) return;
  try {
    const icons = await lookUp(paths);
    const at = Date.now();
    for (const path of paths) {
      wanted.delete(path);
      known.set(path, { icon: isPicture(icons[path]) ? icons[path] : null, at });
    }
    tries = 0;
    listeners.forEach((tell) => tell());
  } catch {
    // The coloured letters stay. An app without this command is not asked for ever.
    tries += 1;
    if (tries >= 3) wanted.clear();
  }
  if (wanted.size) timer = setTimeout(() => void askNow(), tries ? RETRY_MS : 0);
}

function want(path: string): void {
  const old = known.get(path);
  if (!path.startsWith("/") || wanted.has(path) || (old && (old.icon || Date.now() - old.at < ASK_AGAIN_MS))) return;
  wanted.add(path);
  // All rows of a page ask in one go.
  timer ??= setTimeout(() => void askNow(), 30);
}

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
};

/** A data URL, or null while the icon is not known and for programs without one. */
export function useAppIcon(exePath: string): string | null {
  useEffect(() => want(exePath), [exePath]);
  return useSyncExternalStore(subscribe, () => known.get(exePath)?.icon ?? null);
}
