// SPDX-License-Identifier: GPL-3.0-or-later
// How the window looks. The key of the theme is the same as in public/startup-theme.js, which runs before the first paint.

import { useEffect, useSyncExternalStore } from "react";
import { setUseBinaryUnits } from "./format";

export type Theme = "system" | "light" | "dark";
export const ACCENTS = [
  { id: "emerald", label: "Emerald", color: "#22c55e" },
  { id: "ocean", label: "Ocean", color: "#3b82f6" },
  { id: "indigo", label: "Indigo", color: "#818cf8" },
  { id: "teal", label: "Teal", color: "#14b8a6" },
  { id: "amber", label: "Amber", color: "#f59e0b" },
  { id: "rose", label: "Rose", color: "#f43f5e" },
] as const;
export type Accent = (typeof ACCENTS)[number]["id"];

export interface Look {
  theme: Theme;
  accent: Accent;
  /** Solid colours instead of see-through ones. */
  solid: boolean;
  binaryUnits: boolean;
}

const KEYS: Record<keyof Look, string> = {
  theme: "nettle:theme", accent: "nettle:accent", solid: "nettle:solid", binaryUnits: "nettle:binary-units",
};
const listeners = new Set<() => void>();

function saved(): Look {
  const read = (key: keyof Look) => { try { return localStorage.getItem(KEYS[key]); } catch { return null; } };
  const theme = read("theme");
  return {
    theme: theme === "light" || theme === "system" ? theme : "dark",
    accent: ACCENTS.find((a) => a.id === read("accent"))?.id ?? "emerald",
    solid: read("solid") === "true",
    binaryUnits: read("binaryUnits") === "true",
  };
}

let current = saved();
setUseBinaryUnits(current.binaryUnits);

function apply(): void {
  const root = document.documentElement;
  const light = current.theme === "light" || (current.theme === "system" && matchMedia("(prefers-color-scheme: light)").matches);
  if (light) root.dataset.theme = "light";
  else delete root.dataset.theme;
  root.dataset.accent = current.accent;
  root.classList.toggle("reduce-transparency", current.solid);
}

function setLook(change: Partial<Look>): void {
  current = { ...current, ...change };
  setUseBinaryUnits(current.binaryUnits);
  for (const key of Object.keys(change) as Array<keyof Look>) {
    try { localStorage.setItem(KEYS[key], String(current[key])); } catch { /* Storage unavailable */ }
  }
  apply();
  listeners.forEach((tell) => tell());
}

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
};

export function useLook(): [Look, (change: Partial<Look>) => void] {
  return [useSyncExternalStore(subscribe, () => current), setLook];
}

/** Used once by the app: follows the system while the choice is "system". */
export function useSystemTheme(): void {
  useEffect(() => {
    const system = matchMedia("(prefers-color-scheme: light)");
    apply();
    system.addEventListener("change", apply);
    return () => system.removeEventListener("change", apply);
  }, []);
}
