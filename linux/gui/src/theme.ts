// SPDX-License-Identifier: GPL-3.0-or-later
// The same key as in public/startup-theme.js, which runs before the first paint.

import { useEffect, useSyncExternalStore } from "react";

export type Theme = "system" | "light" | "dark";

const KEY = "nettle:theme";
const listeners = new Set<() => void>();

function saved(): Theme {
  try {
    const theme = localStorage.getItem(KEY);
    if (theme === "light" || theme === "dark" || theme === "system") return theme;
  } catch { /* Storage unavailable */ }
  return "dark";
}

let current = saved();

function apply(): void {
  const light = current === "light" || (current === "system" && matchMedia("(prefers-color-scheme: light)").matches);
  if (light) document.documentElement.dataset.theme = "light";
  else delete document.documentElement.dataset.theme;
}

function setTheme(theme: Theme): void {
  current = theme;
  try { localStorage.setItem(KEY, theme); } catch { /* Storage unavailable */ }
  apply();
  listeners.forEach((tell) => tell());
}

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
};

export function useTheme(): [Theme, (theme: Theme) => void] {
  return [useSyncExternalStore(subscribe, () => current), setTheme];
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
