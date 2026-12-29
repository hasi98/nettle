// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useSyncExternalStore } from "react";
import type { UiSettings } from "./types";
import { setUseBinaryUnits } from "./utils/format";

export function initialTheme(): UiSettings["theme"] {
  try {
    const opening = new URLSearchParams(location.search).get("openingTheme");
    if (opening === "light" || opening === "dark" || opening === "system") return opening;
    const theme = localStorage.getItem("nettle:theme");
    if (theme === "light" || theme === "dark" || theme === "system") return theme;
  } catch { /* Storage unavailable */ }
  return "system";
}

const darkQuery = "(prefers-color-scheme: dark)";

export function resolveIsDark(mode: UiSettings["theme"]): boolean {
  if (mode === "dark") return true;
  if (mode === "light") return false;
  return window.matchMedia?.(darkQuery).matches ?? false;
}

function subscribeToTheme(notify: () => void) {
  const query = window.matchMedia?.(darkQuery);
  query?.addEventListener("change", notify);
  return () => query?.removeEventListener("change", notify);
}

export function useWindowTheme(mode: UiSettings["theme"]) {
  const isDark = useSyncExternalStore(subscribeToTheme, () => resolveIsDark(mode));
  useLayoutEffect(() => {
    if (isDark) document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", "light");
  }, [isDark]);
  return isDark;
}

export function useAppearance(settings: UiSettings, osReduceTransparency: boolean) {
  const isDark = useWindowTheme(settings.theme);
  const accentColor = settings.accent_color ?? "emerald";
  const themeKey = `${isDark ? "dark" : "light"}-${accentColor}-${Boolean(settings.binary_units)}`;
  setUseBinaryUnits(Boolean(settings.binary_units));

  useLayoutEffect(() => {
    try { localStorage.setItem("nettle:theme", settings.theme); } catch { /* Storage unavailable */ }
    document.body.classList.add("nettle-app-bg");
    document.documentElement.setAttribute("data-accent", accentColor);

    const effectiveReduce = settings.reduce_transparency || osReduceTransparency;
    document.documentElement.classList.toggle("reduce-transparency", effectiveReduce);
  }, [accentColor, settings.theme, settings.reduce_transparency, osReduceTransparency]);

  return themeKey;
}
