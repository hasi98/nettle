// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect } from "react";
import type { UiSettings } from "./types";
import { setUseBinaryUnits } from "./utils/format";

export function initialTheme(): UiSettings["theme"] {
  try {
    const opening = new URLSearchParams(location.search).get("openingTheme");
    if (opening === "light" || opening === "dark") return opening;
    const theme = localStorage.getItem("nettle:theme");
    if (theme === "light" || theme === "dark" || theme === "system") return theme;
  } catch { /* Storage unavailable */ }
  return "dark";
}

export function resolveIsDark(mode: UiSettings["theme"]): boolean {
  if (mode === "dark") return true;
  if (mode === "light") return false;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function useAppearance(settings: UiSettings, osReduceTransparency: boolean) {
  const isDark = resolveIsDark(settings.theme);
  const accentColor = settings.accent_color ?? "emerald";
  const themeKey = `${isDark ? "dark" : "light"}-${accentColor}-${Boolean(settings.binary_units)}`;
  setUseBinaryUnits(Boolean(settings.binary_units));

  useEffect(() => {
    try { localStorage.setItem("nettle:theme", settings.theme); } catch { /* Storage unavailable */ }
    document.body.classList.add("nettle-app-bg");
    if (isDark) {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", "light");
    }
    document.documentElement.setAttribute("data-accent", accentColor);

    const effectiveReduce = settings.reduce_transparency || osReduceTransparency;
    document.documentElement.classList.toggle("reduce-transparency", effectiveReduce);
  }, [isDark, accentColor, settings.theme, settings.reduce_transparency, osReduceTransparency]);

  return themeKey;
}
