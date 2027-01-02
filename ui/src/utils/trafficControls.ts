// SPDX-License-Identifier: GPL-3.0-or-later
import type { TimeRangeKey } from "./format";

export const RANGES: Array<{ key: TimeRangeKey; label: string }> = [
  { key: "5m", label: "5 Minutes" },
  { key: "1h", label: "1 Hour" },
  { key: "24h", label: "24 Hours" },
  { key: "7d", label: "7 Days" },
];

const storageKey = "nettle:trafficRange";

export function readRange(): TimeRangeKey {
  try {
    const saved = localStorage.getItem(storageKey);
    return RANGES.find(r => r.key === saved)?.key ?? "1h";
  } catch {
    return "1h";
  }
}

export function saveRange(range: TimeRangeKey) {
  try { localStorage.setItem(storageKey, range); } catch { /* Storage unavailable */ }
}

export function dismissFilter(root: HTMLElement, close: () => void) {
  const outside = (event: Event) => {
    if (!event.composedPath().includes(root)) close();
  };
  const escape = (event: KeyboardEvent) => {
    if (event.key === "Escape") {
      close();
      root.querySelector("button")?.focus();
    }
  };
  const controller = new AbortController();
  const { signal } = controller;
  document.addEventListener("pointerdown", outside, { capture: true, signal });
  document.addEventListener("focusin", outside, { capture: true, signal });
  document.addEventListener("keydown", escape, { signal });
  window.addEventListener("blur", close, { signal });
  return () => controller.abort();
}
