// SPDX-License-Identifier: GPL-3.0-or-later

import type { Level, Mode, Modes, Priorities, PrioritySettings } from "../../modesApi";
import { getBlockRefusal } from "../../utils/firewall";
import { key } from "./gameDetection";
import { fileName, isFullPath, type Status } from "./logic";

export const modeNames = { gaming: "Gaming", work: "Work", hotspot: "Hotspot" };
export const gamingWarning = "Gaming priorities use a packet driver. Compatibility with anti-cheat software is unknown.";
export const hotspotEffect = "List downloads and update checks wait until Hotspot ends.";
export const executable = (path: string) => isFullPath(path, "windows") && /\.exe$/i.test(path);

export function modesStatus(m: Modes): Status {
  if (m.error || !m.available) return { tone: "bad", text: "Modes need attention." };
  if (m.active) return { tone: "on", text: modeNames[m.active.id] + " is on." };
  return { tone: "off", text: m.modes.some(mode => mode.auto) ? "Waiting for an automatic start." : "Off." };
}
export function priorityStatus(p: Priorities): Status {
  if (p.error || !p.available) return { tone: "bad", text: "Priorities need attention." };
  if (p.active) return { tone: "on", text: p.enabled ? "On." : "On for the active mode." };
  if (!p.enabled) return { tone: "off", text: "Off." };
  return { tone: "on", text: "On. No programs slowed right now." };
}
export const hasSpeeds = (p: PrioritySettings | null) => !!(p?.download_bps && p.upload_bps);
export const settingsOf = ({ apps, enabled, download_bps, upload_bps }: Priorities): PrioritySettings =>
  ({ apps, enabled, download_bps, upload_bps });

// Mbps on the bill, bytes per second at the service boundary.
export const mbps = (rate: number | null) => rate == null ? "" : String(rate / 125000);
export function speed(text: string) {
  if (!/^\d+(?:[.,]\d+)?$/.test(text.trim())) return null;
  const rate = Math.round(Number(text.replace(",", ".")) * 125000);
  return rate >= 65536 && rate <= 1073741824 ? rate : null;
}

export interface Groups { high: string[]; low: string[] }
export function groupsOf(apps: PrioritySettings["apps"]): Groups {
  const groups: Groups = { high: [], low: [] };
  for (const app of apps) if (app.level !== "normal") groups[app.level].push(app.path);
  return groups;
}
export const appsOf = ({ high, low }: Groups) => [
  ...high.map(path => ({ path, level: "high" as const })),
  ...low.map(path => ({ path, level: "low" as const })),
];

export const restricted = (path: string) => !executable(path) || !!getBlockRefusal(path)
  || /^[a-z]:\\windows\\/i.test(path) || /^nettle(?:-.+)?\.exe$/i.test(fileName(path));

export function without(paths: string[], remove: string[]) {
  const taken = new Set(remove.map(key));
  return paths.filter(path => !taken.has(key(path)));
}
export function chooseLevel(groups: Groups, level: Level, paths: string[]): Groups {
  return level === "high" ? { high: paths, low: without(groups.low, paths) } : { high: without(groups.high, paths), low: paths };
}
export function effectiveHigh(mode: Mode) {
  return [...mode.high, ...without(mode.programs, mode.high)];
}
export function effectiveLow(mode: Mode) {
  return without(mode.low, mode.programs);
}
export function gamingSuggestions(paths: string[], mode: Mode) {
  return without(paths.filter(path => !restricted(path) &&
    /^(steam|epicgameslauncher|battle\.net|onedrive|dropbox|googledrivefs|googleupdate|microsoftedgeupdate)\.exe$/i.test(fileName(path))),
    [...mode.high, ...mode.low, ...mode.programs, ...mode.blocked]);
}
