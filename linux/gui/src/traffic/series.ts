// SPDX-License-Identifier: GPL-3.0-or-later
// Turns answers and recorded speeds into points for the charts.

import { appColor, formatDate } from "../format";
import { GAP_SECS, type LivePoint } from "../live";
import type { Breakdown } from "../types";

/** Milliseconds and bytes per second. `null` makes a gap. */
export type Point = [ms: number, value: number | null];
export interface Band { name: string; color: string; points: Point[] }

export const DOWN = "var(--accent)";
export const UP = "#fa995d";
const OTHER = "#7A869A";
const BANDS = 5;

/** Averages over steps that start at fixed times, so that finished points do not change. */
function buckets(trail: readonly LivePoint[], secs: number): LivePoint[][] {
  const end = trail[trail.length - 1]?.ts ?? 0;
  const step = secs > 900 ? 5 : 1;
  const out: LivePoint[][] = [];
  let slot = NaN;
  for (const point of trail) {
    if (point.ts <= end - secs) continue;
    const at = Math.floor(point.ts / step);
    if (at === slot) out[out.length - 1].push(point);
    else { out.push([point]); slot = at; }
  }
  return out;
}

function points(groups: LivePoint[][], value: (p: LivePoint) => number): Point[] {
  const out: Point[] = [];
  let before = 0;
  for (const group of groups) {
    const ts = group[group.length - 1].ts;
    if (before && group[0].ts - before > GAP_SECS) out.push([before * 1000 + 1, null]);
    out.push([ts * 1000, group.reduce((sum, p) => sum + value(p), 0) / group.length]);
    before = ts;
  }
  return out;
}

export function totalBands(trail: readonly LivePoint[], secs: number, app?: string): Band[] {
  const groups = buckets(trail, secs);
  const speed = (p: LivePoint, way: "down" | "up") => (app ? p.apps.get(app)?.[way] ?? 0 : p[way]);
  return [
    { name: "Download", color: DOWN, points: points(groups, (p) => speed(p, "down")) },
    { name: "Upload", color: UP, points: points(groups, (p) => speed(p, "up")) },
  ];
}

const fileName = (path: string) => path.slice(path.lastIndexOf("/") + 1) || path;

/** The busiest programs of the period, and the rest together. */
export function appBands(trail: readonly LivePoint[], secs: number, way: "down" | "up"): Band[] {
  const groups = buckets(trail, secs);
  const totals = new Map<string, number>();
  for (const p of groups.flat()) for (const [path, speed] of p.apps) totals.set(path, (totals.get(path) ?? 0) + speed[way]);
  const top = [...totals].filter(([, total]) => total > 0).sort((a, b) => b[1] - a[1]).map(([path]) => path);
  const named = top.slice(0, BANDS);
  const used = new Set<string>();
  const bands = named.map((path): Band => {
    const name = fileName(path);
    // Two programs can share a file name or a colour.
    const label = named.some((other) => other !== path && fileName(other) === name) ? path : name;
    const color = [name, ...Array.from({ length: 20 }, (_, i) => `${name}${i}`)].map(appColor).find((c) => !used.has(c)) ?? OTHER;
    used.add(color);
    return { name: label, color, points: points(groups, (p) => p.apps.get(path)?.[way] ?? 0) };
  });
  if (top.length > BANDS) {
    bands.push({ name: "Others", color: OTHER, points: points(groups, (p) => Math.max(0, p[way] - named.reduce((sum, path) => sum + (p.apps.get(path)?.[way] ?? 0), 0))) });
  }
  return bands;
}

export interface Bar { label: string; down: number; up: number }

const HOUR = 3600;
const two = (n: number) => String(n).padStart(2, "0");

/** The last 24 hours, also those without traffic. */
export function hourBars(answer: Breakdown, now: number): Bar[] {
  const rows = new Map(answer.rows.map((r) => [Number(r.key), r]));
  // Hours can start at half past in the time zone of the user.
  const phase = answer.rows.length ? Number(answer.rows[0].key) % HOUR : 0;
  const last = Math.floor((now - phase) / HOUR) * HOUR + phase;
  return Array.from({ length: 24 }, (_, i) => {
    const ts = last - (23 - i) * HOUR;
    const date = new Date(ts * 1000);
    const row = rows.get(ts);
    return { label: `${two(date.getHours())}:${two(date.getMinutes())}`, down: row?.bytes_down ?? 0, up: row?.bytes_up ?? 0 };
  });
}

/** Every day of the period that ends today, also those without traffic. */
export function dayBars(answer: Breakdown, days: number, now: number): Bar[] {
  const rows = new Map(answer.rows.map((r) => [formatDate(Number(r.key)), r]));
  const today = new Date(now * 1000);
  return Array.from({ length: days }, (_, i) => {
    const date = new Date(today.getFullYear(), today.getMonth(), today.getDate() - (days - 1 - i), 12);
    const row = rows.get(formatDate(date.getTime() / 1000));
    return {
      label: date.toLocaleDateString("en", { day: "numeric", month: "short" }), down: row?.bytes_down ?? 0, up: row?.bytes_up ?? 0,
    };
  });
}

export const sumBars = (bars: readonly Bar[]) => bars.reduce((sum, b) => ({ down: sum.down + b.down, up: sum.up + b.up }), { down: 0, up: 0 });
