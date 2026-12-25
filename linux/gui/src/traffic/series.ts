// SPDX-License-Identifier: GPL-3.0-or-later
// Turns answers and recorded speeds into points for the charts.

import { formatDate } from "../format";
import { GAP_SECS, type LivePoint } from "../live";
import type { Breakdown } from "../types";

/** Milliseconds and bytes per second. `null` makes a gap. */
export type Point = [ms: number, value: number | null];
export interface Band { name: string; color: string; points: Point[] }

export const DOWN = "var(--accent)";
export const UP = "#fa995d";

/** The points of the last seconds, with a gap after every longer silence. */
function points(trail: readonly LivePoint[], secs: number, value: (p: LivePoint) => number): Point[] {
  const end = trail[trail.length - 1]?.ts ?? 0;
  const out: Point[] = [];
  let before = 0;
  for (const p of trail) {
    if (p.ts <= end - secs) continue;
    if (before && p.ts - before > GAP_SECS) out.push([before * 1000 + 1, null]);
    out.push([p.ts * 1000, value(p)]);
    before = p.ts;
  }
  return out;
}

export function totalBands(trail: readonly LivePoint[], secs: number, app?: string): Band[] {
  const speed = (p: LivePoint, way: "down" | "up") => (app ? p.apps.get(app)?.[way] ?? 0 : p[way]);
  return [
    { name: "Download", color: DOWN, points: points(trail, secs, (p) => speed(p, "down")) },
    { name: "Upload", color: UP, points: points(trail, secs, (p) => speed(p, "up")) },
  ];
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
