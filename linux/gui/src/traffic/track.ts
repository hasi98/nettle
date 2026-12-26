// SPDX-License-Identifier: GPL-3.0-or-later
// Traffic per program over time, from the history of the service, the speeds in memory, or both.

import { appColor } from "../format";
import { GAP_SECS, type LivePoint } from "../live";
import type { Breakdown, History } from "../types";
import type { Point } from "./series";

/** Bytes per step for one program. */
export interface AppTrack { name: string; path: string; down: number[]; up: number[] }

export interface Track {
  from: number; to: number;
  /** Seconds between two starts. */
  step: number;
  /** When each step starts, without holes unless nothing was recorded then. */
  starts: number[];
  apps: AppTrack[];
}

const DAY = 86_400;

/** Every start in the period. Steps keep the phase of the points: hours can start at half past, days start at midnight. */
function stepStarts(from: number, to: number, step: number, known: readonly number[]): number[] {
  const starts = new Set(known);
  if (step === DAY) {
    const first = new Date(from * 1000);
    for (let i = 0; ; i += 1) {
      const ts = new Date(first.getFullYear(), first.getMonth(), first.getDate() + i).getTime() / 1000;
      if (ts > to) break;
      starts.add(ts);
    }
  } else {
    const phase = (known[0] ?? 0) % step;
    for (let ts = Math.floor((from - phase) / step) * step + phase; ts <= to; ts += step) starts.add(ts);
  }
  return [...starts].filter((ts) => ts <= to).sort((a, b) => a - b);
}

/** Fills the empty steps with zero. */
export function historyTrack(history: History): Track {
  const { from, to, bucket_secs: step } = history;
  const starts = stepStarts(from, to, step, [...new Set(history.series.flatMap((s) => s.points.map((p) => p[0])))].sort((a, b) => a - b));
  const place = new Map(starts.map((ts, i) => [ts, i]));
  const apps = history.series.map((s): AppTrack => {
    const app = emptyApp(s.name, s.exe_path, starts.length);
    for (const [ts, down, up] of s.points) {
      const at = place.get(ts);
      if (at === undefined) continue;
      app.down[at] += down;
      app.up[at] += up;
    }
    return app;
  });
  return { from, to, step, starts, apps };
}

const emptyApp = (name: string, path: string, length: number): AppTrack => (
  { name, path, down: Array<number>(length).fill(0), up: Array<number>(length).fill(0) });

/** Adds the seconds that are newer than the history, and moves the period along with them. */
export function withTicks(track: Track, trail: readonly LivePoint[]): Track {
  const ticks = trail.filter((p) => p.ts > track.to);
  if (!ticks.length || !track.starts.length) return track;
  const starts = [...track.starts];
  const apps = new Map(track.apps.map((a) => [a.path, { ...a, down: [...a.down], up: [...a.up] }]));
  for (const tick of ticks) {
    while (tick.ts >= starts[starts.length - 1] + track.step) {
      starts.push(starts[starts.length - 1] + track.step);
      for (const app of apps.values()) { app.down.push(0); app.up.push(0); }
    }
    for (const [path, speed] of tick.apps) {
      const app = apps.get(path) ?? emptyApp(speed.name, path, starts.length);
      app.down[starts.length - 1] += speed.down;
      app.up[starts.length - 1] += speed.up;
      apps.set(path, app);
    }
  }
  const to = ticks[ticks.length - 1].ts;
  const from = track.from + to - track.to;
  const old = starts.filter((ts) => ts + track.step <= from).length;
  return {
    from, to, step: track.step, starts: starts.slice(old),
    apps: [...apps.values()].map((a) => ({ ...a, down: a.down.slice(old), up: a.up.slice(old) })),
  };
}

/** The speeds in memory, one step per second. Seconds that nobody recorded stay out. */
export function trailTrack(trail: readonly LivePoint[], secs: number, path?: string | null): Track {
  const to = trail[trail.length - 1]?.ts ?? Math.floor(Date.now() / 1000);
  const points = trail.filter((p) => p.ts > to - secs);
  const apps = new Map<string, AppTrack>();
  points.forEach((point, i) => {
    for (const [key, speed] of point.apps) {
      if (path && key !== path) continue;
      const app = apps.get(key) ?? emptyApp(speed.name, key, points.length);
      app.down[i] = speed.down;
      app.up[i] = speed.up;
      apps.set(key, app);
    }
  });
  return { from: to - secs, to, step: 1, starts: points.map((p) => p.ts), apps: [...apps.values()] };
}

/** From a service without history: everything together, per hour or day. */
export function totalTrack(answer: Breakdown, from: number, to: number, step: number, name: string): Track {
  return historyTrack({
    from, to, bucket_secs: step, resolution: step === DAY ? "1d" : "1h",
    series: [{ name, exe_path: "", points: answer.rows.map((r) => [Number(r.key), r.bytes_down, r.bytes_up] as [number, number, number]).filter((p) => p[0] + step > from) }],
  });
}

const sum = (values: readonly number[]) => values.reduce((a, b) => a + b, 0);

export interface AppSum { name: string; path: string; down: number; up: number }

/** Biggest first, without the programs that were silent. */
export function appSums(track: Track): AppSum[] {
  return track.apps.map((a) => ({ name: a.name, path: a.path, down: sum(a.down), up: sum(a.up) }))
    .filter((a) => a.down + a.up > 0).sort((a, b) => b.down + b.up - a.down - a.up);
}

export interface Layer { name: string; path: string; color: string; points: Point[] }

const LAYERS = 5;
const OTHER = "#7A869A";
export const OTHER_PATH = "other";

/** Speeds of the five biggest programs and the rest together. The layers add up to the total. */
export function layers(track: Track, way: "down" | "up"): Layer[] {
  const { starts, step, to } = track;
  const order = appSums(track).map((a) => a.path);
  const byPath = new Map(track.apps.map((a) => [a.path, a]));
  const pick = (paths: string[]) => paths.map((p) => byPath.get(p)).filter((a) => a !== undefined);

  const points = (apps: AppTrack[]): Point[] => {
    const out: Point[] = [];
    starts.forEach((ts, i) => {
      if (step === 1 && i > 0 && ts - starts[i - 1] > GAP_SECS) out.push([starts[i - 1] * 1000 + 1, null]);
      // The step that is still running has not lasted that long yet.
      const speed = apps.reduce((all, a) => all + a[way][i], 0) / Math.min(step, Math.max(1, to - ts));
      out.push([ts * 1000, speed]);
      if (step > 1 && i === starts.length - 1 && to > ts) out.push([to * 1000, speed]);
    });
    return out;
  };

  const used = new Set<string>();
  const shown = pick(order.slice(0, LAYERS)).map((app): Layer => {
    // Two programs can get the same colour from their paths.
    const color = [app.path, ...Array.from({ length: 20 }, (_, i) => `${app.path}${i}`)].map(appColor).find((c) => !used.has(c)) ?? OTHER;
    used.add(color);
    return { name: app.name, path: app.path, color, points: points([app]) };
  });
  const rest = pick(order.slice(LAYERS));
  if (rest.length) shown.push({ name: "Other", path: OTHER_PATH, color: OTHER, points: points(rest) });
  return shown;
}
