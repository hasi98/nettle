// SPDX-License-Identifier: GPL-3.0-or-later
// The speeds of the last hour, kept while the app runs so that the graph survives a visit to another tab.

import { useEffect, useRef, useSyncExternalStore } from "react";
import { request, usePolled } from "./api";
import type { Live, Recent } from "./types";

export const TRAIL_SECS = 3600;
/** A longer silence is shown as a gap in the graph. */
export const GAP_SECS = 5;

export interface LivePoint {
  ts: number; down: number; up: number;
  /** Path of the program: name and speeds. */
  apps: Map<string, { name: string; down: number; up: number }>;
}

export interface LiveState {
  now: Live | null; error: string | null; trail: readonly LivePoint[];
  /** The service is older and does not keep the last minutes. */
  noRecent: boolean;
}

const pointOf = (live: Live): LivePoint => ({
  ts: live.ts, down: live.total_down_bps, up: live.total_up_bps,
  apps: new Map(live.apps.map((a) => [a.exe_path, { name: a.name, down: a.down_bps, up: a.up_bps }])),
});

export function addPoint(trail: readonly LivePoint[], live: Live): readonly LivePoint[] {
  const last = trail[trail.length - 1];
  if (last && live.ts <= last.ts) {
    // The same second again, or the clock was set back.
    if (last.ts - live.ts <= GAP_SECS) return trail;
    trail = [];
  }
  const start = trail.findIndex((p) => p.ts > live.ts - TRAIL_SECS);
  return [...(start < 0 ? [] : trail.slice(start)), pointOf(live)];
}

/** Adds the seconds that the service remembers and this app did not see. */
export function fillTrail(trail: readonly LivePoint[], ticks: readonly Live[]): readonly LivePoint[] {
  const last = trail[trail.length - 1]?.ts ?? Infinity;
  const seen = new Set(trail.map((p) => p.ts));
  const missed = ticks.filter((t) => t.ts <= last && t.ts > last - TRAIL_SECS && !seen.has(t.ts));
  return missed.length ? [...trail, ...missed.map(pointOf)].sort((a, b) => a.ts - b.ts) : trail;
}

let state: LiveState = { now: null, error: null, trail: [], noRecent: false };
const listeners = new Set<() => void>();

function set(change: Partial<LiveState>): void {
  state = { ...state, ...change };
  listeners.forEach((tell) => tell());
}

/** Asks the service every second. Used once, by the app itself. */
export function useLiveRecorder(): void {
  const { data, error } = usePolled<Live>("live", {}, 1000);
  const asking = useRef(false);
  useEffect(() => {
    if (!data && !error) return;
    if (!data || error) return set({ now: data, error });
    const before = state.trail[state.trail.length - 1]?.ts;
    set({ now: data, error, trail: addPoint(state.trail, data) });
    // At the start, and after the window was hidden.
    if (asking.current || (before !== undefined && Math.abs(data.ts - before) <= GAP_SECS)) return;
    asking.current = true;
    request<Recent>("recent")
      .then(({ ticks }) => set({ trail: fillTrail(state.trail, ticks), noRecent: false }), () => set({ noRecent: true }))
      .finally(() => { asking.current = false; });
  }, [data, error]);
}

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
};

export const useLive = () => useSyncExternalStore(subscribe, () => state);
