// SPDX-License-Identifier: GPL-3.0-or-later
// The speeds of the last hour, kept while the app runs so that the graph survives a visit to another tab.

import { useEffect, useSyncExternalStore } from "react";
import { usePolled } from "./api";
import type { Live } from "./types";

export const TRAIL_SECS = 3600;
/** A longer silence is shown as a gap in the graph. */
export const GAP_SECS = 5;

export interface LivePoint {
  ts: number; down: number; up: number;
  /** Path of the program: speeds. */
  apps: Map<string, { down: number; up: number }>;
}

export interface LiveState { now: Live | null; error: string | null; trail: readonly LivePoint[] }

export function addPoint(trail: readonly LivePoint[], live: Live): readonly LivePoint[] {
  const last = trail[trail.length - 1];
  if (last && live.ts <= last.ts) {
    // The same second again, or the clock was set back.
    if (last.ts - live.ts <= GAP_SECS) return trail;
    trail = [];
  }
  const apps = new Map(live.apps.map((a) => [a.exe_path, { down: a.down_bps, up: a.up_bps }]));
  const start = trail.findIndex((p) => p.ts > live.ts - TRAIL_SECS);
  return [...(start < 0 ? [] : trail.slice(start)), { ts: live.ts, down: live.total_down_bps, up: live.total_up_bps, apps }];
}

let state: LiveState = { now: null, error: null, trail: [] };
const listeners = new Set<() => void>();

/** Asks the service every second. Used once, by the app itself. */
export function useLiveRecorder(): void {
  const { data, error } = usePolled<Live>("live", {}, 1000);
  useEffect(() => {
    if (!data && !error) return;
    state = { now: data, error, trail: data && !error ? addPoint(state.trail, data) : state.trail };
    listeners.forEach((tell) => tell());
  }, [data, error]);
}

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
};

export const useLive = () => useSyncExternalStore(subscribe, () => state);
