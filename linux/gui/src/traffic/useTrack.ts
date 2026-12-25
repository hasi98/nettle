// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo } from "react";
import { usePolled } from "../api";
import { formatTime } from "../format";
import { useLive } from "../live";
import type { Breakdown, History, Resolution } from "../types";
import { historyTrack, totalTrack, trailTrack, withTicks, type Track } from "./track";

export const RANGES = [
  { value: "5m", label: "5 Minutes", secs: 300, days: 1 },
  { value: "1h", label: "1 Hour", secs: 3600, days: 1 },
  { value: "24h", label: "24 Hours", secs: 86_400, days: 1 },
  { value: "7d", label: "7 Days", secs: 7 * 86_400, days: 7 },
] as const;
export type RangeId = (typeof RANGES)[number]["value"];

const RESOLUTION: Record<RangeId, Resolution> = { "5m": "1m", "1h": "1m", "24h": "1h", "7d": "1d" };
const now = () => Math.floor(Date.now() / 1000);
/** Days count completely, so seven of them start at midnight six days ago, as in the breakdown. */
const startOf = (secs: number, daily: boolean) => {
  const today = new Date();
  return daily ? new Date(today.getFullYear(), today.getMonth(), today.getDate() - (secs / 86_400 - 1)).getTime() / 1000 : now() - secs;
};
const UPDATE = "Update the package nettle-monitor to see it.";

export interface TrackState {
  track: Track | null;
  /** The service does not know the history per program. */
  old: boolean;
  /** What is missing and why. */
  note: string | null;
  error: string | null;
}

/** 5 minutes come from the speeds in memory, longer periods from the history of the service. */
export function useTrack(rangeId: RangeId, app: { path: string; name: string } | null): TrackState {
  const { trail, noRecent } = useLive();
  const { secs } = RANGES.find((r) => r.value === rangeId) ?? RANGES[1];
  const path = app?.path ?? null;
  const short = rangeId === "5m";
  const history = usePolled<History>(short ? null : "history", () => ({ from: startOf(secs, rangeId === "7d"), to: now(), resolution: RESOLUTION[rangeId], app: path }), 10_000, `${rangeId} ${path}`);
  const old = !short && !history.data && history.error !== null;
  const hourly = rangeId === "24h";
  const rough = usePolled<Breakdown>(old && rangeId !== "1h" ? "breakdown" : null, { by: hourly ? "hour" : "day", app: path, days: hourly ? 2 : 7 }, 30_000);

  const base = useMemo(() => (history.data ? historyTrack(history.data) : null), [history.data]);
  // Only the shorter periods move with every second.
  const moving = short || rangeId === "1h" ? trail : null;
  const track = useMemo((): Track | null => {
    if (moving && (short || old)) return trailTrack(moving, secs, path);
    if (base) return moving ? withTicks(base, path ? moving.map((p) => ({ ...p, apps: new Map([...p.apps].filter(([key]) => key === path)) })) : moving) : base;
    if (!rough.data) return null;
    const to = now();
    return totalTrack(rough.data, startOf(secs, !hourly), to, hourly ? 3600 : 86_400, app?.name ?? "All programs");
  }, [moving, short, old, base, rough.data, secs, path, hourly, app?.name]);

  const started = trail[0]?.ts;
  const partly = started !== undefined && started > trail[trail.length - 1].ts - secs + 10;
  let note: string | null = null;
  if ((short ? noRecent : old && rangeId === "1h") && partly) note = `This service is older and does not send this period. Recorded since ${formatTime(started)}, while the app is open. ${UPDATE}`;
  else if (old && rough.data && !app) note = `This service is older and does not send the history per program. ${UPDATE}`;
  return { track, old, note, error: old ? rough.error : null };
}
