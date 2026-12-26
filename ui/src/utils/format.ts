// SPDX-License-Identifier: GPL-3.0-or-later

import type { AppUsageSeries } from "../types";

export const MUTED_APP_PALETTE = [
  "#2F80ED", // vivid azure
  "#10B981", // crisp emerald
  "#F97316", // bright coral
  "#8B5CF6", // vibrant violet
  "#06B6D4", // electric cyan
  "#EC4899", // vivid magenta
  "#EAB308", // bright gold
  "#14B8A6", // clean teal
] as const;

export const OTHER_SERIES_COLOR = "#7A869A";

export function resolutionToSeconds(resolution: string | undefined): number {
  switch (resolution) {
    case "1h":
      return 3600;
    case "1d":
      return 86400;
    default:
      return 60;
  }
}

let useBinaryUnits = false;

export function setUseBinaryUnits(binary: boolean): void {
  useBinaryUnits = Boolean(binary);
}

export function getUseBinaryUnits(): boolean {
  return useBinaryUnits;
}

export function formatRate(bps: number, binary = useBinaryUnits): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 B/s";
  const base = binary ? 1024 : 1000;
  const u1 = binary ? "KiB/s" : "KB/s";
  const u2 = binary ? "MiB/s" : "MB/s";
  const u3 = binary ? "GiB/s" : "GB/s";
  const u4 = binary ? "TiB/s" : "TB/s";
  if (bps < base) return `${Math.round(bps)} B/s`;
  if (bps < base * base) return `${(bps / base).toFixed(1)} ${u1}`;
  if (bps < base * base * base) return `${(bps / (base * base)).toFixed(2)} ${u2}`;
  if (bps < base * base * base * base) return `${(bps / (base * base * base)).toFixed(2)} ${u3}`;
  return `${(bps / (base * base * base * base)).toFixed(2)} ${u4}`;
}

export function formatBytes(bytes: number, binary = useBinaryUnits): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const base = binary ? 1024 : 1000;
  const u1 = binary ? "KiB" : "KB";
  const u2 = binary ? "MiB" : "MB";
  const u3 = binary ? "GiB" : "GB";
  const u4 = binary ? "TiB" : "TB";
  if (bytes < base) return `${Math.round(bytes)} B`;
  if (bytes < base * base) return `${(bytes / base).toFixed(1)} ${u1}`;
  if (bytes < base * base * base) return `${(bytes / (base * base)).toFixed(2)} ${u2}`;
  if (bytes < base * base * base * base) return `${(bytes / (base * base * base)).toFixed(2)} ${u3}`;
  return `${(bytes / (base * base * base * base)).toFixed(2)} ${u4}`;
}

export type TimeRangeKey = "5m" | "1h" | "24h" | "7d";

export function rangeToSeconds(range: TimeRangeKey): number {
  switch (range) {
    case "5m":
      return 5 * 60;
    case "1h":
      return 60 * 60;
    case "24h":
      return 24 * 60 * 60;
    case "7d":
      return 7 * 24 * 60 * 60;
  }
}

export function formatTimestamp(ts: number, range: TimeRangeKey): string {
  const d = new Date(ts * 1000);
  if (range === "7d") {
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

/** The time of day, for something that happens within a few hours. */
export function formatTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function formatDateTime(ts: number): string {
  return new Date(ts * 1000).toLocaleString();
}

export function appColor(exePath: string): string {
  // FNV-1a 32-bit hash for stable per-app color across sessions.
  let hash = 0x811c9dc5;
  for (let i = 0; i < exePath.length; i += 1) {
    hash ^= exePath.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  const idx = (hash >>> 0) % MUTED_APP_PALETTE.length;
  return MUTED_APP_PALETTE[idx];
}

export interface StackedBandSeries {
  name: string;
  exePath: string;
  color: string;
  totalBytes: number;
  /** `[timestamp_ms, rate_bps]` pairs for ECharts time axis. */
  points: Array<[number, number]>;
}

export interface Top5PlusOtherResult {
  timestamps: number[];
  bands: StackedBandSeries[];
  totalDown: number;
  totalUp: number;
}

export function buildTop5PlusOther(
  series: AppUsageSeries[],
  direction: "down" | "up",
  bucketSeconds = 60,
): Top5PlusOtherResult {
  const divisor = Math.max(1, bucketSeconds);
  const tsSet = new Set<number>();
  let totalDown = 0;
  let totalUp = 0;

  const withTotals = series.map((s) => {
    let appDown = 0;
    let appUp = 0;
    const byTs = new Map<number, number>();
    for (const pt of s.points) {
      tsSet.add(pt.ts);
      appDown += pt.bytes_down;
      appUp += pt.bytes_up;
      const bytes = direction === "down" ? pt.bytes_down : pt.bytes_up;
      byTs.set(pt.ts, bytes / divisor);
    }
    totalDown += appDown;
    totalUp += appUp;
    return {
      name: s.name,
      exePath: s.exe_path,
      totalDir: direction === "down" ? appDown : appUp,
      totalCombined: appDown + appUp,
      byTs,
    };
  });

  const timestamps = Array.from(tsSet).sort((a, b) => a - b);
  // Build chart points directly at the display resolution. Avoid allocating
  // a full set of points per band for unusually dense responses.
  const stride = Math.max(1, Math.ceil(timestamps.length / 720));
  const buckets: Array<{ start: number; end: number }> = [];
  for (let start = 0; start < timestamps.length; start += stride) {
    buckets.push({ start, end: Math.min(start + stride, timestamps.length) });
  }
  const chartTimestamps = buckets.map(({ start }) => timestamps[start]);
  const average = (start: number, end: number, value: (ts: number) => number) => {
    let sum = 0;
    for (let index = start; index < end; index++) sum += value(timestamps[index]);
    return sum / (end - start);
  };
  withTotals.sort((a, b) => b.totalCombined - a.totalCombined);

  const top5 = withTotals.slice(0, 5);
  const rest = withTotals.slice(5);

  const bands: StackedBandSeries[] = top5.map((app) => ({
    name: app.name,
    exePath: app.exePath,
    color: appColor(app.exePath),
    totalBytes: app.totalDir,
    points: buckets.map(({ start, end }) => [
      timestamps[start] * 1000,
      average(start, end, ts => app.byTs.get(ts) ?? 0),
    ]),
  }));

  if (rest.length > 0) {
    const otherPoints: Array<[number, number]> = buckets.map(({ start, end }) => [
      timestamps[start] * 1000,
      average(start, end, ts => rest.reduce((sum, app) => sum + (app.byTs.get(ts) ?? 0), 0)),
    ]);
    const otherTotal = rest.reduce((sum, app) => sum + app.totalDir, 0);
    bands.push({
      name: "Other",
      exePath: "__other__",
      color: OTHER_SERIES_COLOR,
      totalBytes: otherTotal,
      points: otherPoints,
    });
  }

  return { timestamps: chartTimestamps, bands, totalDown, totalUp };
}
