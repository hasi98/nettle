// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import * as echarts from "echarts";
import type { AppSummary, LiveTick, UsageResponse } from "../types";
import {
  appColor,
  buildTop5PlusOther,
  formatBytes,
  formatRate,
  rangeToSeconds,
  resolutionToSeconds,
  type TimeRangeKey,
} from "../utils/format";
import { AppIcon } from "./AppIcon";

const RANGES: Array<{ key: TimeRangeKey; label: string }> = [
  { key: "5m", label: "5 min" },
  { key: "1h", label: "1 hour" },
  { key: "24h", label: "24 hours" },
  { key: "7d", label: "7 days" },
];

function xAxisIntervalMs(range: TimeRangeKey): number {
  switch (range) {
    case "5m":
      return 60_000; // every 1 min
    case "1h":
      return 10 * 60_000; // every 10 min
    case "24h":
      return 3 * 3600_000; // every 3 hours
    case "7d":
      return 86400_000; // per day
  }
}

function formatXAxisTick(ms: number, range: TimeRangeKey): string {
  const d = new Date(ms);
  if (range === "7d") {
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  }
  return d.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

export function GraphView({
  apps,
  latestTick,
  paused,
  connected,
  themeKey,
  onSelectApp,
}: {
  apps: AppSummary[];
  latestTick: LiveTick | null;
  paused: boolean;
  connected: boolean;
  themeKey: string;
  onSelectApp: (app: AppSummary) => void;
}) {
  const [range, setRange] = useState<TimeRangeKey>("1h");
  const [direction, setDirection] = useState<"down" | "up">("down");
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [windowBounds, setWindowBounds] = useState<{ from: number; to: number }>(() => {
    const to = Math.floor(Date.now() / 1000);
    return { from: to - rangeToSeconds("1h"), to };
  });
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const chartEl = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const liveSeriesRef = useRef<{
    bandPoints: Map<string, Array<[number, number]>>;
  }>({ bandPoints: new Map() });

  const loadUsage = useCallback(async (selectedRange: TimeRangeKey) => {
    const to = Math.floor(Date.now() / 1000);
    const from = to - rangeToSeconds(selectedRange);
    const resolution =
      selectedRange === "5m" || selectedRange === "1h"
        ? "1m"
        : selectedRange === "24h"
          ? "1h"
          : "1d";

    setWindowBounds({ from, to });
    setLoading(true);
    setError(null);
    try {
      const resp = await invoke<UsageResponse>("get_usage", {
        from,
        to,
        resolution,
        appId: null,
      });
      setUsage(resp);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!connected) return;
    loadUsage(range);
    const interval = setInterval(() => {
      if (!paused) {
        loadUsage(range);
      }
    }, 10000);
    return () => clearInterval(interval);
  }, [loadUsage, range, connected, paused]);

  const bucketSeconds = useMemo(
    () => resolutionToSeconds(usage?.resolution),
    [usage?.resolution],
  );

  const stacked = useMemo(
    () => buildTop5PlusOther(usage?.series ?? [], direction, bucketSeconds),
    [usage, direction, bucketSeconds],
  );

  useEffect(() => {
    if (!chartEl.current) return;
    const chart = echarts.init(chartEl.current);
    chartRef.current = chart;

    const ro = new ResizeObserver(() => {
      chart.resize();
    });
    ro.observe(chartEl.current);

    return () => {
      ro.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  // Build / rebuild chart option when range, direction, theme, or fetched history changes.
  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;

    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#879392";
    const gridColor =
      styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.07)";
    const accent = styles.getPropertyValue("--accent").trim() || "#5fa37a";

    const nextMap = new Map<string, Array<[number, number]>>();
    for (const band of stacked.bands) {
      nextMap.set(band.exePath, [...band.points]);
    }
    liveSeriesRef.current = { bandPoints: nextMap };

    const minMs = windowBounds.from * 1000;
    const maxMs = windowBounds.to * 1000;
    const intervalMs = xAxisIntervalMs(range);

    chart.setOption(
      {
        animation: false,
        tooltip: {
          trigger: "axis",
          valueFormatter: (val: unknown) => formatRate(Number(val ?? 0)),
        },
        grid: { left: 64, right: 18, top: 18, bottom: 64 },
        xAxis: {
          type: "time",
          min: minMs,
          max: maxMs,
          minInterval: intervalMs,
          axisLabel: {
            color: axisColor,
            fontSize: 11,
            hideOverlap: true,
            formatter: (val: number) => formatXAxisTick(val, range),
          },
          axisLine: { lineStyle: { color: gridColor } },
        },
        yAxis: {
          type: "value",
          min: 0,
          axisLabel: {
            color: axisColor,
            fontSize: 11,
            formatter: (v: number) => formatRate(v),
          },
          splitLine: { lineStyle: { color: gridColor } },
        },
        dataZoom: [
          {
            type: "slider",
            height: 22,
            bottom: 8,
            borderColor: gridColor,
            fillerColor: `${accent}33`,
            handleStyle: { color: accent },
            textStyle: { color: axisColor },
          },
        ],
        series: stacked.bands.map((band) => ({
          name: band.name,
          type: "line",
          smooth: 0.35,
          stack: "total",
          showSymbol: false,
          lineStyle: { width: 1.5, color: band.color },
          itemStyle: { color: band.color },
          areaStyle: { opacity: 0.38, color: band.color },
          emphasis: { focus: "series" },
          data: band.points,
        })),
      },
      true,
    );
  }, [stacked, range, themeKey, windowBounds]);

  // Append 1 point/sec in live mode without redrawing the whole chart.
  useEffect(() => {
    if (paused || !latestTick || (range !== "5m" && range !== "1h")) return;
    const chart = chartRef.current;
    if (!chart || stacked.bands.length === 0) return;

    const tsMs = latestTick.ts * 1000;
    const minMs = (latestTick.ts - rangeToSeconds(range)) * 1000;
    const buf = liveSeriesRef.current;

    const tickByExe = new Map<string, number>();
    let restSum = 0;
    const topExes = new Set(
      stacked.bands.filter((b) => b.exePath !== "__other__").map((b) => b.exePath),
    );
    for (const a of latestTick.apps) {
      const val = direction === "down" ? a.down_bps : a.up_bps;
      if (topExes.has(a.exe_path)) {
        tickByExe.set(a.exe_path, val);
      } else {
        restSum += val;
      }
    }

    const updatedSeries = stacked.bands.map((band) => {
      const arr = buf.bandPoints.get(band.exePath) ?? [];
      if (arr.length > 0 && arr[arr.length - 1][0] === tsMs) {
        return { data: arr };
      }
      const nextVal =
        band.exePath === "__other__" ? restSum : (tickByExe.get(band.exePath) ?? 0);
      arr.push([tsMs, nextVal]);
      while (arr.length > 0 && arr[0][0] < minMs) {
        arr.shift();
      }
      buf.bandPoints.set(band.exePath, arr);
      return { data: arr };
    });

    chart.setOption({
      animation: false,
      xAxis: { min: minMs, max: tsMs },
      series: updatedSeries,
    });
  }, [latestTick, paused, range, direction, stacked.bands]);

  const activeAppsCount = useMemo(
    () => apps.filter((a) => a.down_bps + a.up_bps > 0).length,
    [apps],
  );

  const sortedApps = useMemo(() => {
    return [...apps]
      .sort(
        (a, b) =>
          b.down_bps +
            b.up_bps -
            (a.down_bps + a.up_bps) ||
          b.today_bytes_down +
            b.today_bytes_up -
            (a.today_bytes_down + a.today_bytes_up),
      )
      .slice(0, 6);
  }, [apps]);

  const maxAppTotal = useMemo(() => {
    const first = sortedApps[0];
    if (!first) return 1;
    return Math.max(1, first.today_bytes_down + first.today_bytes_up);
  }, [sortedApps]);

  const hasSparseLeft =
    !loading &&
    (stacked.timestamps.length === 0 ||
      stacked.timestamps[0] > windowBounds.from + Math.max(120, rangeToSeconds(range) * 0.1));

  return (
    <div className="flex-1 flex flex-col gap-3.5 min-h-0">
      {/* Top 3 Stat Cards */}
      <section className="grid grid-cols-3 gap-3.5 shrink-0" aria-label="Live network summary">
        <article className="glass-card rounded-2xl p-3.5 flex flex-col justify-between gap-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
              Download
            </span>
            <span className="text-[12px] font-medium" style={{ color: "var(--accent-text)" }}>
              ↓
            </span>
          </div>
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-[24px] font-bold tracking-tight tabular-nums">
              {formatRate(latestTick?.total_down_bps ?? 0)}
            </span>
            <span className="text-[11px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {formatBytes(stacked.totalDown)} in range
            </span>
          </div>
        </article>

        <article className="glass-card rounded-2xl p-3.5 flex flex-col justify-between gap-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
              Upload
            </span>
            <span className="text-[12px] font-medium" style={{ color: "#C0835C" }}>
              ↑
            </span>
          </div>
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-[24px] font-bold tracking-tight tabular-nums">
              {formatRate(latestTick?.total_up_bps ?? 0)}
            </span>
            <span className="text-[11px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {formatBytes(stacked.totalUp)} in range
            </span>
          </div>
        </article>

        <article className="glass-card rounded-2xl p-3.5 flex flex-col justify-between gap-1.5">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
              Active apps
            </span>
            <span
              className="w-2 h-2 rounded-full"
              style={{ backgroundColor: "var(--status-ok)" }}
            />
          </div>
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-[24px] font-bold tracking-tight tabular-nums">
              {activeAppsCount}
            </span>
            <span className="text-[11px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {apps.length} seen today
            </span>
          </div>
        </article>
      </section>

      {/* Main Chart + Active Apps */}
      <section className="flex-1 grid grid-cols-12 gap-5 items-stretch min-h-0">
        <article className="col-span-8 glass-card rounded-2xl p-6 flex flex-col gap-4 min-h-0">
          <header className="flex flex-wrap items-center justify-between gap-3 shrink-0">
            <div>
              <h1 className="text-[18px] font-semibold">Network throughput</h1>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                Top 5 applications + Other ·{" "}
                {loading
                  ? "Loading..."
                  : `${usage?.resolution ?? "1m"} resolution${hasSparseLeft ? " · no earlier data yet" : ""}`}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <div className="inline-flex items-center gap-1 p-1 rounded-[10px] glass-subtle">
                {(["down", "up"] as const).map((dir) => (
                  <button
                    key={dir}
                    type="button"
                    onClick={() => setDirection(dir)}
                    className="px-2.5 py-1 rounded-[6px] text-[12px] font-medium capitalize cursor-pointer"
                    style={
                      direction === dir
                        ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                        : { color: "var(--text-secondary)" }
                    }
                  >
                    {dir === "down" ? "Download" : "Upload"}
                  </button>
                ))}
              </div>

              <div className="inline-flex items-center gap-1 p-1 rounded-[10px] glass-subtle">
                {RANGES.map((r) => (
                  <button
                    key={r.key}
                    type="button"
                    onClick={() => setRange(r.key)}
                    className="px-2.5 py-1 rounded-[6px] text-[12px] font-medium cursor-pointer"
                    style={
                      range === r.key
                        ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                        : { color: "var(--text-secondary)" }
                    }
                  >
                    {r.label}
                  </button>
                ))}
              </div>
            </div>
          </header>

          {error && (
            <p className="text-[12px] shrink-0" style={{ color: "var(--status-err)" }}>
              {error}
            </p>
          )}

          {/* Solid tinted chart surface inside glass card (no backdrop-filter on re-rendered chart) */}
          <div
            className="flex-1 min-h-[290px] rounded-xl p-3 flex flex-col"
            style={{
              backgroundColor: "var(--chart-surface)",
              border: "1px solid var(--glass-border)",
            }}
          >
            <div ref={chartEl} className="w-full flex-1 min-h-[260px]" />
          </div>
        </article>

        <aside className="col-span-4 glass-card rounded-2xl p-6 flex flex-col gap-4">
          <header className="flex items-center justify-between shrink-0">
            <h2 className="text-[16px] font-semibold">Active apps</h2>
            <span className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
              Click for details
            </span>
          </header>

          <ul className="flex flex-col gap-3.5">
            {sortedApps.length === 0 ? (
              <li className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
                No application traffic yet.
              </li>
            ) : (
              sortedApps.map((app) => {
                const total = app.today_bytes_down + app.today_bytes_up;
                const pct = Math.min(100, Math.round((total / maxAppTotal) * 100));
                const color = appColor(app.exe_path);
                return (
                  <li key={app.exe_path}>
                    <button
                      type="button"
                      onClick={() => onSelectApp(app)}
                      className="w-full text-left flex flex-col gap-1.5 cursor-pointer rounded-lg p-1.5 -m-1.5 hover:bg-white/5 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <AppIcon exePath={app.exe_path} name={app.name} size={24} />
                          <span className="text-[13px] font-medium truncate">
                            {app.name}
                          </span>
                        </div>
                        <span className="text-[12px] font-medium tabular-nums shrink-0">
                          {formatRate(app.down_bps + app.up_bps)}
                        </span>
                      </div>
                      <div
                        className="w-full h-1.5 rounded-full overflow-hidden"
                        style={{ backgroundColor: "var(--glass-subtle-bg)" }}
                      >
                        <div
                          className="h-full rounded-full"
                          style={{ width: `${pct}%`, backgroundColor: color }}
                        />
                      </div>
                    </button>
                  </li>
                );
              })
            )}
          </ul>
        </aside>
      </section>
    </div>
  );
}
