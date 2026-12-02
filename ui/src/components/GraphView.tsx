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
  formatTimestamp,
  rangeToSeconds,
  type TimeRangeKey,
} from "../utils/format";
import { AppIcon } from "./AppIcon";

const RANGES: Array<{ key: TimeRangeKey; label: string }> = [
  { key: "5m", label: "5 min" },
  { key: "1h", label: "1 hour" },
  { key: "24h", label: "24 hours" },
  { key: "7d", label: "7 days" },
];

export function GraphView({
  apps,
  latestTick,
  paused,
  themeKey,
  onSelectApp,
}: {
  apps: AppSummary[];
  latestTick: LiveTick | null;
  paused: boolean;
  themeKey: string;
  onSelectApp: (app: AppSummary) => void;
}) {
  const [range, setRange] = useState<TimeRangeKey>("1h");
  const [direction, setDirection] = useState<"down" | "up">("down");
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const chartEl = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const liveSeriesRef = useRef<{
    timestamps: number[];
    bandValues: Map<string, number[]>;
  }>({ timestamps: [], bandValues: new Map() });

  const loadUsage = useCallback(async (selectedRange: TimeRangeKey) => {
    const to = Math.floor(Date.now() / 1000);
    const from = to - rangeToSeconds(selectedRange);
    const resolution =
      selectedRange === "5m" || selectedRange === "1h"
        ? "1m"
        : selectedRange === "24h"
          ? "1h"
          : "1d";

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
    loadUsage(range);
  }, [loadUsage, range]);

  const stacked = useMemo(
    () => buildTop5PlusOther(usage?.series ?? [], direction),
    [usage, direction],
  );

  useEffect(() => {
    if (!chartEl.current) return;
    if (!chartRef.current) {
      chartRef.current = echarts.init(chartEl.current);
    }
    const onResize = () => chartRef.current?.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      chartRef.current?.dispose();
      chartRef.current = null;
    };
  }, []);

  // Build / rebuild chart option when range, direction, theme, or fetched history changes.
  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;

    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#879392";
    const gridColor = styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.07)";
    const accent = styles.getPropertyValue("--accent").trim() || "#5fa37a";

    const nextMap = new Map<string, number[]>();
    for (const band of stacked.bands) {
      nextMap.set(band.exePath, [...band.values]);
    }
    liveSeriesRef.current = {
      timestamps: [...stacked.timestamps],
      bandValues: nextMap,
    };

    chart.setOption(
      {
        animation: false,
        tooltip: { trigger: "axis" },
        grid: { left: 48, right: 16, top: 18, bottom: 64 },
        xAxis: {
          type: "category",
          boundaryGap: false,
          data: stacked.timestamps.map((ts) => formatTimestamp(ts, range)),
          axisLabel: { color: axisColor, fontSize: 11 },
          axisLine: { lineStyle: { color: gridColor } },
        },
        yAxis: {
          type: "value",
          axisLabel: {
            color: axisColor,
            fontSize: 11,
            formatter: (v: number) => formatBytes(v),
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
          smooth: true,
          stack: "total",
          showSymbol: false,
          lineStyle: { width: 1.5, color: band.color },
          itemStyle: { color: band.color },
          areaStyle: { opacity: 0.42, color: band.color },
          data: band.values,
        })),
      },
      true,
    );
  }, [stacked, range, themeKey]);

  // Append 1 point/sec in live mode without redrawing the whole chart.
  useEffect(() => {
    if (paused || !latestTick || (range !== "5m" && range !== "1h")) return;
    const chart = chartRef.current;
    if (!chart || stacked.bands.length === 0) return;

    const buf = liveSeriesRef.current;
    const lastTs = buf.timestamps[buf.timestamps.length - 1];
    if (lastTs === latestTick.ts) return;

    buf.timestamps.push(latestTick.ts);
    if (buf.timestamps.length > 360) {
      buf.timestamps.shift();
    }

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
      const arr = buf.bandValues.get(band.exePath) ?? [];
      const nextVal =
        band.exePath === "__other__" ? restSum : (tickByExe.get(band.exePath) ?? 0);
      arr.push(nextVal);
      if (arr.length > 360) arr.shift();
      buf.bandValues.set(band.exePath, arr);
      return { data: arr };
    });

    chart.setOption({
      animation: false,
      xAxis: {
        data: buf.timestamps.map((ts) => formatTimestamp(ts, range)),
      },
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

  return (
    <div className="flex flex-col gap-5">
      {/* Top 3 Stat Cards */}
      <section className="grid grid-cols-3 gap-5" aria-label="Live network summary">
        <article className="glass-card rounded-2xl p-5 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
              Download
            </span>
            <span className="text-[12px] font-medium" style={{ color: "var(--accent-text)" }}>
              ↓
            </span>
          </div>
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-[30px] font-bold tracking-tight tabular-nums">
              {formatRate(latestTick?.total_down_bps ?? 0)}
            </span>
            <span className="text-[12px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {formatBytes(stacked.totalDown)} in range
            </span>
          </div>
        </article>

        <article className="glass-card rounded-2xl p-5 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
              Upload
            </span>
            <span className="text-[12px] font-medium" style={{ color: "#C0835C" }}>
              ↑
            </span>
          </div>
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-[30px] font-bold tracking-tight tabular-nums">
              {formatRate(latestTick?.total_up_bps ?? 0)}
            </span>
            <span className="text-[12px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {formatBytes(stacked.totalUp)} in range
            </span>
          </div>
        </article>

        <article className="glass-card rounded-2xl p-5 flex flex-col justify-between gap-2">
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
            <span className="text-[30px] font-bold tracking-tight tabular-nums">
              {activeAppsCount}
            </span>
            <span className="text-[12px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {apps.length} seen today
            </span>
          </div>
        </article>
      </section>

      {/* Main Chart + Active Apps */}
      <section className="grid grid-cols-12 gap-5 items-stretch">
        <article className="col-span-8 glass-card rounded-2xl p-6 flex flex-col gap-4">
          <header className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-[18px] font-semibold">Network throughput</h1>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                Top 5 applications + Other · {loading ? "Loading..." : `${usage?.resolution ?? "1m"} resolution`}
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
            <p className="text-[12px]" style={{ color: "var(--status-err)" }}>
              {error}
            </p>
          )}

          {/* Solid tinted chart surface inside glass card (no backdrop-filter on re-rendered chart) */}
          <div
            className="rounded-xl p-3"
            style={{
              backgroundColor: "var(--chart-surface)",
              border: "1px solid var(--glass-border)",
            }}
          >
            <div ref={chartEl} style={{ width: "100%", height: "290px" }} />
          </div>
        </article>

        <aside className="col-span-4 glass-card rounded-2xl p-6 flex flex-col gap-4">
          <header className="flex items-center justify-between">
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
