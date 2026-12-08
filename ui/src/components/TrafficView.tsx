// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import * as echarts from "echarts";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AlertRow, AppSummary, GroupRow, LiveTick, UsageResponse } from "../types";
import {
  appColor,
  buildTop5PlusOther,
  formatBytes,
  formatRate,
  formatTimestamp,
  rangeToSeconds,
  resolutionToSeconds,
  type TimeRangeKey,
} from "../utils/format";
import { AppIcon } from "./AppIcon";
import { CountryFlag } from "./CountryFlag";

type SubMode = "graph" | "breakdown" | "usage";
type UsageDays = 7 | 30 | 90;

const RANGES: Array<{ key: TimeRangeKey; label: string }> = [
  { key: "5m", label: "5 Minutes" },
  { key: "1h", label: "1 Hour" },
  { key: "24h", label: "24 Hours" },
  { key: "7d", label: "7 Days" },
];

function xAxisIntervalMs(range: TimeRangeKey): number {
  switch (range) {
    case "5m":
      return 60_000;
    case "1h":
      return 10 * 60_000;
    case "24h":
      return 3 * 3600_000;
    case "7d":
      return 86400_000;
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

function BreakdownColumn({
  title,
  items,
  emptyText,
}: {
  title: string;
  items: Array<{
    key: string;
    label: string;
    bytes: number;
    color?: string;
    icon?: React.ReactNode;
    onClick?: () => void;
  }>;
  emptyText: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const maxBytes = Math.max(1, items[0]?.bytes ?? 1);
  const limit = 12;
  const visible = expanded ? items : items.slice(0, limit);
  const remaining = items.length - limit;

  return (
    <div className="flex flex-col min-w-0 h-full overflow-y-auto px-3 py-2.5">
      <h3 className="text-[11px] font-medium mb-2 px-1" style={{ color: "var(--text-secondary)" }}>
        {title}
      </h3>
      {items.length === 0 ? (
        <p className="text-[11px] px-1" style={{ color: "var(--text-secondary)" }}>
          {emptyText}
        </p>
      ) : (
        <ul className="flex flex-col gap-1">
          {visible.map((item) => {
            const pct = Math.max(2, Math.min(100, Math.round((item.bytes / maxBytes) * 100)));
            const rowContent = (
              <div className="flex flex-col gap-0.5 w-full">
                <div className="flex items-center justify-between gap-1.5 text-[11px]">
                  <span className="flex items-center gap-1.5 min-w-0">
                    {item.icon}
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="tabular-nums shrink-0" style={{ color: "var(--text-secondary)" }}>
                    {formatBytes(item.bytes)}
                  </span>
                </div>
                <div
                  className="w-full h-[2px] rounded-full overflow-hidden"
                  style={{ backgroundColor: "var(--glass-subtle-bg)" }}
                >
                  <div
                    className="h-full rounded-full"
                    style={{ width: `${pct}%`, backgroundColor: item.color ?? "var(--accent)" }}
                  />
                </div>
              </div>
            );

            return (
              <li key={item.key}>
                {item.onClick ? (
                  <button
                    type="button"
                    onClick={item.onClick}
                    className="w-full text-left px-1 py-0.5 rounded hover:bg-white/5 cursor-pointer transition-colors"
                  >
                    {rowContent}
                  </button>
                ) : (
                  <div className="px-1 py-0.5">{rowContent}</div>
                )}
              </li>
            );
          })}
          {!expanded && remaining > 0 && (
            <li>
              <button
                type="button"
                onClick={() => setExpanded(true)}
                className="w-full text-left px-1 py-1 text-[11px] font-medium cursor-pointer hover:underline"
                style={{ color: "var(--accent-text)" }}
              >
                + {remaining} more
              </button>
            </li>
          )}
        </ul>
      )}
    </div>
  );
}

export function TrafficView({
  apps,
  latestTick,
  alerts,
  paused,
  connected,
  themeKey,
  onSelectApp,
  onSelectAlert,
}: {
  apps: AppSummary[];
  latestTick: LiveTick | null;
  alerts: AlertRow[];
  paused: boolean;
  connected: boolean;
  themeKey: string;
  onSelectApp: (app: AppSummary) => void;
  onSelectAlert: (alertId: number) => void;
}) {
  const [subMode, setSubMode] = useState<SubMode>("graph");
  const [range, setRange] = useState<TimeRangeKey>("1h");
  const [direction, setDirection] = useState<"down" | "up">("down");
  const [filterAppId, setFilterAppId] = useState<number | "all">("all");
  const [filterOpen, setFilterOpen] = useState(false);

  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [windowBounds, setWindowBounds] = useState<{ from: number; to: number }>(() => {
    const to = Math.floor(Date.now() / 1000);
    return { from: to - rangeToSeconds("1h"), to };
  });
  const [loading, setLoading] = useState(false);

  // Breakdown groups
  const [hostGroups, setHostGroups] = useState<GroupRow[]>([]);
  const [portGroups, setPortGroups] = useState<GroupRow[]>([]);
  const [countryGroups, setCountryGroups] = useState<GroupRow[]>([]);

  // Usage history (7/30/90d)
  const [usageDays, setUsageDays] = useState<UsageDays>(30);
  const [histUsage, setHistUsage] = useState<UsageResponse | null>(null);
  const [topCountries, setTopCountries] = useState<GroupRow[]>([]);
  const [topNetworks, setTopNetworks] = useState<GroupRow[]>([]);

  const chartEl = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const chartConfiguredRef = useRef(false);
  const onSelectAlertRef = useRef(onSelectAlert);
  onSelectAlertRef.current = onSelectAlert;
  const usageChartEl = useRef<HTMLDivElement | null>(null);
  const usageChartRef = useRef<echarts.ECharts | null>(null);
  const liveSeriesRef = useRef<{ bandPoints: Map<string, Array<[number, number]>> }>({
    bandPoints: new Map(),
  });

  const loadUsage = useCallback(async (selectedRange: TimeRangeKey, appId: number | "all") => {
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
    try {
      const appParam = appId === "all" ? null : appId;
      const resp = await invoke<UsageResponse>("get_usage", {
        from,
        to,
        resolution,
        appId: appParam,
      });
      setUsage(resp);

      if (subMode === "breakdown") {
        const [hosts, ports, countries] = await Promise.all([
          invoke<GroupRow[]>("get_groups", { by: "host", from, to, appId: appParam }).catch(() => []),
          invoke<GroupRow[]>("get_groups", { by: "port", from, to, appId: appParam }).catch(() => []),
          invoke<GroupRow[]>("get_groups", { by: "country", from, to, appId: appParam }).catch(() => []),
        ]);
        setHostGroups(hosts);
        setPortGroups(ports);
        setCountryGroups(countries);
      }
    } catch {
      // handled cleanly via UI state
    } finally {
      setLoading(false);
    }
  }, [subMode]);

  useEffect(() => {
    if (!connected) return;
    loadUsage(range, filterAppId);
    const interval = setInterval(() => {
      if (!paused) loadUsage(range, filterAppId);
    }, 10000);
    return () => clearInterval(interval);
  }, [loadUsage, range, filterAppId, connected, paused]);

  useEffect(() => {
    if (subMode !== "usage" || !connected) return;
    const to = Math.floor(Date.now() / 1000);
    const from = to - usageDays * 86400;
    const appParam = filterAppId === "all" ? null : filterAppId;
    Promise.all([
      invoke<UsageResponse>("get_usage", { from, to, resolution: "1d", appId: appParam }).catch(() => null),
      invoke<GroupRow[]>("get_groups", { by: "country", from, to, appId: appParam }).catch(() => []),
      invoke<GroupRow[]>("get_groups", { by: "asn", from, to, appId: appParam }).catch(() => []),
    ]).then(([u, c, n]) => {
      setHistUsage(u);
      setTopCountries((c ?? []).slice(0, 10));
      setTopNetworks((n ?? []).slice(0, 10));
    });
  }, [subMode, usageDays, filterAppId, connected]);

  const bucketSeconds = useMemo(
    () => resolutionToSeconds(usage?.resolution),
    [usage?.resolution],
  );

  const stacked = useMemo(
    () => buildTop5PlusOther(usage?.series ?? [], direction, bucketSeconds),
    [usage, direction, bucketSeconds],
  );

  // Initialize Graph ECharts instance when in graph sub-mode
  useEffect(() => {
    if (subMode !== "graph" || !chartEl.current) return;
    chartConfiguredRef.current = false;
    const chart = echarts.init(chartEl.current);
    chartRef.current = chart;

    chart.on("click", (params: echarts.ECElementEvent) => {
      const data = params?.data as { alertId?: number } | null | undefined;
      if (data && typeof data.alertId === "number") {
        onSelectAlertRef.current(data.alertId);
      }
    });

    const ro = new ResizeObserver(() => {
      if (!chart.isDisposed()) chart.resize();
    });
    ro.observe(chartEl.current);

    return () => {
      ro.disconnect();
      chartConfiguredRef.current = false;
      chart.dispose();
      chartRef.current = null;
    };
  }, [subMode]);

  // Alert markers inside window
  const windowAlertMarkers = useMemo(() => {
    return alerts
      .filter((a) => a.created_at >= windowBounds.from && a.created_at <= windowBounds.to)
      .slice(0, 20)
      .map((a) => ({
        name: a.title,
        alertId: a.id,
        coord: [a.created_at * 1000, 0] as [number, number],
        value: a.kind === "first-app" ? "New" : a.kind === "spike" ? "!" : "•",
        itemStyle: {
          color:
            a.severity === "high"
              ? "#d67373"
              : a.severity === "warning"
                ? "#d4a359"
                : "#5fa37a",
        },
      }));
  }, [alerts, windowBounds]);

  // Populate graph data
  useEffect(() => {
    const chart = chartRef.current;
    if (subMode !== "graph" || !chart) return;

    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#84928c";
    const gridColor = styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.06)";
    const accent = styles.getPropertyValue("--accent").trim() || "#5fa37a";

    const nextMap = new Map<string, Array<[number, number]>>();
    for (const band of stacked.bands) {
      nextMap.set(band.exePath, [...band.points]);
    }
    liveSeriesRef.current = { bandPoints: nextMap };

    const minMs = windowBounds.from * 1000;
    const maxMs = windowBounds.to * 1000;
    const intervalMs = xAxisIntervalMs(range);

    const seriesList = stacked.bands.map((band, idx) => ({
      name: band.name,
      type: "line",
      smooth: 0.35,
      stack: "total",
      showSymbol: false,
      lineStyle: { width: 1.5, color: band.color },
      itemStyle: { color: band.color },
      areaStyle: { opacity: 0.42, color: band.color },
      emphasis: { focus: "series" },
      data: band.points,
      ...(idx === 0 && windowAlertMarkers.length > 0
        ? {
            markPoint: {
              symbol: "pin",
              symbolSize: 24,
              label: { fontSize: 9, color: "#fff" },
              data: windowAlertMarkers,
            },
          }
        : {}),
    }));

    chart.setOption(
      {
        animation: false,
        tooltip: {
          trigger: "axis",
          textStyle: { fontSize: 11 },
          valueFormatter: (val: unknown) => formatRate(Number(val ?? 0)),
        },
        grid: { left: 56, right: 14, top: 14, bottom: 52 },
        xAxis: {
          type: "time",
          min: minMs,
          max: maxMs,
          minInterval: intervalMs,
          axisLabel: {
            color: axisColor,
            fontSize: 10,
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
            fontSize: 10,
            formatter: (v: number) => formatRate(v),
          },
          splitLine: { lineStyle: { color: gridColor } },
        },
        dataZoom: [
          {
            type: "slider",
            height: 18,
            bottom: 6,
            borderColor: gridColor,
            fillerColor: `${accent}2b`,
            handleStyle: { color: accent },
            textStyle: { color: axisColor, fontSize: 10 },
          },
        ],
        series: seriesList,
      },
      true,
    );
    chartConfiguredRef.current = true;
  }, [subMode, stacked, range, themeKey, windowBounds, windowAlertMarkers]);

  // Append 1pt/sec live tick
  useEffect(() => {
    if (subMode !== "graph" || paused || !latestTick || (range !== "5m" && range !== "1h")) return;
    const chart = chartRef.current;
    if (!chart || chart.isDisposed() || !chartConfiguredRef.current || stacked.bands.length === 0) return;

    const tsMs = latestTick.ts * 1000;
    const minMs = (latestTick.ts - rangeToSeconds(range)) * 1000;
    const buf = liveSeriesRef.current;

    const selectedExe =
      filterAppId === "all"
        ? null
        : (apps.find((a) => a.app_id === filterAppId)?.exe_path ?? null);

    const tickByExe = new Map<string, number>();
    let restSum = 0;
    const topExes = new Set(
      stacked.bands.filter((b) => b.exePath !== "__other__").map((b) => b.exePath),
    );
    for (const a of latestTick.apps) {
      if (selectedExe && a.exe_path !== selectedExe) continue;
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
      while (arr.length > 0 && arr[0][0] < minMs) arr.shift();
      buf.bandPoints.set(band.exePath, arr);
      return { data: arr };
    });

    chart.setOption({
      animation: false,
      xAxis: { min: minMs, max: tsMs },
      series: updatedSeries,
    });
  }, [subMode, latestTick, paused, range, direction, stacked.bands, filterAppId, apps]);

  // Usage bar chart setup
  useEffect(() => {
    if (subMode !== "usage" || !usageChartEl.current) return;
    const chart = echarts.init(usageChartEl.current);
    usageChartRef.current = chart;
    const ro = new ResizeObserver(() => chart.resize());
    ro.observe(usageChartEl.current);
    return () => {
      ro.disconnect();
      chart.dispose();
      usageChartRef.current = null;
    };
  }, [subMode]);

  const dailyTotals = useMemo(() => {
    const byDay = new Map<number, { down: number; up: number }>();
    for (const s of histUsage?.series ?? []) {
      for (const pt of s.points) {
        const cur = byDay.get(pt.ts) ?? { down: 0, up: 0 };
        cur.down += pt.bytes_down;
        cur.up += pt.bytes_up;
        byDay.set(pt.ts, cur);
      }
    }
    return Array.from(byDay.keys())
      .sort((a, b) => a - b)
      .map((ts) => ({
        ts,
        down: byDay.get(ts)?.down ?? 0,
        up: byDay.get(ts)?.up ?? 0,
      }));
  }, [histUsage]);

  useEffect(() => {
    const chart = usageChartRef.current;
    if (subMode !== "usage" || !chart) return;
    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#84928c";
    const gridColor = styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.06)";
    const accent = styles.getPropertyValue("--accent").trim() || "#5fa37a";

    chart.setOption({
      animation: false,
      tooltip: { trigger: "axis", textStyle: { fontSize: 11 } },
      grid: { left: 50, right: 12, top: 14, bottom: 24 },
      xAxis: {
        type: "category",
        data: dailyTotals.map((d) => formatTimestamp(d.ts, "7d")),
        axisLabel: { color: axisColor, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: axisColor, fontSize: 10, formatter: (v: number) => formatBytes(v) },
        splitLine: { lineStyle: { color: gridColor } },
      },
      series: [
        { name: "Download", type: "bar", stack: "day", itemStyle: { color: "#6C8799" }, data: dailyTotals.map((d) => d.down) },
        { name: "Upload", type: "bar", stack: "day", itemStyle: { color: accent }, data: dailyTotals.map((d) => d.up) },
      ],
    });
  }, [subMode, dailyTotals, themeKey]);

  const breakdownApps = useMemo(() => {
    return (usage?.series ?? [])
      .map((s) => {
        const bytes = s.points.reduce((sum, p) => sum + p.bytes_down + p.bytes_up, 0);
        const appObj = apps.find((a) => a.app_id === s.app_id);
        return {
          key: s.exe_path,
          label: s.name,
          bytes,
          color: appColor(s.exe_path),
          icon: <AppIcon exePath={s.exe_path} name={s.name} size={14} />,
          onClick: appObj ? () => onSelectApp(appObj) : undefined,
        };
      })
      .filter((a) => a.bytes > 0)
      .sort((a, b) => b.bytes - a.bytes);
  }, [usage, apps, onSelectApp]);

  const activeAppsCount = useMemo(
    () => apps.filter((a) => a.down_bps + a.up_bps > 0).length,
    [apps],
  );

  const totalRangeBytes = stacked.totalDown + stacked.totalUp;
  const downRatioPct =
    totalRangeBytes > 0 ? Math.round((stacked.totalDown / totalRangeBytes) * 100) : 50;

  return (
    <div className="flex-1 flex flex-col min-h-0">
      {/* Sub-toolbar matching GlassWire (Filter left, [Graph | Breakdown | Usage] center, Range right) */}
      <div
        className="h-10 px-4 border-b flex items-center justify-between gap-3 shrink-0 relative"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}
      >
        {/* Left: Filter + Direction toggle */}
        <div className="flex items-center gap-2">
          <div className="relative">
            <button
              type="button"
              onClick={() => setFilterOpen((o) => !o)}
              className="px-2.5 py-1 rounded-full glass-subtle text-[11px] font-medium inline-flex items-center gap-1.5 cursor-pointer hover:bg-white/10"
              style={
                filterAppId !== "all"
                  ? { borderColor: "var(--accent)", color: "var(--accent-text)" }
                  : undefined
              }
            >
              <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
                <path d="M2 4h12M4 8h8M6 12h4" strokeLinecap="round" />
              </svg>
              <span>
                {filterAppId === "all"
                  ? "Filter"
                  : (apps.find((a) => a.app_id === filterAppId)?.name ?? "Filtered")}
              </span>
            </button>

            {filterOpen && (
              <div className="absolute left-0 top-8 z-30 glass-card rounded-md p-2.5 w-60 shadow-xl flex flex-col gap-2 text-[11px]">
                <span className="font-medium" style={{ color: "var(--text-secondary)" }}>
                  Application filter
                </span>
                <select
                  aria-label="Filter traffic by application"
                  value={filterAppId}
                  onChange={(e) => {
                    setFilterAppId(e.target.value === "all" ? "all" : Number(e.target.value));
                    setFilterOpen(false);
                  }}
                  className="glass-subtle rounded px-2 py-1 text-[11px] w-full"
                  style={{ color: "var(--text-primary)" }}
                >
                  <option value="all">All applications</option>
                  {apps
                    .filter((a) => a.app_id > 0)
                    .map((a) => (
                      <option key={a.app_id} value={a.app_id}>
                        {a.name}
                      </option>
                    ))}
                </select>
                {filterAppId !== "all" && (
                  <button
                    type="button"
                    onClick={() => {
                      setFilterAppId("all");
                      setFilterOpen(false);
                    }}
                    className="text-left text-[11px] underline cursor-pointer"
                    style={{ color: "var(--accent-text)" }}
                  >
                    Clear filter
                  </button>
                )}
              </div>
            )}
          </div>

          {subMode === "graph" && (
            <div className="inline-flex items-center p-0.5 rounded-full glass-subtle">
              {(["down", "up"] as const).map((dir) => (
                <button
                  key={dir}
                  type="button"
                  onClick={() => setDirection(dir)}
                  className="px-2 py-0.5 rounded-full text-[10px] font-medium cursor-pointer"
                  style={
                    direction === dir
                      ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                      : { color: "var(--text-secondary)" }
                  }
                >
                  {dir === "down" ? "↓ Down" : "↑ Up"}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Center: 3-mode icon switcher */}
        <div
          className="inline-flex items-center rounded-full p-0.5 glass-subtle"
          role="tablist"
          aria-label="Traffic view mode"
        >
          <button
            type="button"
            role="tab"
            aria-selected={subMode === "graph"}
            title="Live Graph"
            onClick={() => setSubMode("graph")}
            className="px-3 py-1 rounded-full cursor-pointer transition-colors"
            style={
              subMode === "graph"
                ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                : { color: "var(--text-secondary)" }
            }
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <polyline points="2 16 7 9 11 13 16 5 22 16" strokeLinejoin="round" />
            </svg>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subMode === "breakdown"}
            title="Apps / Hosts / Traffic / Countries"
            onClick={() => setSubMode("breakdown")}
            className="px-3 py-1 rounded-full cursor-pointer transition-colors"
            style={
              subMode === "breakdown"
                ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                : { color: "var(--text-secondary)" }
            }
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <rect x="3" y="4" width="18" height="16" rx="2" />
              <line x1="9" y1="4" x2="9" y2="20" />
              <line x1="15" y1="4" x2="15" y2="20" />
            </svg>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subMode === "usage"}
            title="Daily Usage & Networks"
            onClick={() => setSubMode("usage")}
            className="px-3 py-1 rounded-full cursor-pointer transition-colors"
            style={
              subMode === "usage"
                ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                : { color: "var(--text-secondary)" }
            }
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <line x1="6" y1="20" x2="6" y2="12" />
              <line x1="12" y1="20" x2="12" y2="6" />
              <line x1="18" y1="20" x2="18" y2="9" />
            </svg>
          </button>
        </div>

        {/* Right: Time window selector */}
        <div className="flex items-center gap-2">
          {loading && (
            <span className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
              Updating…
            </span>
          )}
          {subMode === "usage" ? (
            <div className="inline-flex items-center p-0.5 rounded-full glass-subtle">
              {([7, 30, 90] as UsageDays[]).map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setUsageDays(d)}
                  className="px-2.5 py-0.5 rounded-full text-[11px] font-medium cursor-pointer"
                  style={
                    usageDays === d
                      ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                      : { color: "var(--text-secondary)" }
                  }
                >
                  {d}d
                </button>
              ))}
            </div>
          ) : (
            <select
              aria-label="Time window"
              value={range}
              onChange={(e) => setRange(e.target.value as TimeRangeKey)}
              className="px-2.5 py-1 rounded-full text-[11px] font-medium glass-subtle cursor-pointer"
              style={{ color: "var(--text-primary)" }}
            >
              {RANGES.map((r) => (
                <option key={r.key} value={r.key}>
                  {r.label}
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {/* Main Canvas */}
      <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
        {subMode === "graph" && (
          <div className="flex-1 min-h-0 px-2 pt-1" style={{ backgroundColor: "var(--chart-surface)" }}>
            <div ref={chartEl} className="w-full h-full" />
          </div>
        )}

        {subMode === "breakdown" && (
          <div
            className="flex-1 min-h-0 grid grid-cols-4 divide-x overflow-hidden"
            style={{ borderColor: "var(--glass-border)" }}
          >
            <BreakdownColumn
              title="Apps"
              items={breakdownApps}
              emptyText="No app traffic in this window."
            />
            <BreakdownColumn
              title="Hosts"
              items={hostGroups.map((g) => ({
                key: g.key,
                label: g.label,
                bytes: g.bytes_down + g.bytes_up,
                color: "var(--accent)",
                icon: <CountryFlag code={g.country_code} />,
              }))}
              emptyText="No hosts recorded."
            />
            <BreakdownColumn
              title="Traffic Type"
              items={portGroups.map((g) => ({
                key: g.key,
                label: g.label,
                bytes: g.bytes_down + g.bytes_up,
                color: "#C0835C",
              }))}
              emptyText="No ports recorded."
            />
            <BreakdownColumn
              title="Countries"
              items={countryGroups.map((g) => ({
                key: g.key,
                label: g.label,
                bytes: g.bytes_down + g.bytes_up,
                color: "#6C8799",
                icon: <CountryFlag code={g.country_code ?? g.key} />,
              }))}
              emptyText="No country data."
            />
          </div>
        )}

        {subMode === "usage" && (
          <div className="flex-1 min-h-0 flex flex-col overflow-y-auto">
            <div className="h-[205px] px-3 py-2 border-b shrink-0" style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--chart-surface)" }}>
              <div ref={usageChartEl} className="w-full h-full" />
            </div>
            <div className="flex-1 min-h-0 grid grid-cols-3 divide-x" style={{ borderColor: "var(--glass-border)" }}>
              <div className="p-3 overflow-y-auto">
                <h3 className="text-[11px] font-semibold mb-2" style={{ color: "var(--text-secondary)" }}>
                  Top Countries ({usageDays}d)
                </h3>
                {topCountries.length === 0 ? (
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>No country data yet.</p>
                ) : (
                  <ul className="flex flex-col gap-1.5 text-[11px]">
                    {topCountries.map((c) => (
                      <li key={c.key} className="flex items-center justify-between">
                        <CountryFlag code={c.country_code ?? c.key} />
                        <span className="tabular-nums" style={{ color: "var(--text-secondary)" }}>
                          {formatBytes(c.bytes_down + c.bytes_up)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-3 overflow-y-auto">
                <h3 className="text-[11px] font-semibold mb-2" style={{ color: "var(--text-secondary)" }}>
                  Top Networks ({usageDays}d)
                </h3>
                {topNetworks.length === 0 ? (
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>No ASN data yet.</p>
                ) : (
                  <ul className="flex flex-col gap-1.5 text-[11px]">
                    {topNetworks.map((n) => (
                      <li key={n.key} className="flex items-center justify-between gap-2">
                        <span className="truncate">{n.label}</span>
                        <span className="tabular-nums shrink-0" style={{ color: "var(--text-secondary)" }}>
                          {formatBytes(n.bytes_down + n.bytes_up)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="p-3 overflow-y-auto">
                <h3 className="text-[11px] font-semibold mb-2" style={{ color: "var(--text-secondary)" }}>
                  Top Apps ({usageDays}d)
                </h3>
                {histUsage?.series.length ? (
                  <ul className="flex flex-col gap-1.5 text-[11px]">
                    {[...histUsage.series]
                      .map((s) => ({
                        key: s.exe_path,
                        name: s.name,
                        bytes: s.points.reduce((acc, p) => acc + p.bytes_down + p.bytes_up, 0),
                      }))
                      .sort((a, b) => b.bytes - a.bytes)
                      .slice(0, 10)
                      .map((a) => (
                        <li key={a.key} className="flex items-center justify-between gap-2">
                          <span className="flex items-center gap-1.5 min-w-0">
                            <AppIcon exePath={a.key} name={a.name} size={14} />
                            <span className="truncate">{a.name}</span>
                          </span>
                          <span className="tabular-nums shrink-0" style={{ color: "var(--text-secondary)" }}>
                            {formatBytes(a.bytes)}
                          </span>
                        </li>
                      ))}
                  </ul>
                ) : (
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>No usage rollup yet.</p>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Bottom Compact Transport & Gauge Strip (GlassWire footer style) */}
      <footer
        className="h-[62px] px-5 border-t flex items-center justify-between gap-6 shrink-0"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-strip-bg)" }}
      >
        {/* Left cluster: Down total + Arc Total + Up total */}
        <div className="flex items-center gap-5">
          <div className="flex items-center gap-2">
            <div className="text-right tabular-nums leading-tight">
              <div className="text-[12px] font-semibold">{formatBytes(stacked.totalDown)}</div>
              <div className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
                {formatRate(latestTick?.total_down_bps ?? 0)}
              </div>
            </div>
            <span className="text-[12px] font-bold" style={{ color: "var(--accent-text)" }}>↓</span>
          </div>

          {/* Center Arc Gauge */}
          <div className="relative flex flex-col items-center justify-end w-[84px] h-[42px]">
            <svg viewBox="0 0 84 44" className="w-[84px] h-[42px]" aria-hidden="true">
              <path
                d="M 8 40 A 34 34 0 0 1 76 40"
                fill="none"
                stroke="var(--glass-border)"
                strokeWidth="5"
                strokeLinecap="round"
              />
              <path
                d="M 8 40 A 34 34 0 0 1 76 40"
                fill="none"
                stroke="var(--accent)"
                strokeWidth="5"
                strokeLinecap="round"
                strokeDasharray="107"
                strokeDashoffset={totalRangeBytes > 0 ? 18 : 95}
              />
            </svg>
            <div className="absolute bottom-0 text-center leading-none">
              <div className="text-[12px] font-bold tabular-nums">
                {formatBytes(totalRangeBytes)}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-[12px] font-bold" style={{ color: "#C0835C" }}>↑</span>
            <div className="tabular-nums leading-tight">
              <div className="text-[12px] font-semibold">{formatBytes(stacked.totalUp)}</div>
              <div className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
                {formatRate(latestTick?.total_up_bps ?? 0)}
              </div>
            </div>
          </div>
        </div>

        {/* Right cluster: Down vs Up balance bar + active app summary */}
        <div
          className="flex-1 max-w-[380px] pl-5 border-l flex flex-col gap-1.5 text-[11px]"
          style={{ borderColor: "var(--glass-border)" }}
        >
          <div className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-2">
              <span style={{ color: "var(--text-secondary)" }}>DOWN</span>
              <span className="font-semibold tabular-nums">{downRatioPct}%</span>
              <span style={{ color: "var(--text-secondary)" }}>· UP</span>
              <span className="font-semibold tabular-nums">{100 - downRatioPct}%</span>
            </span>
            <span className="tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {activeAppsCount} active · {apps.length} today
            </span>
          </div>
          <div className="w-full h-1.5 rounded-full overflow-hidden flex" style={{ backgroundColor: "var(--glass-subtle-bg)" }}>
            <div className="h-full" style={{ width: `${downRatioPct}%`, backgroundColor: "var(--accent)" }} />
            <div className="h-full" style={{ width: `${100 - downRatioPct}%`, backgroundColor: "#C0835C" }} />
          </div>
        </div>
      </footer>
    </div>
  );
}
