// SPDX-License-Identifier: GPL-3.0-or-later

import { dismissFilter, RANGES, readRange, saveRange } from "../utils/trafficControls";
import { sampleApps, sampleUsage } from "../sampleTraffic";
import { reportOpening } from "../utils/openingTiming";
import { invoke } from "@tauri-apps/api/core";
import * as echarts from "../charts";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AlertRow, AppSummary, DataPlanStatus, GroupRow, LiveTick, UsageResponse } from "../types";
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
import { ask } from "../utils/ask";
import { useLan } from "../utils/devices";
import { usageTable } from "../utils/exportTables";
import { hostGroupLabel, ownerName } from "../utils/hostLabel";
import { portLabel } from "../utils/portLabel";
import { useHostOwners } from "../utils/useHostOwners";
import { useRowsThatFit } from "../utils/useRowsThatFit";
import { AppIcon } from "./AppIcon";
import { LabelLine } from "./ConnectionDetails";
import { CountryFlag, countryDisplayName } from "./CountryFlag";
import { ExportButton } from "./ExportButton";

type SubMode = "graph" | "breakdown" | "map" | "usage";
type UsageDays = 7 | 30 | 90;

const MAP_NAME_ALIASES: Record<string, string> = {
  US: "United States of America",
  GB: "United Kingdom",
  RU: "Russia",
  KR: "South Korea",
  KP: "North Korea",
  VN: "Vietnam",
  TW: "Taiwan",
  CZ: "Czechia",
  CD: "Dem. Rep. Congo",
  CG: "Congo",
  CF: "Central African Rep.",
  SS: "S. Sudan",
  DO: "Dominican Rep.",
  BA: "Bosnia and Herz.",
  IR: "Iran",
  SY: "Syria",
  LA: "Laos",
  BO: "Bolivia",
  VE: "Venezuela",
  TZ: "Tanzania",
  MD: "Moldova",
  CI: "Côte d'Ivoire",
};

function cleanAntimeridianRing(ring: number[][]): number[][][] {
  let hasJump = false;
  for (let i = 1; i < ring.length; i += 1) {
    if (Math.abs(ring[i][0] - ring[i - 1][0]) > 180) {
      hasJump = true;
      break;
    }
  }
  if (!hasJump) return [ring];
  const east = ring.filter((p) => p[0] >= 0);
  const west = ring.filter((p) => p[0] < 0);
  const out: number[][][] = [];
  if (east.length >= 3) out.push([...east, east[0]]);
  if (west.length >= 3) out.push([...west, west[0]]);
  return out;
}

let worldMapRegistered = false;
async function ensureWorldMapRegistered() {
  await import("../chartsMap");
  const [{ feature }, { default: worldAtlas }] = await Promise.all([import("topojson-client"), import("world-atlas/countries-110m.json")]);
  if (worldMapRegistered) return;
  const topo = worldAtlas as unknown as Parameters<typeof feature>[0] & {
    objects: { countries: Parameters<typeof feature>[1] };
  };
  const raw = feature(topo, topo.objects.countries) as unknown as {
    type: string;
    features: Array<{
      type: string;
      id?: string;
      properties?: { name?: string };
      geometry: {
        type: string;
        coordinates: number[][][] | number[][][][];
      };
    }>;
  };
  const cleanedFeatures = raw.features
    .filter((f) => f.properties?.name !== "Antarctica")
    .map((f) => {
      if (f.geometry.type === "Polygon") {
        const coords = (f.geometry.coordinates as number[][][])
          .flatMap(cleanAntimeridianRing)
          .map((r) => [r]);
        return { ...f, geometry: { type: "MultiPolygon", coordinates: coords } };
      }
      if (f.geometry.type === "MultiPolygon") {
        const coords = (f.geometry.coordinates as number[][][][]).flatMap((poly) =>
          poly.flatMap(cleanAntimeridianRing).map((r) => [r]),
        );
        return { ...f, geometry: { type: "MultiPolygon", coordinates: coords } };
      }
      return f;
    });
  echarts.registerMap(
    "world",
    { ...raw, features: cleanedFeatures } as Parameters<typeof echarts.registerMap>[1],
  );
  worldMapRegistered = true;
}

function toMapCountryName(code: string | null | undefined): string | null {
  const clean = code?.trim().toUpperCase();
  if (!clean || clean === "UNKNOWN") return null;
  return MAP_NAME_ALIASES[clean] ?? countryDisplayName(clean);
}

function mixHex(hexA: string, hexB: string, weightB: number): string {
  const parse = (hex: string): [number, number, number] | null => {
    const clean = hex.trim().replace("#", "");
    if (clean.length !== 6) return null;
    const n = Number.parseInt(clean, 16);
    if (Number.isNaN(n)) return null;
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  };
  const a = parse(hexA);
  const b = parse(hexB);
  if (!a || !b) return hexB;
  const w = Math.max(0, Math.min(1, weightB));
  const r = Math.round(a[0] * (1 - w) + b[0] * w);
  const g = Math.round(a[1] * (1 - w) + b[1] * w);
  const bl = Math.round(a[2] * (1 - w) + b[2] * w);
  return `#${((1 << 24) | (r << 16) | (g << 8) | bl).toString(16).slice(1)}`;
}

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
  subtitle,
  items,
  emptyText,
}: {
  title: string;
  subtitle?: string;
  items: Array<{
    key: string;
    label: string;
    /** Small second text. */
    detail?: string | null;
    title?: string;
    bytes: number;
    color?: string;
    icon?: React.ReactNode;
    onClick?: () => void;
  }>;
  emptyText: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const maxBytes = Math.max(1, items[0]?.bytes ?? 1);
  const [listEl, limit] = useRowsThatFit(27.5, 37, 12);
  const visible = expanded ? items : items.slice(0, limit);
  const remaining = items.length - limit;

  return (
    <div className="flex flex-col min-w-0 h-full overflow-hidden">
      <div className="shrink-0 px-4 pt-2.5 pb-1.5 flex items-baseline justify-between gap-2">
        <h3
          className="text-[11px] font-medium"
          style={{ color: "var(--text-secondary)" }}
        >
          {title}
        </h3>
        {subtitle && (
          <span
            className="text-[9px] truncate"
            style={{ color: "var(--text-secondary)", opacity: 0.75 }}
            title="Connections are stored as daily totals; values reflect today's total for hosts active in this window."
          >
            {subtitle}
          </span>
        )}
      </div>
      <div ref={listEl} className="flex-1 min-h-0 overflow-y-auto px-3 pb-2.5">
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
                  <div className="flex items-center justify-between gap-1.5 text-[11px]" title={item.title}>
                    <span className="flex items-center gap-1.5 min-w-0">
                      {item.icon}
                      <LabelLine text={item.label} second={item.detail} />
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
                      className="w-full text-left px-1 py-0.5 rounded row-hover cursor-pointer"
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
    </div>
  );
}

export function TrafficView({
  apps: realApps,
  preview,
  latestTick,
  alerts,
  paused,
  connected,
  themeKey,
  dataPlanVersion = 0,
  onOpenDataPlanSettings,
  onSelectApp,
  onSelectAlert,
}: {
  apps: AppSummary[];
  preview: boolean;
  latestTick: LiveTick | null;
  alerts: AlertRow[];
  paused: boolean;
  connected: boolean;
  themeKey: string;
  dataPlanVersion?: number;
  onOpenDataPlanSettings?: () => void;
  onSelectApp: (app: AppSummary) => void;
  onSelectAlert: (alertId: number) => void;
}) {
  const [subMode, setSubMode] = useState<SubMode>("graph");
  const [range, setRange] = useState<TimeRangeKey>(readRange);
  const [direction, setDirection] = useState<"down" | "up">("down");
  const [filterAppId, setFilterAppId] = useState<number | "all">("all");
  const [filterOpen, setFilterOpen] = useState(false);
  const filterRoot = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (filterOpen && filterRoot.current) {
      return dismissFilter(filterRoot.current, () => setFilterOpen(false));
    }
  }, [filterOpen]);

  const apps = import.meta.env.DEV && preview ? sampleApps : realApps;
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [windowBounds, setWindowBounds] = useState<{ from: number; to: number }>(() => {
    const to = Math.floor(Date.now() / 1000);
    return { from: to - rangeToSeconds(range), to };
  });
  const [loading, setLoading] = useState(false);

  // Breakdown / Map groups
  const [hostGroups, setHostGroups] = useState<GroupRow[]>([]);
  const owners = useHostOwners(hostGroups, apps, filterAppId);
  const lan = useLan(subMode === "breakdown");
  const [portGroups, setPortGroups] = useState<GroupRow[]>([]);
  const [countryGroups, setCountryGroups] = useState<GroupRow[]>([]);

  // Usage history (7/30/90d)
  const [usageDays, setUsageDays] = useState<UsageDays>(30);
  const [histUsage, setHistUsage] = useState<UsageResponse | null>(null);
  const [topCountries, setTopCountries] = useState<GroupRow[]>([]);
  const [topNetworks, setTopNetworks] = useState<GroupRow[]>([]);
  const [dataPlan, setDataPlan] = useState<DataPlanStatus | null>(null);

  const chartEl = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const chartConfiguredRef = useRef(false);
  const onSelectAlertRef = useRef(onSelectAlert);
  onSelectAlertRef.current = onSelectAlert;

  const mapChartEl = useRef<HTMLDivElement | null>(null);
  const mapChartRef = useRef<echarts.ECharts | null>(null);

  const usageChartEl = useRef<HTMLDivElement | null>(null);
  const [usageListsEl, usageRows] = useRowsThatFit(22.5, 48, 10);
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
      const resp = import.meta.env.DEV && preview ? sampleUsage(from, to, resolution, appId) : await invoke<UsageResponse>("get_usage", {
        from,
        to,
        resolution,
        appId: appParam,
      });
      setUsage(resp);
      reportOpening("traffic_data_ready");

      if (subMode === "breakdown" || subMode === "map") {
        const [hosts, ports, countries] = await Promise.all([
          subMode === "breakdown"
            ? ask<GroupRow[]>("get_groups", { by: "host", from, to, appId: appParam }).catch(() => [])
            : Promise.resolve([] as GroupRow[]),
          subMode === "breakdown"
            ? ask<GroupRow[]>("get_groups", { by: "port", from, to, appId: appParam }).catch(() => [])
            : Promise.resolve([] as GroupRow[]),
          ask<GroupRow[]>("get_groups", { by: "country", from, to, appId: appParam }).catch(() => []),
        ]);
        if (subMode === "breakdown") {
          setHostGroups(hosts);
          setPortGroups(ports);
        }
        setCountryGroups(countries);
      }
    } catch {
      reportOpening("traffic_data_error");
      // handled cleanly via UI state
    } finally {
      setLoading(false);
    }
  }, [subMode, preview]);

  useEffect(() => {
    if (paused || (!connected && !preview)) return;
    loadUsage(range, filterAppId);
    const interval = setInterval(() => {
      if (!paused) loadUsage(range, filterAppId);
    }, 10000);
    return () => clearInterval(interval);
  }, [loadUsage, range, filterAppId, connected, paused, preview]);

  useEffect(() => {
    if (!connected) return;
    let cancelled = false;
    const fetchPlan = () => {
      invoke<DataPlanStatus>("get_data_plan")
        .then((dp) => {
          if (!cancelled) setDataPlan(dp);
        })
        .catch(() => {});
    };
    fetchPlan();
    const interval = setInterval(fetchPlan, 10000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [connected, dataPlanVersion]);

  useEffect(() => {
    if (subMode !== "usage" || (!connected && !preview)) return;
    const to = Math.floor(Date.now() / 1000);
    const from = to - usageDays * 86400;
    const appParam = filterAppId === "all" ? null : filterAppId;
    Promise.all([
      import.meta.env.DEV && preview ? sampleUsage(from, to, "1d", filterAppId)
        : invoke<UsageResponse>("get_usage", { from, to, resolution: "1d", appId: appParam }).catch(() => null),
      ask<GroupRow[]>("get_groups", { by: "country", from, to, appId: appParam }).catch(() => []),
      ask<GroupRow[]>("get_groups", { by: "asn", from, to, appId: appParam }).catch(() => []),
    ]).then(async ([u, c, n]) => {
      // If 1d rollups haven't populated yet on first day, fall back to last 24h 1h resolution
      const hasDailyPoints = Boolean(u?.series?.some((s) => s.points.length > 0));
      if (!hasDailyPoints) {
        const fallback = await invoke<UsageResponse>("get_usage", {
          from: to - 86400,
          to,
          resolution: "1h",
          appId: appParam,
        }).catch(() => null);
        setHistUsage(fallback ?? u);
      } else {
        setHistUsage(u);
      }
      setTopCountries((c ?? []).slice(0, 50));
      setTopNetworks((n ?? []).slice(0, 50));
    });
  }, [subMode, usageDays, filterAppId, connected, preview]);

  const bucketSeconds = useMemo(
    () => resolutionToSeconds(usage?.resolution),
    [usage?.resolution],
  );

  const stacked = useMemo(
    () => buildTop5PlusOther(usage?.series ?? [], direction, bucketSeconds),
    [usage, direction, bucketSeconds],
  );

  // Initialize Graph ECharts instance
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

  // Cluster nearby alert markers so pins never pile up on top of each other
  const windowAlertMarkers = useMemo(() => {
    const inWindow = alerts
      .filter((a) => a.created_at >= windowBounds.from && a.created_at <= windowBounds.to)
      .sort((a, b) => a.created_at - b.created_at);

    if (inWindow.length === 0) return [];
    const clusterGap = Math.max(45, Math.round((windowBounds.to - windowBounds.from) * 0.03));

    const clusters: Array<{ items: AlertRow[]; centerTs: number }> = [];
    for (const a of inWindow) {
      const last = clusters[clusters.length - 1];
      if (last && a.created_at - last.items[0].created_at <= clusterGap) {
        last.items.push(a);
        last.centerTs = Math.round(
          last.items.reduce((s, x) => s + x.created_at, 0) / last.items.length,
        );
      } else {
        clusters.push({ items: [a], centerTs: a.created_at });
      }
    }

    return clusters.slice(-16).map((c) => {
      const latest = c.items[c.items.length - 1];
      const hasHigh = c.items.some((x) => x.severity === "high");
      const hasWarn = c.items.some((x) => x.severity === "warning");
      const summaryName =
        c.items.length === 1
          ? latest.title
          : `${c.items.length} alerts (${latest.title})`;
      const label =
        c.items.length > 1
          ? String(c.items.length)
          : latest.kind === "first-app"
            ? "New"
            : latest.kind === "spike"
              ? "!"
              : "•";

      return {
        name: summaryName,
        alertId: latest.id,
        coord: [c.centerTs * 1000, 0] as [number, number],
        value: label,
        itemStyle: {
          color: hasHigh ? "#d67373" : hasWarn ? "#d4a359" : "#5fa37a",
        },
      };
    });
  }, [alerts, windowBounds]);

  // Populate graph data
  useEffect(() => {
    const chart = chartRef.current;
    if (subMode !== "graph" || !chart || chart.isDisposed()) return;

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
      lineStyle: { width: 1.8, color: band.color },
      itemStyle: { color: band.color },
      areaStyle: { opacity: 0.64, color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: band.color }, { offset: 1, color: band.color + "40" }]) },
      emphasis: { focus: "series" },
      data: band.points,
      ...(idx === 0 && windowAlertMarkers.length > 0
        ? {
            markPoint: {
              symbol: "circle",
              symbolSize: 18,
              symbolOffset: [0, -10],
              label: { fontSize: 9, fontWeight: 700, color: "#fff" },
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
        grid: { left: 8, right: 10, top: 8, bottom: 24, containLabel: true },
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
            height: 12,
            bottom: 2,
            borderColor: gridColor,
            fillerColor: `${accent}2b`,
            handleStyle: { color: accent },
            textStyle: { color: axisColor, fontSize: 11 },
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

  const [mapReady, setMapReady] = useState(false);

  // World Map setup & data
  useEffect(() => {
    if (subMode !== "map" || !mapChartEl.current) return;
    if (!mapReady) {
      let cancelled = false;
      void ensureWorldMapRegistered().then(() => { if (!cancelled) setMapReady(true); }).catch(console.error);
      return () => { cancelled = true; };
    }
    const chart = echarts.init(mapChartEl.current);
    mapChartRef.current = chart;
    const ro = new ResizeObserver(() => {
      if (!chart.isDisposed()) chart.resize();
    });
    ro.observe(mapChartEl.current);
    return () => {
      ro.disconnect();
      chart.dispose();
      mapChartRef.current = null;
    };
  }, [subMode, mapReady]);

  useEffect(() => {
    const chart = mapChartRef.current;
    if (subMode !== "map" || !chart || chart.isDisposed()) return;

    const styles = getComputedStyle(document.documentElement);
    const accent = styles.getPropertyValue("--accent").trim() || "#5fa37a";
    const isLight = themeKey.startsWith("light");
    const landBase = isLight ? mixHex("#d7e2dc", accent, 0.24) : mixHex("#161d19", accent, 0.14);
    const landBorder = isLight ? mixHex("#b4c6bc", accent, 0.34) : "rgba(255,255,255,0.12)";
    const rangeLow = isLight ? mixHex("#c4dcd0", accent, 0.45) : mixHex("#161d19", accent, 0.38);
    const textPrimary = styles.getPropertyValue("--text-primary").trim() || "#e2e6ea";

    const mapData = countryGroups
      .map((g) => {
        const name = toMapCountryName(g.country_code ?? g.key);
        if (!name) return null;
        return {
          name,
          value: g.bytes_down + g.bytes_up,
          down: g.bytes_down,
          up: g.bytes_up,
          conns: g.connection_count,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    const maxVal = Math.max(1024, ...mapData.map((d) => d.value));

    chart.setOption(
      {
        animation: false,
        tooltip: {
          trigger: "item",
          textStyle: { fontSize: 11 },
          formatter: (params: unknown) => {
            const p = params as {
              name: string;
              data?: { value?: number; down?: number; up?: number; conns?: number };
            };
            if (!p.data || typeof p.data.value !== "number") {
              return `${p.name}: No traffic`;
            }
            return `<strong>${p.name}</strong><br/>Total: ${formatBytes(p.data.value)}<br/>↓ ${formatBytes(p.data.down ?? 0)} · ↑ ${formatBytes(p.data.up ?? 0)}<br/>Connections: ${p.data.conns ?? 0}`;
          },
        },
        visualMap: {
          min: 0,
          max: maxVal,
          show: false,
          inRange: {
            color: [rangeLow, accent],
          },
        },
        series: [
          {
            name: "Traffic by country",
            type: "map",
            map: "world",
            roam: true,
            zoom: 1.15,
            itemStyle: {
              areaColor: landBase,
              borderColor: landBorder,
              borderWidth: 0.8,
            },
            emphasis: {
              label: { show: false },
              itemStyle: { areaColor: accent, borderColor: textPrimary },
            },
            data: mapData,
          },
        ],
      },
      true,
    );
  }, [subMode, countryGroups, themeKey, mapReady]);

  // Usage bar chart setup
  useEffect(() => {
    if (subMode !== "usage" || !usageChartEl.current) return;
    const chart = echarts.init(usageChartEl.current);
    usageChartRef.current = chart;
    const ro = new ResizeObserver(() => {
      if (!chart.isDisposed()) chart.resize();
    });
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
    if (subMode !== "usage" || !chart || chart.isDisposed()) return;
    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#84928c";
    const gridColor = styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.06)";
    const accent = styles.getPropertyValue("--accent").trim() || "#5fa37a";
    const resRange: TimeRangeKey = histUsage?.resolution === "1h" ? "24h" : "7d";

    chart.setOption({
      animation: false,
      tooltip: { trigger: "axis", textStyle: { fontSize: 11 }, valueFormatter: (v: unknown) => formatBytes(Number(v ?? 0)) },
      grid: { left: 50, right: 12, top: 14, bottom: 24 },
      xAxis: {
        type: "category",
        data: dailyTotals.map((d) => formatTimestamp(d.ts, resRange)),
        axisLabel: { color: axisColor, fontSize: 11 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: axisColor, fontSize: 11, formatter: (v: number) => formatBytes(v) },
        splitLine: { lineStyle: { color: gridColor } },
      },
      series: [
        { name: "Download", type: "bar", stack: "day", itemStyle: { color: "#2F80ED" }, data: dailyTotals.map((d) => d.down) },
        { name: "Upload", type: "bar", stack: "day", itemStyle: { color: accent }, data: dailyTotals.map((d) => d.up) },
      ],
    });
  }, [subMode, dailyTotals, histUsage?.resolution, themeKey]);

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
          onClick: !preview && appObj ? () => onSelectApp(appObj) : undefined,
        };
      })
      .filter((a) => a.bytes > 0)
      .sort((a, b) => b.bytes - a.bytes);
  }, [usage, apps, onSelectApp, preview]);

  const usageTopApps = useMemo(() => {
    const fromHist = (histUsage?.series ?? [])
      .map((s) => ({
        key: s.exe_path,
        name: s.name,
        bytes: s.points.reduce((acc, p) => acc + p.bytes_down + p.bytes_up, 0),
      }))
      .filter((a) => a.bytes > 0);
    if (fromHist.length > 0) {
      return fromHist.sort((a, b) => b.bytes - a.bytes).slice(0, 50);
    }
    return apps
      .map((a) => ({
        key: a.exe_path,
        name: a.name,
        bytes: a.today_bytes_down + a.today_bytes_up,
      }))
      .filter((a) => a.bytes > 0)
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, 50);
  }, [histUsage, apps]);

  const activeAppsCount = useMemo(
    () => apps.filter((a) => a.down_bps + a.up_bps > 0).length,
    [apps],
  );

  const history = subMode === "usage";
  const totals = history ? dailyTotals.reduce((sum, day) => ({
    totalDown: sum.totalDown + day.down,
    totalUp: sum.totalUp + day.up,
  }), { totalDown: 0, totalUp: 0 }) : stacked;
  const totalRangeBytes = totals.totalDown + totals.totalUp;
  const downRatioPct =
    totalRangeBytes > 0 ? Math.round((totals.totalDown / totalRangeBytes) * 100) : 0;

  return (
    <div className="traffic flex-1 flex flex-col min-h-0 overflow-auto">
      <div className="readings">
        {(["down", "up"] as const).map(dir => {
          const down = dir === "down";
          const speed = preview ? apps.reduce((sum, app) => sum + (down ? app.down_bps : app.up_bps), 0)
            : down ? latestTick?.total_down_bps : latestTick?.total_up_bps;
          return <div className="rate" key={dir}>
            <span aria-hidden="true">{down ? "↓" : "↑"}</span>
            <div><small>{down ? "Download" : "Upload"}</small>
              <strong>{(connected || preview) && speed != null ? formatRate(speed) : "—"}</strong>
            </div>
          </div>;
        })}
        <div><small>Active apps</small><strong>{connected || preview ? activeAppsCount : "—"}</strong></div>
        <div><small>Total traffic · {history ? (histUsage?.resolution === "1h" ? "24h" : usageDays + "d") : range}</small><strong>{(history ? histUsage : usage) ? formatBytes(totalRangeBytes) : "—"}</strong></div>
      </div>
      <div
        className="view-tools h-10 px-4 border-b grid grid-cols-3 items-center gap-3 shrink-0 relative"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}
      >
        {/* Left: Filter + Direction toggle */}
        <div className="flex items-center gap-2 justify-self-start">
          <div className="relative" ref={filterRoot}>
            <button
              type="button"
              aria-expanded={filterOpen}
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

        {/* Center: 4-mode icon switcher (Graph | Breakdown | Global Map | Usage) */}
        <div
          className="justify-self-center inline-flex items-center rounded-full p-0.5 glass-subtle"
          role="tablist"
          aria-label="Traffic view mode"
        >
          <button
            type="button"
            role="tab"
            aria-selected={subMode === "graph"}
            title="Live Graph"
            onClick={() => setSubMode("graph")}
            className="px-2.5 py-1 rounded-full cursor-pointer transition-colors"
            style={
              subMode === "graph"
                ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                : { color: "var(--text-secondary)" }
            }
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <polyline points="2 16 7 9 11 13 16 5 22 16" strokeLinejoin="round" />
            </svg><span>Graph</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subMode === "breakdown"}
            title="Apps / Hosts / Traffic / Countries"
            onClick={() => setSubMode("breakdown")}
            className="px-2.5 py-1 rounded-full cursor-pointer transition-colors"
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
            </svg><span>Breakdown</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subMode === "map"}
            title="Global Traffic Map"
            onClick={() => setSubMode("map")}
            className="px-2.5 py-1 rounded-full cursor-pointer transition-colors"
            style={
              subMode === "map"
                ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                : { color: "var(--text-secondary)" }
            }
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
              <circle cx="12" cy="12" r="9" />
              <ellipse cx="12" cy="12" rx="4" ry="9" />
              <line x1="3" y1="12" x2="21" y2="12" />
            </svg><span>Map</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subMode === "usage"}
            title="Usage History & Top Networks"
            onClick={() => setSubMode("usage")}
            className="px-2.5 py-1 rounded-full cursor-pointer transition-colors"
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
            </svg><span>Usage</span>
          </button>
        </div>

        {/* Right: Time window selector */}
        <div className="flex items-center gap-2 justify-self-end">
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
              onChange={(e) => {
                const next = e.target.value as TimeRangeKey;
                setRange(next);
                saveRange(next);
              }}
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
          <ExportButton
            kind="usage"
            table={() => usageTable((subMode === "usage" ? histUsage : usage)!)}
            disabled={!(subMode === "usage" ? histUsage : usage)?.series.some(s => s.points.length > 0)}
          />
        </div>
      </div>

      {/* Main Canvas */}
      <div className="traffic-canvas flex-1 min-h-40 flex flex-col overflow-hidden relative">
        {subMode === "graph" && (
          <div className="flex-1 min-h-0 px-1 pt-0.5" style={{ backgroundColor: "var(--chart-surface)" }}>
            {!totalRangeBytes && !loading && (
              <div className="empty-graph">
                <strong>{connected || preview ? "No traffic in this window" : "Waiting for the Windows service"}</strong>
                <span>{connected || preview ? "Try a longer time range or another application." : "Live speeds and app activity will appear here when connected."}</span>
              </div>
            )}
            <div ref={chartEl} className="w-full h-full" />
          </div>
        )}

        {subMode === "breakdown" && (
          <div
            className="flex-1 min-h-0 grid grid-cols-[4.4fr_5.1fr_5.1fr_4.4fr] xl:grid-cols-4 divide-x divide-[var(--glass-border)] overflow-hidden"
            style={{ borderColor: "var(--glass-border)" }}
          >
            <BreakdownColumn
              title="Apps"
              items={breakdownApps}
              emptyText="No app traffic in this window."
            />
            <BreakdownColumn
              title="Hosts"
              subtitle={range === "5m" || range === "1h" ? "Today (active)" : undefined}
              items={hostGroups.map((g) => {
                const host = hostGroupLabel(g.key, owners.get(g.key), lan);
                return {
                  key: g.key,
                  label: host.text,
                  detail: host.address,
                  title: `${g.label}\n${host.note}`,
                  bytes: g.bytes_down + g.bytes_up,
                  color: "var(--accent)",
                  icon: <CountryFlag code={g.country_code} showCode={false} />,
                };
              })}
              emptyText="No hosts recorded."
            />
            <BreakdownColumn
              title="Traffic Type"
              subtitle={range === "5m" || range === "1h" ? "Today (active)" : undefined}
              items={portGroups.map((g) => {
                const port = portLabel(Number(g.key), null, g.label.match(/\((.+)\)/)?.[1]);
                return {
                  key: g.key,
                  label: port.text,
                  detail: port.port,
                  title: port.note,
                  bytes: g.bytes_down + g.bytes_up,
                  color: "#F97316",
                };
              })}
              emptyText="No ports recorded."
            />
            <BreakdownColumn
              title="Countries"
              subtitle={range === "5m" || range === "1h" ? "Today (active)" : undefined}
              items={countryGroups.map((g) => ({
                key: g.key,
                label: countryDisplayName(g.country_code ?? g.key),
                bytes: g.bytes_down + g.bytes_up,
                color: "#2F80ED",
                icon: <CountryFlag code={g.country_code ?? g.key} showCode={false} />,
              }))}
              emptyText="No country data."
            />
          </div>
        )}

        {subMode === "map" && (
          <div className="flex-1 min-h-0 relative" style={{ backgroundColor: "var(--chart-surface)" }}>
            <div ref={mapChartEl} className="w-full h-full" />
            {countryGroups.length > 0 && (
              <div className="absolute left-3 bottom-3 glass-card rounded-md px-3 py-2 text-[11px] flex flex-col gap-1 min-w-[190px] max-w-[230px] max-h-[calc(100%-1.5rem)] overflow-y-auto">
                <span className="text-[10px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                  {range === "5m" || range === "1h"
                    ? `Top Regions (Today · active in ${RANGES.find((r) => r.key === range)?.label})`
                    : `Top Regions (${RANGES.find((r) => r.key === range)?.label})`}
                </span>
                {countryGroups.slice(0, 10).map((g) => (
                  <div key={g.key} className="top-region flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 min-w-0">
                      <CountryFlag code={g.country_code ?? g.key} showCode={false} />
                      <span className="truncate">{countryDisplayName(g.country_code ?? g.key)}</span>
                    </span>
                    <span className="tabular-nums shrink-0" style={{ color: "var(--text-secondary)" }}>
                      {formatBytes(g.bytes_down + g.bytes_up)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {subMode === "usage" && (
          <div className="flex-1 min-h-0 flex flex-col overflow-y-auto">
            <div
              className="h-[max(200px,31vh)] px-3 py-2 border-b shrink-0"
              style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--chart-surface)" }}
            >
              <div ref={usageChartEl} className="w-full h-full" />
            </div>
            <div
              ref={usageListsEl}
              className="flex-1 min-h-40 grid grid-cols-3 divide-x divide-[var(--glass-border)]"
              style={{ borderColor: "var(--glass-border)" }}
            >
              <div className="p-3 overflow-y-auto">
                <h3 className="text-[11px] font-semibold mb-2" style={{ color: "var(--text-secondary)" }}>
                  Top Countries ({usageDays}d)
                </h3>
                {topCountries.length === 0 ? (
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>No country data yet.</p>
                ) : (
                  <ul className="flex flex-col gap-1.5 text-[11px]">
                    {topCountries.slice(0, usageRows).map((c) => (
                      <li key={c.key} className="flex items-center justify-between gap-2">
                        <span className="flex items-center gap-1.5 min-w-0">
                          <CountryFlag code={c.country_code ?? c.key} showCode={false} />
                          <span className="truncate">{countryDisplayName(c.country_code ?? c.key)}</span>
                        </span>
                        <span className="tabular-nums shrink-0" style={{ color: "var(--text-secondary)" }}>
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
                    {topNetworks.slice(0, usageRows).map((n) => (
                      <li key={n.key} title={n.label} className="flex items-center justify-between gap-2">
                        <span className="truncate">{ownerName(n.label) ?? "Local network or unknown owner"}</span>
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
                {usageTopApps.length > 0 ? (
                  <ul className="flex flex-col gap-1.5 text-[11px]">
                    {usageTopApps.slice(0, usageRows).map((a) => (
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

      <footer className="traffic-key">
        <div className="legend">
          {subMode === "graph" && stacked.bands.map(band => (
            <span key={band.exePath} title={band.name} style={{ flexShrink: Math.max(0, band.name.length - 9) }}><i style={{background: band.color}} />{band.name}</span>
          ))}
          {subMode !== "graph" && connected && <span>{apps.length} apps today</span>}
        </div>
        {totalRangeBytes > 0 && <div className="distribution">
          <span>↓ {formatBytes(totals.totalDown)} · {downRatioPct}%</span>
          <span>↑ {formatBytes(totals.totalUp)} · {100 - downRatioPct}%</span>
          <div><div style={{width: downRatioPct + "%"}} /></div>
        </div>}
        <div>
          {dataPlan?.config.enabled && (
            <button
              type="button"
              onClick={onOpenDataPlanSettings}
              title="Click to configure Data Plan"
              className="w-full flex items-center justify-between gap-2 text-[10px] hover:opacity-90 cursor-pointer"
            >
              <span className="plan-used truncate" style={{ color: "var(--text-secondary)" }}>
                Plan: {formatBytes(dataPlan.used_bytes)} / {formatBytes(dataPlan.config.limit_bytes)}
              </span>
              <span
                className="tabular-nums font-semibold shrink-0"
                style={{
                  color:
                    dataPlan.used_pct >= 100
                      ? "var(--status-err)"
                      : dataPlan.used_pct >= dataPlan.config.warn_pct_1
                        ? "var(--status-warn)"
                        : "var(--accent-text)",
                }}
              >
                {dataPlan.overage_bytes > 0
                  ? `Over ${formatBytes(dataPlan.overage_bytes)}`
                  : `${formatBytes(dataPlan.remaining_bytes)} left`}
              </span>
            </button>
          )}
        </div>
      </footer>
    </div>
  );
}
