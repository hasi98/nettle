// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import * as echarts from "echarts";
import type { GroupRow, UsageResponse } from "../types";
import { appColor, formatBytes, formatTimestamp } from "../utils/format";
import { AppIcon } from "./AppIcon";
import { CountryFlag } from "./CountryFlag";

type PeriodDays = 7 | 30 | 90;

export function UsageView({ themeKey }: { themeKey: string }) {
  const [days, setDays] = useState<PeriodDays>(30);
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [topCountries, setTopCountries] = useState<GroupRow[]>([]);
  const [topNetworks, setTopNetworks] = useState<GroupRow[]>([]);
  const [loading, setLoading] = useState(false);

  const chartEl = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const to = Math.floor(Date.now() / 1000);
    const from = to - days * 86400;
    setLoading(true);
    Promise.all([
      invoke<UsageResponse>("get_usage", {
        from,
        to,
        resolution: "1d",
        appId: null,
      }).catch(() => null),
      invoke<GroupRow[]>("get_groups", {
        by: "country",
        from,
        to,
        appId: null,
      }).catch(() => []),
      invoke<GroupRow[]>("get_groups", {
        by: "asn",
        from,
        to,
        appId: null,
      }).catch(() => []),
    ])
      .then(([resp, countries, networks]) => {
        setUsage(resp);
        setTopCountries((countries ?? []).slice(0, 8));
        setTopNetworks((networks ?? []).slice(0, 8));
      })
      .finally(() => setLoading(false));
  }, [days]);

  useEffect(() => {
    if (!chartEl.current) return;
    chartRef.current = echarts.init(chartEl.current);
    const onResize = () => chartRef.current?.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      chartRef.current?.dispose();
      chartRef.current = null;
    };
  }, []);

  const dailyTotals = useMemo(() => {
    const byDay = new Map<number, { down: number; up: number }>();
    for (const s of usage?.series ?? []) {
      for (const pt of s.points) {
        const cur = byDay.get(pt.ts) ?? { down: 0, up: 0 };
        cur.down += pt.bytes_down;
        cur.up += pt.bytes_up;
        byDay.set(pt.ts, cur);
      }
    }
    const sortedTs = Array.from(byDay.keys()).sort((a, b) => a - b);
    return sortedTs.map((ts) => ({
      ts,
      down: byDay.get(ts)?.down ?? 0,
      up: byDay.get(ts)?.up ?? 0,
    }));
  }, [usage]);

  const appBreakdown = useMemo(() => {
    return (usage?.series ?? [])
      .map((s) => {
        const down = s.points.reduce((sum, p) => sum + p.bytes_down, 0);
        const up = s.points.reduce((sum, p) => sum + p.bytes_up, 0);
        return {
          appId: s.app_id,
          name: s.name,
          exePath: s.exe_path,
          down,
          up,
          total: down + up,
        };
      })
      .sort((a, b) => b.total - a.total);
  }, [usage]);

  const grandTotal = useMemo(
    () => appBreakdown.reduce((sum, a) => sum + a.total, 0),
    [appBreakdown],
  );

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#879392";
    const gridColor =
      styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.07)";
    const accent = styles.getPropertyValue("--accent").trim() || "#5fa37a";

    chart.setOption({
      animation: false,
      tooltip: { trigger: "axis" },
      grid: { left: 48, right: 16, top: 18, bottom: 28 },
      xAxis: {
        type: "category",
        data: dailyTotals.map((d) => formatTimestamp(d.ts, "7d")),
        axisLabel: { color: axisColor, fontSize: 11 },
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
      series: [
        {
          name: "Download",
          type: "bar",
          stack: "day",
          itemStyle: { color: "#6C8799" },
          data: dailyTotals.map((d) => d.down),
        },
        {
          name: "Upload",
          type: "bar",
          stack: "day",
          itemStyle: { color: accent },
          data: dailyTotals.map((d) => d.up),
        },
      ],
    });
  }, [dailyTotals, themeKey]);

  const maxApp = Math.max(1, appBreakdown[0]?.total ?? 1);

  return (
    <div className="flex flex-col gap-3.5">
      <section className="glass-card rounded-2xl p-4 flex flex-col gap-3">
        <header className="flex items-center justify-between gap-4">
          <div>
            <h1 className="text-[15px] font-semibold">Daily data usage</h1>
            <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Last {days} days · {loading ? "Loading..." : formatBytes(grandTotal)} total
            </p>
          </div>

          <div className="inline-flex items-center gap-1 p-0.5 rounded-lg glass-subtle">
            {([7, 30, 90] as PeriodDays[]).map((d) => (
              <button
                key={d}
                type="button"
                onClick={() => setDays(d)}
                className="px-2.5 py-1 rounded-[6px] text-[11px] font-medium cursor-pointer"
                style={
                  days === d
                    ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                    : { color: "var(--text-secondary)" }
                }
              >
                {d}d
              </button>
            ))}
          </div>
        </header>

        <div
          className="rounded-xl p-2.5"
          style={{
            backgroundColor: "var(--chart-surface)",
            border: "1px solid var(--glass-border)",
          }}
        >
          <div ref={chartEl} style={{ width: "100%", height: "190px" }} />
        </div>
      </section>

      <section className="grid grid-cols-2 gap-3.5">
        <article className="glass-card rounded-2xl p-4 flex flex-col gap-2.5">
          <h2 className="text-[14px] font-semibold">Top countries ({days}d)</h2>
          {topCountries.length === 0 ? (
            <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
              No country data recorded yet.
            </p>
          ) : (
            <ul className="flex flex-col gap-2">
              {topCountries.map((c) => (
                <li key={c.key} className="flex items-center justify-between text-[12px]">
                  <CountryFlag code={c.country_code ?? c.key} />
                  <span className="tabular-nums" style={{ color: "var(--text-secondary)" }}>
                    {formatBytes(c.bytes_down + c.bytes_up)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </article>

        <article className="glass-card rounded-2xl p-4 flex flex-col gap-2.5">
          <h2 className="text-[14px] font-semibold">Top networks ({days}d)</h2>
          {topNetworks.length === 0 ? (
            <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
              No network ASN data recorded yet.
            </p>
          ) : (
            <ul className="flex flex-col gap-2">
              {topNetworks.map((n) => (
                <li key={n.key} className="flex items-center justify-between gap-2 text-[12px]">
                  <span className="truncate">{n.label}</span>
                  <span className="tabular-nums shrink-0" style={{ color: "var(--text-secondary)" }}>
                    {formatBytes(n.bytes_down + n.bytes_up)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </article>
      </section>

      <section className="glass-card rounded-2xl p-4 flex flex-col gap-3">
        <h2 className="text-[14px] font-semibold">Top applications ({days}d breakdown)</h2>
        {appBreakdown.length === 0 ? (
          <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
            No daily rollup data recorded for this period yet.
          </p>
        ) : (
          <ul className="flex flex-col gap-2.5">
            {appBreakdown.slice(0, 15).map((app) => {
              const pct = Math.min(100, Math.round((app.total / maxApp) * 100));
              const color = appColor(app.exePath);
              return (
                <li key={app.exePath} className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <AppIcon exePath={app.exePath} name={app.name} size={24} />
                      <span className="text-[13px] font-medium truncate">{app.name}</span>
                    </div>
                    <span className="text-[12px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
                      ↓ {formatBytes(app.down)} · ↑ {formatBytes(app.up)} ({formatBytes(app.total)})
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
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
