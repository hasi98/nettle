// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import * as echarts from "echarts";
import type { AppDomainRow, AppSummary, ConnectionRow, UsageResponse } from "../types";
import { formatBytes, formatDateTime, formatTimestamp } from "../utils/format";
import { AppIcon } from "./AppIcon";
import { CountryFlag } from "./CountryFlag";

export function AppDetailView({
  app,
  themeKey,
  onBack,
}: {
  app: AppSummary;
  themeKey: string;
  onBack: () => void;
}) {
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [connections, setConnections] = useState<ConnectionRow[]>([]);
  const [domains, setDomains] = useState<AppDomainRow[]>([]);
  const [loading, setLoading] = useState(true);

  const chartEl = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    let cancelled = false;
    const to = Math.floor(Date.now() / 1000);
    const from = to - 3600;

    setLoading(true);
    Promise.all([
      invoke<UsageResponse>("get_usage", {
        from,
        to,
        resolution: "1m",
        appId: app.app_id,
      }).catch(() => null),
      invoke<ConnectionRow[]>("get_connections", {
        appId: app.app_id,
        day: null,
      }).catch(() => []),
      invoke<AppDomainRow[]>("get_app_domains", {
        appId: app.app_id,
        day: null,
      }).catch(() => []),
    ]).then(([u, c, d]) => {
      if (cancelled) return;
      setUsage(u);
      setConnections(c ?? []);
      setDomains(d ?? []);
      setLoading(false);
    });

    return () => {
      cancelled = true;
    };
  }, [app.app_id]);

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

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    const points = usage?.series[0]?.points ?? [];
    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#879392";
    const gridColor =
      styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.07)";

    chart.setOption({
      animation: false,
      tooltip: { trigger: "axis" },
      grid: { left: 48, right: 16, top: 14, bottom: 28 },
      xAxis: {
        type: "category",
        data: points.map((p) => formatTimestamp(p.ts, "1h")),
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
          type: "line",
          smooth: true,
          showSymbol: false,
          lineStyle: { color: "#6C8799", width: 1.5 },
          areaStyle: { color: "rgba(108, 135, 153, 0.35)" },
          data: points.map((p) => p.bytes_down),
        },
        {
          name: "Upload",
          type: "line",
          smooth: true,
          showSymbol: false,
          lineStyle: { color: "#C0835C", width: 1.5 },
          areaStyle: { color: "rgba(192, 131, 92, 0.3)" },
          data: points.map((p) => p.bytes_up),
        },
      ],
    });
  }, [usage, themeKey]);

  const seenRange = useMemo(() => {
    if (connections.length === 0) return null;
    let first = connections[0].first_seen;
    let last = connections[0].last_seen;
    for (const c of connections) {
      if (c.first_seen < first) first = c.first_seen;
      if (c.last_seen > last) last = c.last_seen;
    }
    return { first, last };
  }, [connections]);

  return (
    <div className="flex flex-col gap-5">
      <div>
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-[13px] font-medium cursor-pointer"
          style={{ color: "var(--text-secondary)" }}
        >
          ← Back to Apps
        </button>
      </div>

      <section className="glass-card rounded-2xl p-6 flex items-center justify-between gap-4">
        <div className="flex items-center gap-4 min-w-0">
          <AppIcon exePath={app.exe_path} name={app.name} size={48} />
          <div className="min-w-0">
            <h1 className="text-[20px] font-semibold truncate">{app.name}</h1>
            <p className="text-[12px] truncate" style={{ color: "var(--text-secondary)" }}>
              {app.exe_path}
            </p>
            {seenRange && (
              <p className="text-[12px] mt-1" style={{ color: "var(--text-secondary)" }}>
                First seen {formatDateTime(seenRange.first)} · Last seen{" "}
                {formatDateTime(seenRange.last)}
              </p>
            )}
          </div>
        </div>
        <div className="text-right text-[13px] tabular-nums shrink-0">
          <div>Down today: {formatBytes(app.today_bytes_down)}</div>
          <div>Up today: {formatBytes(app.today_bytes_up)}</div>
        </div>
      </section>

      <section className="glass-card rounded-2xl p-6 flex flex-col gap-3">
        <h2 className="text-[16px] font-semibold">App traffic (last 1 hour)</h2>
        <div
          className="rounded-xl p-3"
          style={{
            backgroundColor: "var(--chart-surface)",
            border: "1px solid var(--glass-border)",
          }}
        >
          <div ref={chartEl} style={{ width: "100%", height: "180px" }} />
        </div>
      </section>

      {/* Domains section */}
      <section className="glass-card rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b" style={{ borderColor: "var(--glass-border)" }}>
          <h2 className="text-[16px] font-semibold">
            Domains ({loading ? "loading..." : domains.length})
          </h2>
        </div>
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b" style={{ borderColor: "var(--glass-border)" }}>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Domain
              </th>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Country
              </th>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Source
              </th>
              <th className="px-5 py-3 text-[12px] font-medium text-right" style={{ color: "var(--text-secondary)" }}>
                Bytes
              </th>
            </tr>
          </thead>
          <tbody>
            {domains.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-5 py-5 text-center text-[13px]" style={{ color: "var(--text-secondary)" }}>
                  No domains recorded for this app yet.
                </td>
              </tr>
            ) : (
              domains.map((d) => (
                <tr key={d.domain} className="border-b" style={{ borderColor: "var(--glass-border)" }}>
                  <td className="px-5 py-3 text-[13px] font-medium">{d.domain}</td>
                  <td className="px-5 py-3">
                    <CountryFlag code={d.country_code} />
                  </td>
                  <td className="px-5 py-3 text-[12px]" style={{ color: "var(--text-secondary)" }}>
                    {d.domain_source}
                  </td>
                  <td className="px-5 py-3 text-[13px] tabular-nums text-right">
                    {formatBytes(d.bytes_down + d.bytes_up)}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </section>

      <section className="glass-card rounded-2xl overflow-hidden">
        <div className="px-5 py-4 border-b" style={{ borderColor: "var(--glass-border)" }}>
          <h2 className="text-[16px] font-semibold">
            Recent connections ({loading ? "loading..." : connections.length})
          </h2>
        </div>
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b" style={{ borderColor: "var(--glass-border)" }}>
              <th className="px-4 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Host / IP
              </th>
              <th className="px-4 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Country
              </th>
              <th className="px-4 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Network
              </th>
              <th className="px-4 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Service / Port
              </th>
              <th className="px-4 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Direction
              </th>
              <th className="px-4 py-3 text-[12px] font-medium text-right" style={{ color: "var(--text-secondary)" }}>
                Bytes
              </th>
            </tr>
          </thead>
          <tbody>
            {connections.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-5 py-6 text-center text-[13px]" style={{ color: "var(--text-secondary)" }}>
                  {loading ? "Loading connections..." : "No connections recorded today."}
                </td>
              </tr>
            ) : (
              connections.map((c) => (
                <tr key={c.id} className="border-b" style={{ borderColor: "var(--glass-border)" }}>
                  <td className="px-4 py-3 text-[13px]" title={c.remote_addr}>
                    <span>{c.domain ?? c.remote_addr}</span>
                    {c.domain_is_hint && (
                      <span className="ml-1.5 px-1.5 py-0.5 rounded text-[10px] glass-subtle">
                        hint
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <CountryFlag code={c.country_code} />
                  </td>
                  <td className="px-4 py-3 text-[12px]" style={{ color: "var(--text-secondary)" }}>
                    {c.asn_org ?? "unknown"}
                  </td>
                  <td className="px-4 py-3 text-[13px] tabular-nums">
                    {c.likely_encrypted && (
                      <span className="mr-1" title="Usually encrypted">
                        🔒
                      </span>
                    )}
                    {c.service ? `${c.service} (${c.remote_port})` : c.remote_port}{" "}
                    <span className="text-[11px] uppercase" style={{ color: "var(--text-secondary)" }}>
                      {c.proto}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-[13px]">{c.direction}</td>
                  <td className="px-4 py-3 text-[13px] tabular-nums text-right">
                    {formatBytes(c.bytes_down + c.bytes_up)}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </section>
    </div>
  );
}
