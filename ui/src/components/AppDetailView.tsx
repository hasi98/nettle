// SPDX-License-Identifier: GPL-3.0-or-later

import * as echarts from "../charts";
import { useEffect, useMemo, useRef, useState } from "react";
import type { AppDomainRow, AppSummary, ConnectionRow, UsageResponse } from "../types";
import { formatBytes, formatDateTime, formatTimestamp } from "../utils/format";
import { ask, preview } from "../utils/ask";
import { useLan } from "../utils/devices";
import { hostLabel, LIKELY_NOTE, ownerName } from "../utils/hostLabel";
import { portLabel } from "../utils/portLabel";
import { sampleUsage } from "../sampleTraffic";
import { AppIcon } from "./AppIcon";
import { HostText } from "./ConnectionDetails";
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
  const [subTab, setSubTab] = useState<"connections" | "domains">("connections");
  const lan = useLan();

  const chartEl = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    let cancelled = false;
    const to = Math.floor(Date.now() / 1000);
    const from = to - 3600;

    setLoading(true);
    Promise.all([
      import.meta.env.DEV && preview ? sampleUsage(from, to, "1m", app.app_id) : ask<UsageResponse>("get_usage", {
        from,
        to,
        resolution: "1m",
        appId: app.app_id,
      }).catch(() => null),
      ask<ConnectionRow[]>("get_connections", {
        appId: app.app_id,
        day: null,
      }).catch(() => []),
      ask<AppDomainRow[]>("get_app_domains", {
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
    const chart = echarts.init(chartEl.current);
    chartRef.current = chart;
    const ro = new ResizeObserver(() => chart.resize());
    ro.observe(chartEl.current);
    return () => {
      ro.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    const points = usage?.series[0]?.points ?? [];
    const styles = getComputedStyle(document.documentElement);
    const axisColor = styles.getPropertyValue("--axis-color").trim() || "#84928c";
    const gridColor = styles.getPropertyValue("--grid-color").trim() || "rgba(255,255,255,0.06)";

    chart.setOption({
      animation: false,
      tooltip: { trigger: "axis", textStyle: { fontSize: 11 } },
      grid: { left: 48, right: 12, top: 10, bottom: 22 },
      xAxis: {
        type: "category",
        data: points.map((p) => formatTimestamp(p.ts, "1h")),
        axisLabel: { color: axisColor, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: axisColor, fontSize: 10, formatter: (v: number) => formatBytes(v) },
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
    <div className="flex-1 flex flex-col min-h-0">
      {/* Header strip */}
      <div
        className="px-4 py-2.5 border-b flex items-center justify-between gap-4 shrink-0"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}
      >
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={onBack}
            className="px-2 py-1 rounded text-[11px] font-medium glass-subtle cursor-pointer hover:bg-white/10 shrink-0"
          >
            ← Back
          </button>
          <AppIcon exePath={app.exe_path} name={app.name} size={26} />
          <div className="min-w-0">
            <div className="text-[13px] font-semibold truncate">{app.name}</div>
            <div className="text-[10px] truncate font-mono" style={{ color: "var(--text-secondary)" }}>
              {app.exe_path}
              {seenRange
                ? ` · First ${formatDateTime(seenRange.first)} · Last ${formatDateTime(seenRange.last)}`
                : ""}
            </div>
          </div>
        </div>
        <div className="text-right text-[11px] tabular-nums shrink-0 leading-tight">
          <div>↓ Today: {formatBytes(app.today_bytes_down)}</div>
          <div>↑ Today: {formatBytes(app.today_bytes_up)}</div>
        </div>
      </div>

      {/* Compact 1h chart */}
      <div
        className="h-[max(155px,24vh)] px-3 py-1.5 border-b shrink-0"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--chart-surface)" }}
      >
        <div ref={chartEl} className="w-full h-full" />
      </div>

      {/* Sub-tabs */}
      <div
        className="h-9 px-4 border-b flex items-center gap-2 shrink-0"
        style={{ borderColor: "var(--glass-border)" }}
      >
        <button
          type="button"
          onClick={() => setSubTab("connections")}
          className="px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer"
          style={
            subTab === "connections"
              ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
              : { color: "var(--text-secondary)" }
          }
        >
          Connections ({loading ? "..." : connections.length})
        </button>
        <button
          type="button"
          onClick={() => setSubTab("domains")}
          className="px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer"
          style={
            subTab === "domains"
              ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
              : { color: "var(--text-secondary)" }
          }
        >
          Domains ({loading ? "..." : domains.length})
        </button>
      </div>

      {/* Scrollable Table */}
      <div className="flex-1 min-h-32 overflow-auto">
        {subTab === "connections" ? (
          <table className="w-full min-w-[700px] table-fixed text-left border-collapse">
            <thead className="sticky top-0 z-10" style={{ backgroundColor: "var(--glass-strip-bg)" }}>
              <tr className="border-b text-[11px] font-medium" style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}>
                <th className="w-[30%] max-[961px]:w-[29%] xl:w-auto px-3.5 py-2">Connected to</th>
                <th className="w-[10%] xl:w-[100px] px-2 py-2">Country</th>
                <th className="w-[18%] xl:w-[27%] px-2.5 py-2">Network</th>
                <th className="w-[23%] max-[961px]:w-[22%] xl:w-[240px] px-2 py-2">Used for</th>
                <th className="w-[9%] max-[961px]:w-[8%] xl:w-[80px] px-2 py-2">Dir</th>
                <th className="w-[10%] max-[961px]:w-[13%] xl:w-[120px] px-3.5 py-2 text-right">Bytes</th>
              </tr>
            </thead>
            <tbody>
              {connections.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    {loading ? "Loading connections..." : "No connections recorded today."}
                  </td>
                </tr>
              ) : (
                connections.map((c) => {
                  const host = hostLabel(c, lan);
                  const port = portLabel(c.remote_port, c.proto, c.service);
                  const owner = ownerName(c.asn_org) ?? (host.kind === "local" ? "Local network" : "Unknown");
                  return (
                    <tr key={c.id} className="border-b last:border-b-0 row-hover" style={{ borderColor: "var(--glass-border)" }}>
                      <td className="px-3.5 py-1.5 text-[11px]" title={`${c.remote_addr}\n${host.note}`}>
                        <span className="flex items-center gap-1.5 min-w-0"><HostText label={host} /></span>
                      </td>
                      <td className="px-2 py-1.5 whitespace-nowrap">
                        <CountryFlag code={c.country_code} none={host.kind === "local" ? "local" : undefined} />
                      </td>
                      <td className="px-2.5 py-1.5 text-[11px] truncate" title={c.asn_org ?? owner} style={{ color: "var(--text-secondary)" }}>
                        {owner}
                      </td>
                      <td className="px-2 py-1.5 text-[11px] tabular-nums truncate" title={port.note}>
                        {port.text} <span className="quiet">{port.port} {c.proto.toUpperCase()}</span>
                      </td>
                      <td className="px-2 py-1.5 text-[11px] uppercase" title={c.direction === "in" ? "Data this PC received" : "Data this PC sent"}>{c.direction}</td>
                      <td className="px-3.5 py-1.5 text-[11px] tabular-nums text-right whitespace-nowrap">
                        {formatBytes(c.bytes_down + c.bytes_up)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        ) : (
          <table className="w-full table-fixed text-left border-collapse">
            <thead className="sticky top-0 z-10" style={{ backgroundColor: "var(--glass-strip-bg)" }}>
              <tr className="border-b text-[11px] font-medium" style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}>
                <th className="w-[50%] xl:w-auto px-3.5 py-2">Domain</th>
                <th className="w-[15%] xl:w-[150px] px-2.5 py-2">Country</th>
                <th className="w-[18%] xl:w-[180px] px-2.5 py-2">Source</th>
                <th className="w-[17%] xl:w-[150px] px-3.5 py-2 text-right">Bytes</th>
              </tr>
            </thead>
            <tbody>
              {domains.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    No domains recorded for this app yet.
                  </td>
                </tr>
              ) : (
                domains.map((d) => (
                  <tr key={d.domain} className="border-b last:border-b-0 row-hover" style={{ borderColor: "var(--glass-border)" }}>
                    <td className="px-3.5 py-1.5 text-[11px] font-medium truncate">{d.domain}</td>
                    <td className="px-2.5 py-1.5">
                      <CountryFlag code={d.country_code} />
                    </td>
                    <td className="px-2.5 py-1.5 text-[11px]" title={d.domain_source === "reverse-dns" ? LIKELY_NOTE : undefined} style={{ color: "var(--text-secondary)" }}>
                      {{ "dns-query": "Name lookup", "reverse-dns": "Likely, from the address" }[d.domain_source] ?? d.domain_source}
                    </td>
                    <td className="px-3.5 py-1.5 text-[11px] tabular-nums text-right whitespace-nowrap">
                      {formatBytes(d.bytes_down + d.bytes_up)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
