// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import * as echarts from "echarts";
import type {
  AppSummary,
  ConnectionStateEvent,
  LiveTick,
  ServiceStatus,
  UsageResponse,
} from "./types";

type HistoryRange = "5m" | "1h" | "24h" | "7d";

const RANGE_SECONDS: Record<HistoryRange, number> = {
  "5m": 5 * 60,
  "1h": 60 * 60,
  "24h": 24 * 60 * 60,
  "7d": 7 * 24 * 60 * 60,
};

const MAX_LIVE_POINTS = 180; // Last 3 minutes at 1s resolution

function formatRate(bps: number): string {
  if (bps < 1024) return `${bps} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString();
}

export function App() {
  const [connState, setConnState] = useState<ConnectionStateEvent>({
    kind: "service_not_running",
    message: "Connecting to service...",
  });
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [droppedEvents, setDroppedEvents] = useState<number>(0);
  const [livePoints, setLivePoints] = useState<
    Array<{ ts: number; down: number; up: number }>
  >([]);
  const [range, setRange] = useState<HistoryRange>("1h");
  const [history, setHistory] = useState<UsageResponse | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const liveChartEl = useRef<HTMLDivElement | null>(null);
  const historyChartEl = useRef<HTMLDivElement | null>(null);
  const liveChartRef = useRef<echarts.ECharts | null>(null);
  const historyChartRef = useRef<echarts.ECharts | null>(null);

  const refreshSnapshots = useCallback(async () => {
    try {
      const [s, a] = await Promise.all([
        invoke<ServiceStatus>("get_service_status"),
        invoke<AppSummary[]>("get_apps"),
      ]);
      setStatus(s);
      setDroppedEvents(s.dropped_events);
      setApps(a);
    } catch {
      // Connection-state listener drives the offline banner.
    }
  }, []);

  const loadHistory = useCallback(async (selectedRange: HistoryRange) => {
    const to = Math.floor(Date.now() / 1000);
    const from = to - RANGE_SECONDS[selectedRange];
    try {
      setHistoryError(null);
      const data = await invoke<UsageResponse>("get_usage", {
        from,
        to,
        resolution: null,
        appId: null,
      });
      setHistory(data);
    } catch (err) {
      setHistoryError(String(err));
    }
  }, []);

  useEffect(() => {
    refreshSnapshots();
    loadHistory(range);

    const unlistenConn = listen<ConnectionStateEvent>(
      "nettle:connection-state",
      (event) => {
        setConnState(event.payload);
        if (event.payload.kind === "connected") {
          refreshSnapshots();
          loadHistory(range);
        }
      },
    );

    const unlistenTick = listen<LiveTick>("nettle:live-tick", (event) => {
      const tick = event.payload;
      setDroppedEvents(tick.dropped_events);
      setLivePoints((prev) => {
        const next = [
          ...prev,
          { ts: tick.ts, down: tick.total_down_bps, up: tick.total_up_bps },
        ];
        return next.length > MAX_LIVE_POINTS
          ? next.slice(next.length - MAX_LIVE_POINTS)
          : next;
      });

      setApps((prev) => {
        const byExe = new Map<string, AppSummary>();
        for (const row of prev) {
          byExe.set(row.exe_path, { ...row, down_bps: 0, up_bps: 0 });
        }
        for (const liveApp of tick.apps) {
          const existing = byExe.get(liveApp.exe_path);
          if (existing) {
            existing.down_bps = liveApp.down_bps;
            existing.up_bps = liveApp.up_bps;
            existing.today_bytes_down += liveApp.down_bps;
            existing.today_bytes_up += liveApp.up_bps;
          } else {
            byExe.set(liveApp.exe_path, {
              app_id: -1,
              name: liveApp.name,
              exe_path: liveApp.exe_path,
              today_bytes_down: liveApp.down_bps,
              today_bytes_up: liveApp.up_bps,
              down_bps: liveApp.down_bps,
              up_bps: liveApp.up_bps,
            });
          }
        }
        return Array.from(byExe.values());
      });
    });

    const interval = setInterval(() => {
      refreshSnapshots();
    }, 10000);

    return () => {
      clearInterval(interval);
      unlistenConn.then((fn) => fn());
      unlistenTick.then((fn) => fn());
    };
  }, [loadHistory, range, refreshSnapshots]);

  // Initialize ECharts instances once.
  useEffect(() => {
    if (liveChartEl.current && !liveChartRef.current) {
      liveChartRef.current = echarts.init(liveChartEl.current);
    }
    if (historyChartEl.current && !historyChartRef.current) {
      historyChartRef.current = echarts.init(historyChartEl.current);
    }

    const onResize = () => {
      liveChartRef.current?.resize();
      historyChartRef.current?.resize();
    };
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      liveChartRef.current?.dispose();
      liveChartRef.current = null;
      historyChartRef.current?.dispose();
      historyChartRef.current = null;
    };
  }, []);

  // Update live chart.
  useEffect(() => {
    if (!liveChartRef.current) return;
    liveChartRef.current.setOption({
      animation: false,
      tooltip: { trigger: "axis" },
      legend: { data: ["Download (B/s)", "Upload (B/s)"] },
      xAxis: {
        type: "category",
        data: livePoints.map((p) => formatTime(p.ts)),
      },
      yAxis: { type: "value" },
      series: [
        {
          name: "Download (B/s)",
          type: "line",
          showSymbol: false,
          data: livePoints.map((p) => p.down),
        },
        {
          name: "Upload (B/s)",
          type: "line",
          showSymbol: false,
          data: livePoints.map((p) => p.up),
        },
      ],
    });
  }, [livePoints]);

  // Update history chart.
  useEffect(() => {
    if (!historyChartRef.current || !history) return;
    const totalsByTs = new Map<number, { down: number; up: number }>();
    for (const s of history.series) {
      for (const pt of s.points) {
        const cur = totalsByTs.get(pt.ts) ?? { down: 0, up: 0 };
        cur.down += pt.bytes_down;
        cur.up += pt.bytes_up;
        totalsByTs.set(pt.ts, cur);
      }
    }
    const sortedTs = Array.from(totalsByTs.keys()).sort((a, b) => a - b);

    historyChartRef.current.setOption({
      animation: false,
      tooltip: { trigger: "axis" },
      legend: { data: ["Download (bytes)", "Upload (bytes)"] },
      xAxis: {
        type: "category",
        data: sortedTs.map((ts) => formatTime(ts)),
      },
      yAxis: { type: "value" },
      series: [
        {
          name: "Download (bytes)",
          type: "bar",
          data: sortedTs.map((ts) => totalsByTs.get(ts)?.down ?? 0),
        },
        {
          name: "Upload (bytes)",
          type: "bar",
          data: sortedTs.map((ts) => totalsByTs.get(ts)?.up ?? 0),
        },
      ],
    });
  }, [history]);

  const sortedApps = useMemo(() => {
    return [...apps].sort((a, b) => {
      const rateDiff = b.down_bps + b.up_bps - (a.down_bps + a.up_bps);
      if (rateDiff !== 0) return rateDiff;
      return (
        b.today_bytes_down +
        b.today_bytes_up -
        (a.today_bytes_down + a.today_bytes_up)
      );
    });
  }, [apps]);

  const statusText =
    connState.kind === "connected"
      ? status?.capture_running
        ? "Running"
        : "Connected (capture stopped)"
      : connState.kind === "token_permission_error"
        ? connState.message
        : "Service not running";

  return (
    <div style={{ padding: "16px", fontFamily: "sans-serif" }}>
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "16px",
          borderBottom: "1px solid #ccc",
          paddingBottom: "8px",
        }}
      >
        <div>
          <strong>Nettle</strong> — Service status: <span>{statusText}</span>
        </div>
        <div>Dropped ETW events: {droppedEvents}</div>
      </header>

      <section style={{ marginBottom: "24px" }}>
        <h2>Live Total Throughput</h2>
        <div ref={liveChartEl} style={{ width: "100%", height: "240px" }} />
      </section>

      <section style={{ marginBottom: "24px" }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            marginBottom: "8px",
          }}
        >
          <h2 style={{ margin: 0 }}>Usage History</h2>
          {(["5m", "1h", "24h", "7d"] as HistoryRange[]).map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => {
                setRange(r);
                loadHistory(r);
              }}
              style={{
                fontWeight: range === r ? "bold" : "normal",
                padding: "4px 8px",
              }}
            >
              {r}
            </button>
          ))}
          {history && <span>(resolution: {history.resolution})</span>}
        </div>
        {historyError && <p style={{ color: "crimson" }}>{historyError}</p>}
        <div ref={historyChartEl} style={{ width: "100%", height: "240px" }} />
      </section>

      <section>
        <h2>Applications</h2>
        <table
          style={{ width: "100%", borderCollapse: "collapse", textAlign: "left" }}
        >
          <thead>
            <tr style={{ borderBottom: "1px solid #ccc" }}>
              <th>Name</th>
              <th>Path</th>
              <th>Down Rate</th>
              <th>Up Rate</th>
              <th>Total Today</th>
            </tr>
          </thead>
          <tbody>
            {sortedApps.length === 0 ? (
              <tr>
                <td colSpan={5}>No application traffic recorded yet.</td>
              </tr>
            ) : (
              sortedApps.map((app) => (
                <tr key={app.exe_path} style={{ borderBottom: "1px solid #eee" }}>
                  <td>{app.name}</td>
                  <td>{app.exe_path}</td>
                  <td>{formatRate(app.down_bps)}</td>
                  <td>{formatRate(app.up_bps)}</td>
                  <td>
                    {formatBytes(app.today_bytes_down + app.today_bytes_up)}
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

export default App;
