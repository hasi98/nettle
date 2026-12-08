// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import * as echarts from "echarts";
import { useEffect, useMemo, useRef, useState } from "react";
import type {
  AlertRow,
  AlertsResponse,
  AppSummary,
  AwaySummary,
  FwRuleRow,
  UsageResponse,
} from "../types";
import { getBlockRefusal } from "../utils/firewall";
import { formatBytes } from "../utils/format";
import { AppIcon } from "./AppIcon";
import { BlockConfirmModal, type BlockDirectionChoice } from "./BlockConfirmModal";
import { CountryFlag } from "./CountryFlag";

type FilterChip = "all" | "unread" | "first-app" | "spike" | "new-hosts";

const CHIPS: Array<{ id: FilterChip; label: string }> = [
  { id: "all", label: "All" },
  { id: "unread", label: "Unread" },
  { id: "first-app", label: "New apps" },
  { id: "spike", label: "Spikes" },
  { id: "new-hosts", label: "New hosts" },
];

function relativeTime(ts: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function severityColor(severity: AlertRow["severity"]): string {
  switch (severity) {
    case "high":
      return "var(--status-err)";
    case "warning":
      return "var(--status-warn)";
    default:
      return "var(--accent-text)";
  }
}

interface ParsedAlertData {
  exe_path?: string;
  sha256?: string;
  direction?: string;
  peak_at?: number;
  domains?: string[];
  hosts?: Array<{ host: string; country_code?: string | null; bytes?: number }>;
}

function parseAlertData(raw: string): ParsedAlertData {
  try {
    return JSON.parse(raw) as ParsedAlertData;
  } catch {
    return {};
  }
}

function SpikeMiniChart({ appId, centerTs }: { appId: number | null; centerTs: number }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [usage, setUsage] = useState<UsageResponse | null>(null);

  useEffect(() => {
    let cancelled = false;
    const from = centerTs - 1800;
    const to = centerTs + 600;
    invoke<UsageResponse>("get_usage", {
      from,
      to,
      resolution: "1m",
      appId,
    })
      .then((res) => {
        if (!cancelled) setUsage(res);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [appId, centerTs]);

  useEffect(() => {
    if (!ref.current || !usage) return;
    const chart = echarts.init(ref.current);
    const byTs = new Map<number, { down: number; up: number }>();
    for (const s of usage.series) {
      for (const p of s.points) {
        const cur = byTs.get(p.ts) ?? { down: 0, up: 0 };
        cur.down += p.bytes_down;
        cur.up += p.bytes_up;
        byTs.set(p.ts, cur);
      }
    }
    const entries = Array.from(byTs.entries()).sort((a, b) => a[0] - b[0]);
    const labels = entries.map(([ts]) =>
      new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    );
    const downs = entries.map(([, v]) => Math.round(v.down / 60));
    const ups = entries.map(([, v]) => Math.round(v.up / 60));

    const cs = getComputedStyle(document.documentElement);
    const textSecondary = cs.getPropertyValue("--text-secondary").trim() || "#9a958f";
    const accent = cs.getPropertyValue("--accent").trim() || "#5FA37A";
    const warn = cs.getPropertyValue("--status-warn").trim() || "#d89c4a";

    chart.setOption({
      animation: false,
      grid: { left: 48, right: 12, top: 10, bottom: 22 },
      tooltip: { trigger: "axis" },
      xAxis: {
        type: "category",
        data: labels,
        axisLabel: { color: textSecondary, fontSize: 10 },
      },
      yAxis: {
        type: "value",
        axisLabel: {
          color: textSecondary,
          fontSize: 10,
          formatter: (val: number) => `${formatBytes(val)}/s`,
        },
        splitLine: { lineStyle: { color: "rgba(255,255,255,0.06)" } },
      },
      series: [
        {
          name: "Download",
          type: "line",
          smooth: true,
          showSymbol: false,
          data: downs,
          lineStyle: { color: accent, width: 1.5 },
          areaStyle: { color: accent, opacity: 0.16 },
        },
        {
          name: "Upload",
          type: "line",
          smooth: true,
          showSymbol: false,
          data: ups,
          lineStyle: { color: warn, width: 1.5 },
          areaStyle: { color: warn, opacity: 0.16 },
        },
      ],
    });
    const onResize = () => chart.resize();
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("resize", onResize);
      chart.dispose();
    };
  }, [usage]);

  return (
    <div className="glass-subtle rounded-xl p-3">
      <div className="text-[11px] font-medium mb-1" style={{ color: "var(--text-secondary)" }}>
        Usage around event time
      </div>
      <div ref={ref} className="w-full h-36" />
    </div>
  );
}

export function AlertsView({
  alertsResp,
  apps,
  fwRules,
  awaySummary,
  onDismissAway,
  onRefreshAlerts,
  onFirewallChanged,
  onOpenAppDetail,
  selectedAlertId,
  onSelectAlertId,
}: {
  alertsResp: AlertsResponse | null;
  apps: AppSummary[];
  fwRules: FwRuleRow[];
  awaySummary: AwaySummary | null;
  onDismissAway: () => void;
  onRefreshAlerts: () => void;
  onFirewallChanged: () => void;
  onOpenAppDetail: (app: AppSummary) => void;
  selectedAlertId: number | null;
  onSelectAlertId: (id: number | null) => void;
}) {
  const [filter, setFilter] = useState<FilterChip>("all");
  const [busyId, setBusyId] = useState<number | null>(null);
  const [blockPrompt, setBlockPrompt] = useState<{
    appId: number;
    appName: string;
    exePath: string;
    direction: BlockDirectionChoice;
  } | null>(null);

  const nowSecs = Math.floor(Date.now() / 1000);
  const learningActive = Boolean(alertsResp && nowSecs < alertsResp.baseline_ends_at);

  const filteredAlerts = useMemo(() => {
    const list = alertsResp?.alerts ?? [];
    return list.filter((a) => {
      if (filter === "unread") return a.read_at === null;
      if (filter === "first-app" || filter === "spike" || filter === "new-hosts") {
        return a.kind === filter;
      }
      return true;
    });
  }, [alertsResp, filter]);

  const selectedAlert = useMemo(
    () => filteredAlerts.find((a) => a.id === selectedAlertId) ?? alertsResp?.alerts.find((a) => a.id === selectedAlertId) ?? null,
    [filteredAlerts, alertsResp, selectedAlertId],
  );

  const handleMarkRead = async (id: number) => {
    setBusyId(id);
    try {
      await invoke("mark_alert_read", { id });
      onRefreshAlerts();
    } finally {
      setBusyId(null);
    }
  };

  const handleDismiss = async (id: number) => {
    setBusyId(id);
    try {
      await invoke("dismiss_alert", { id });
      if (selectedAlertId === id) onSelectAlertId(null);
      onRefreshAlerts();
    } finally {
      setBusyId(null);
    }
  };

  const handleMuteApp = async (appId: number) => {
    try {
      await invoke("set_app_muted", { appId, muted: true });
      onRefreshAlerts();
    } catch {
      // ignore
    }
  };

  const selectedData = selectedAlert ? parseAlertData(selectedAlert.data_json) : {};

  return (
    <div className="flex flex-col gap-3">
      {learningActive && alertsResp && (
        <div
          className="glass-card rounded-2xl px-4 py-2.5 flex items-center justify-between gap-3"
          style={{
            borderColor: "color-mix(in srgb, var(--accent) 40%, var(--glass-border))",
          }}
        >
          <div className="flex flex-col gap-0.5">
            <span className="text-[12px] font-semibold" style={{ color: "var(--accent-text)" }}>
              Learning your normal traffic
            </span>
            <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              New-host alerts are suppressed while Nettle builds a baseline. Ends on{" "}
              {new Date(alertsResp.baseline_ends_at * 1000).toLocaleDateString()}.
            </span>
          </div>
        </div>
      )}

      {awaySummary && (
        <div className="glass-card rounded-2xl p-5 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-[14px] font-semibold">While you were away</h2>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                {new Date(awaySummary.since_ts * 1000).toLocaleString()} –{" "}
                {new Date(awaySummary.until_ts * 1000).toLocaleTimeString()}
              </p>
            </div>
            <button
              type="button"
              onClick={onDismissAway}
              className="px-3 py-1 rounded-lg text-[12px] glass-subtle cursor-pointer"
            >
              Dismiss
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[12px]">
            <div className="glass-subtle rounded-xl p-3">
              <div style={{ color: "var(--text-secondary)" }}>Downloaded</div>
              <div className="text-[15px] font-semibold tabular-nums">
                {formatBytes(awaySummary.total_down)}
              </div>
            </div>
            <div className="glass-subtle rounded-xl p-3">
              <div style={{ color: "var(--text-secondary)" }}>Uploaded</div>
              <div className="text-[15px] font-semibold tabular-nums">
                {formatBytes(awaySummary.total_up)}
              </div>
            </div>
            <div className="glass-subtle rounded-xl p-3">
              <div style={{ color: "var(--text-secondary)" }}>New apps</div>
              <div className="text-[15px] font-semibold tabular-nums">
                {awaySummary.new_apps_count}
              </div>
            </div>
            <div className="glass-subtle rounded-xl p-3">
              <div style={{ color: "var(--text-secondary)" }}>Alerts</div>
              <div className="text-[13px] font-medium tabular-nums">
                {awaySummary.alerts_high} high · {awaySummary.alerts_warning} warn ·{" "}
                {awaySummary.alerts_info} info
              </div>
            </div>
          </div>

          {awaySummary.top_apps.length > 0 && (
            <div className="flex flex-wrap gap-2 text-[12px]">
              <span style={{ color: "var(--text-secondary)" }}>Top apps:</span>
              {awaySummary.top_apps.map((a) => (
                <span key={a.app_id} className="glass-subtle px-2.5 py-0.5 rounded-full">
                  {a.name} ({formatBytes(a.bytes_down + a.bytes_up)})
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="flex items-center gap-1.5 flex-wrap">
          {CHIPS.map((c) => {
            const active = filter === c.id;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => setFilter(c.id)}
                className="px-3 py-1.5 rounded-full text-[12px] font-medium cursor-pointer transition-colors"
                style={
                  active
                    ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                    : {
                        backgroundColor: "var(--glass-subtle-bg)",
                        border: "1px solid var(--glass-border)",
                        color: "var(--text-secondary)",
                      }
                }
              >
                {c.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5">
        <div className="md:col-span-6 glass-card rounded-2xl p-2.5 flex flex-col gap-1 max-h-[430px] overflow-y-auto">
          {filteredAlerts.length === 0 ? (
            <div
              className="flex-1 flex flex-col items-center justify-center p-8 text-center gap-1.5"
              style={{ color: "var(--text-secondary)" }}
            >
              <p className="text-[14px] font-medium" style={{ color: "var(--text-primary)" }}>
                No alerts
              </p>
              <p className="text-[12px] max-w-xs">
                Nettle stays quiet unless an app shows unusual activity, a new app appears, or a
                known app reaches a new destination.
              </p>
            </div>
          ) : (
            filteredAlerts.map((a) => {
              const selected = selectedAlert?.id === a.id;
              const unread = a.read_at === null;
              return (
                <button
                  key={a.id}
                  type="button"
                  onClick={() => {
                    onSelectAlertId(a.id);
                    if (unread) {
                      void handleMarkRead(a.id);
                    }
                  }}
                  className="w-full text-left rounded-xl px-3.5 py-2.5 flex items-start gap-3 transition-colors cursor-pointer"
                  style={
                    selected
                      ? {
                          backgroundColor: "color-mix(in srgb, var(--accent) 16%, transparent)",
                          border: "1px solid color-mix(in srgb, var(--accent) 35%, transparent)",
                        }
                      : {
                          backgroundColor: "transparent",
                          border: "1px solid transparent",
                        }
                  }
                >
                  <span
                    className="w-2.5 h-2.5 rounded-full mt-1.5 shrink-0"
                    style={{ backgroundColor: severityColor(a.severity) }}
                  />
                  {a.exe_path && <AppIcon exePath={a.exe_path} name={a.app_name ?? "App"} size={24} />}
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`text-[13px] truncate ${unread ? "font-semibold" : "font-medium"}`}
                      >
                        {a.title}
                      </span>
                      <span
                        className="text-[11px] shrink-0 tabular-nums"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {relativeTime(a.created_at)}
                      </span>
                    </div>
                    <div
                      className="text-[11px] flex items-center gap-2"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <span>{a.app_name ?? "Total network"}</span>
                      {unread && (
                        <span
                          className="inline-block w-1.5 h-1.5 rounded-full"
                          style={{ backgroundColor: "var(--accent)" }}
                          title="Unread"
                        />
                      )}
                    </div>
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="md:col-span-6 glass-card rounded-2xl p-4 flex flex-col gap-3 max-h-[430px] overflow-y-auto">
          {!selectedAlert ? (
            <div
              className="flex-1 flex items-center justify-center text-[13px]"
              style={{ color: "var(--text-secondary)" }}
            >
              Select an alert to inspect details
            </div>
          ) : (
            <>
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  {selectedAlert.exe_path && (
                    <AppIcon
                      exePath={selectedAlert.exe_path}
                      name={selectedAlert.app_name ?? "App"}
                      size={32}
                    />
                  )}
                  <div className="min-w-0">
                    <h3 className="text-[15px] font-semibold leading-snug">
                      {selectedAlert.title}
                    </h3>
                    <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                      {new Date(selectedAlert.created_at * 1000).toLocaleString()} ·{" "}
                      {selectedAlert.severity.toUpperCase()}
                    </p>
                  </div>
                </div>
              </div>

              <p className="text-[13px] leading-relaxed">{selectedAlert.body}</p>

              {(selectedAlert.exe_path || selectedData.exe_path) && (
                <div className="glass-subtle rounded-xl px-3.5 py-2.5 text-[12px] break-all">
                  <span style={{ color: "var(--text-secondary)" }}>Executable: </span>
                  <span className="font-mono">
                    {selectedAlert.exe_path ?? selectedData.exe_path}
                  </span>
                </div>
              )}

              {selectedData.hosts && selectedData.hosts.length > 0 && (
                <div className="flex flex-col gap-1.5">
                  <div className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                    Destinations
                  </div>
                  <div className="flex flex-col gap-1">
                    {selectedData.hosts.map((h) => (
                      <div
                        key={h.host}
                        className="glass-subtle rounded-lg px-3 py-1.5 text-[12px] flex items-center justify-between gap-2"
                      >
                        <span className="flex items-center gap-2 truncate">
                          {h.country_code && <CountryFlag code={h.country_code} />}
                          <span className="truncate">{h.host}</span>
                        </span>
                        {typeof h.bytes === "number" && (
                          <span className="tabular-nums" style={{ color: "var(--text-secondary)" }}>
                            {formatBytes(h.bytes)}
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {selectedData.domains && selectedData.domains.length > 0 && (
                <div className="flex flex-col gap-1.5">
                  <div className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                    New domains ({selectedData.domains.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5 max-h-36 overflow-y-auto">
                    {selectedData.domains.map((d) => (
                      <span key={d} className="glass-subtle px-2.5 py-1 rounded-md text-[12px]">
                        {d}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {selectedAlert.kind === "spike" && (
                <SpikeMiniChart
                  appId={selectedAlert.app_id}
                  centerTs={selectedData.peak_at ?? selectedAlert.created_at}
                />
              )}

              <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[var(--glass-border)]">
                {selectedAlert.read_at === null && (
                  <button
                    type="button"
                    disabled={busyId === selectedAlert.id}
                    onClick={() => handleMarkRead(selectedAlert.id)}
                    className="px-3 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
                  >
                    Mark read
                  </button>
                )}
                <button
                  type="button"
                  disabled={busyId === selectedAlert.id}
                  onClick={() => handleDismiss(selectedAlert.id)}
                  className="px-3 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
                >
                  Dismiss
                </button>
                {selectedAlert.app_id !== null && (
                  <>
                    <button
                      type="button"
                      onClick={() => handleMuteApp(selectedAlert.app_id!)}
                      className="px-3 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
                    >
                      Mute this app&apos;s alerts
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        const found = apps.find((a) => a.app_id === selectedAlert.app_id);
                        if (found) onOpenAppDetail(found);
                      }}
                      className="px-3 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer"
                      style={{
                        backgroundColor: "var(--accent)",
                        color: "var(--on-accent)",
                      }}
                    >
                      Open app detail
                    </button>
                    {selectedAlert.kind === "first-app" &&
                      (() => {
                        const appBlocks = fwRules.filter(
                          (r) =>
                            r.app_id === selectedAlert.app_id &&
                            r.enabled &&
                            r.action === "block",
                        );
                        if (appBlocks.length > 0) {
                          return (
                            <span
                              className="px-2.5 py-1 rounded-full text-[11px] font-medium"
                              style={{
                                backgroundColor:
                                  "color-mix(in srgb, var(--status-err) 18%, transparent)",
                                color: "var(--status-err)",
                              }}
                            >
                              Blocked ({appBlocks.map((r) => r.direction).join("/")})
                            </span>
                          );
                        }
                        const exe = selectedAlert.exe_path ?? selectedData.exe_path ?? "";
                        const refusal = getBlockRefusal(exe);
                        if (refusal) {
                          return (
                            <span
                              title={refusal}
                              className="px-2.5 py-1 rounded-lg text-[11px] opacity-60 glass-subtle"
                            >
                              Protected
                            </span>
                          );
                        }
                        return (
                          <>
                            <button
                              type="button"
                              onClick={() =>
                                setBlockPrompt({
                                  appId: selectedAlert.app_id!,
                                  appName: selectedAlert.app_name ?? "App",
                                  exePath: exe,
                                  direction: "out",
                                })
                              }
                              className="px-3 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer"
                              style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
                            >
                              Block outbound
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setBlockPrompt({
                                  appId: selectedAlert.app_id!,
                                  appName: selectedAlert.app_name ?? "App",
                                  exePath: exe,
                                  direction: "both",
                                })
                              }
                              className="px-3 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
                              style={{ color: "var(--status-err)" }}
                            >
                              Block both
                            </button>
                          </>
                        );
                      })()}
                  </>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {blockPrompt && (
        <BlockConfirmModal
          appName={blockPrompt.appName}
          exePath={blockPrompt.exePath}
          initialDirection={blockPrompt.direction}
          onCancel={() => setBlockPrompt(null)}
          onConfirm={async (direction, duration) => {
            if (direction === "out" || direction === "both") {
              await invoke("create_firewall_rule", {
                appId: blockPrompt.appId,
                direction: "out",
                action: "block",
                duration,
                source: "alert",
              });
            }
            if (direction === "in" || direction === "both") {
              await invoke("create_firewall_rule", {
                appId: blockPrompt.appId,
                direction: "in",
                action: "block",
                duration,
                source: "alert",
              });
            }
            setBlockPrompt(null);
            onFirewallChanged();
          }}
        />
      )}
    </div>
  );
}
