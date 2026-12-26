// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import type { ECharts } from "../charts";
import { useEffect, useMemo, useRef, useState } from "react";
import type {
  AlertKind,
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

type FilterChip = "all" | "unread" | "first-app" | "spike" | "new-hosts" | "data-plan" | "new-device";

const CHIPS: Array<{ id: FilterChip; label: string }> = [
  { id: "all", label: "All" },
  { id: "unread", label: "Unread" },
  { id: "first-app", label: "New apps" },
  { id: "spike", label: "Spikes" },
  { id: "new-hosts", label: "New hosts" },
  { id: "data-plan", label: "Data plan" },
  { id: "new-device", label: "Devices" },
];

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

function kindLabel(kind: AlertKind): string {
  switch (kind) {
    case "first-app":
      return "First network activity";
    case "spike":
      return "Bandwidth spike";
    case "new-hosts":
      return "New destinations";
    case "data-plan":
      return "Data plan limit";
    case "new-device":
      return "New device";
  }
}

function dayGroupLabel(epochSec: number): string {
  const d = new Date(epochSec * 1000);
  const now = new Date();
  const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startDay = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const diffDays = Math.round((startToday - startDay) / 86400000);
  if (diffDays === 0) return "Today";
  if (diffDays === 1) return "Yesterday";
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

function clockTime(epochSec: number): string {
  return new Date(epochSec * 1000).toLocaleTimeString([], {
    hour: "numeric",
    minute: "2-digit",
  });
}

function AlertBadge({ kind, severity }: { kind: AlertKind; severity: AlertRow["severity"] }) {
  if (kind === "first-app") {
    return (
      <span
        className="w-7 h-7 rounded-full flex items-center justify-center text-[8px] font-bold tracking-tight shrink-0"
        style={{ backgroundColor: "#4ea854", color: "#fff" }}
      >
        NEW
      </span>
    );
  }
  if (kind === "spike") {
    return (
      <span
        className="w-7 h-7 rounded-full flex items-center justify-center text-[11px] font-bold shrink-0"
        style={{
          backgroundColor: severity === "high" ? "var(--status-err)" : "var(--status-warn)",
          color: "#fff",
        }}
      >
        !
      </span>
    );
  }
  return (
    <span
      className="w-7 h-7 rounded-full flex items-center justify-center text-[8px] font-bold tracking-tight shrink-0"
      style={{ backgroundColor: "#5c7d99", color: "#fff" }}
    >
      HOST
    </span>
  );
}

function SpikeMiniChart({ appId, centerTs }: { appId: number | null; centerTs: number }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [usage, setUsage] = useState<UsageResponse | null>(null);

  useEffect(() => {
    let cancelled = false;
    invoke<UsageResponse>("get_usage", {
      from: centerTs - 1800,
      to: centerTs + 600,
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
    let disposed = false;
    let chart: ECharts | undefined;
    const onResize = () => chart?.resize();
    void import("../charts").then(echarts => {
    if (disposed || !ref.current) return;
    chart = echarts.init(ref.current);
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
    const textSecondary = cs.getPropertyValue("--axis-color").trim() || "#84928c";
    const accent = cs.getPropertyValue("--accent").trim() || "#5fa37a";
    const warn = cs.getPropertyValue("--status-warn").trim() || "#d4a359";

    chart.setOption({
      animation: false,
      grid: { left: 46, right: 10, top: 8, bottom: 20 },
      tooltip: { trigger: "axis", textStyle: { fontSize: 10 } },
      xAxis: { type: "category", data: labels, axisLabel: { color: textSecondary, fontSize: 9 } },
      yAxis: {
        type: "value",
        axisLabel: { color: textSecondary, fontSize: 9, formatter: (val: number) => `${formatBytes(val)}/s` },
        splitLine: { lineStyle: { color: "rgba(255,255,255,0.06)" } },
      },
      series: [
        { name: "Download", type: "line", smooth: true, showSymbol: false, data: downs, lineStyle: { color: accent, width: 1.5 }, areaStyle: { color: accent, opacity: 0.16 } },
        { name: "Upload", type: "line", smooth: true, showSymbol: false, data: ups, lineStyle: { color: warn, width: 1.5 }, areaStyle: { color: warn, opacity: 0.16 } },
      ],
    });
    window.addEventListener("resize", onResize);
    }).catch(() => {});
    return () => {
      disposed = true;
      window.removeEventListener("resize", onResize);
      chart?.dispose();
    };
  }, [usage]);

  return (
    <div className="glass-subtle rounded p-2">
      <div className="text-[10px] mb-1" style={{ color: "var(--text-secondary)" }}>
        Usage around event time
      </div>
      <div ref={ref} className="w-full h-28" />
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
  const [search, setSearch] = useState("");
  const [busyId, setBusyId] = useState<number | null>(null);
  const [markingAll, setMarkingAll] = useState(false);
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
    const q = search.trim().toLowerCase();
    return list.filter((a) => {
      if (filter === "unread" && a.read_at !== null) return false;
      if ((filter === "first-app" || filter === "spike" || filter === "new-hosts" || filter === "data-plan" || filter === "new-device") && a.kind !== filter) {
        return false;
      }
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.body.toLowerCase().includes(q) ||
        (a.app_name ?? "").toLowerCase().includes(q)
      );
    });
  }, [alertsResp, filter, search]);

  const groupedByDay = useMemo(() => {
    const groups: Array<{ label: string; items: AlertRow[] }> = [];
    const byLabel = new Map<string, AlertRow[]>();
    for (const a of filteredAlerts) {
      const label = dayGroupLabel(a.created_at);
      let bucket = byLabel.get(label);
      if (!bucket) {
        bucket = [];
        byLabel.set(label, bucket);
        groups.push({ label, items: bucket });
      }
      bucket.push(a);
    }
    return groups;
  }, [filteredAlerts]);

  const unreadIds = useMemo(
    () => (alertsResp?.alerts ?? []).filter((a) => a.read_at === null).map((a) => a.id),
    [alertsResp],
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

  const handleMarkAllRead = async () => {
    if (unreadIds.length === 0) return;
    setMarkingAll(true);
    try {
      await Promise.all(unreadIds.map((id) => invoke("mark_alert_read", { id })));
      onRefreshAlerts();
    } finally {
      setMarkingAll(false);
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

  return (
    <div className="flex-1 flex flex-col min-h-0">
      {/* Compact Ribbon */}
      <div
        className="h-11 px-4 border-b flex items-center justify-between gap-3 shrink-0"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}
      >
        <div className="flex items-center gap-1.5">
          {CHIPS.map((c) => {
            const active = filter === c.id;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => setFilter(c.id)}
                className="px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer transition-colors"
                style={
                  active
                    ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                    : { color: "var(--text-secondary)" }
                }
              >
                {c.label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={unreadIds.length === 0 || markingAll}
            onClick={handleMarkAllRead}
            className="px-2.5 py-1 rounded-full text-[11px] glass-subtle cursor-pointer disabled:opacity-45 hover:bg-white/10"
          >
            {markingAll ? "Marking..." : "Mark all as read"}
          </button>
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search..."
            aria-label="Search alerts"
            className="w-44 px-2.5 py-1 rounded-full text-[11px] glass-subtle focus:outline-none"
            style={{ color: "var(--text-primary)" }}
          />
        </div>
      </div>

      {/* Scrollable Timeline */}
      <div className="flex-1 min-h-0 overflow-y-auto px-4 py-3 flex flex-col gap-3">
        {learningActive && alertsResp && (
          <div
            className="rounded-md px-3 py-1.5 border text-[11px] flex items-center justify-between gap-3"
            style={{
              borderColor: "color-mix(in srgb, var(--accent) 35%, var(--glass-border))",
              backgroundColor: "color-mix(in srgb, var(--accent) 8%, transparent)",
            }}
          >
            <span>
              <strong style={{ color: "var(--accent-text)" }}>Learning normal traffic:</strong>{" "}
              <span style={{ color: "var(--text-secondary)" }}>
                new-host alerts are suppressed until{" "}
                {new Date(alertsResp.baseline_ends_at * 1000).toLocaleDateString()}.
              </span>
            </span>
          </div>
        )}

        {awaySummary && (
          <div className="glass-card rounded-md px-3.5 py-2.5 flex items-center justify-between gap-4 text-[11px]">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span className="font-semibold">While you were away:</span>
              <span>↓ {formatBytes(awaySummary.total_down)}</span>
              <span>↑ {formatBytes(awaySummary.total_up)}</span>
              <span>{awaySummary.new_apps_count} new apps</span>
              <span style={{ color: "var(--text-secondary)" }}>
                {awaySummary.alerts_high} high · {awaySummary.alerts_warning} warn ·{" "}
                {awaySummary.alerts_info} info
              </span>
            </div>
            <button
              type="button"
              onClick={onDismissAway}
              className="px-2 py-0.5 rounded glass-subtle cursor-pointer shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {groupedByDay.length === 0 ? (
          <div
            className="flex-1 flex flex-col items-center justify-center py-12 text-center gap-1"
            style={{ color: "var(--text-secondary)" }}
          >
            <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>
              No alerts
            </p>
            <p className="text-[11px] max-w-sm">
              Nettle stays quiet unless a new app connects, a known app hits new hosts, or a
              traffic spike occurs.
            </p>
          </div>
        ) : (
          groupedByDay.map((group) => (
            <section key={group.label} className="flex flex-col gap-1.5">
              <h2 className="text-[11px] font-medium px-0.5" style={{ color: "var(--text-secondary)" }}>
                {group.label}
              </h2>

              <div
                className="glass-card rounded-md overflow-hidden divide-y divide-[var(--glass-border)]"
                style={{ borderColor: "var(--glass-border)" }}
              >
                {group.items.map((a) => {
                  const isExpanded = selectedAlertId === a.id;
                  const unread = a.read_at === null;
                  const data = parseAlertData(a.data_json);
                  const previewHost = data.hosts?.[0];

                  return (
                    <div key={a.id} className="flex flex-col">
                      <button
                        type="button"
                        onClick={() => {
                          onSelectAlertId(isExpanded ? null : a.id);
                          if (unread) void handleMarkRead(a.id);
                        }}
                        className="w-full text-left px-3 py-2 flex items-center justify-between gap-3 row-hover cursor-pointer"
                      >
                        <div className="flex items-center gap-2.5 min-w-0 flex-1">
                          <span
                            className="w-1.5 h-1.5 rounded-full shrink-0"
                            style={{
                              backgroundColor: unread ? "var(--status-err)" : "transparent",
                            }}
                          />
                          <AlertBadge kind={a.kind} severity={a.severity} />
                          {a.exe_path && (
                            <AppIcon exePath={a.exe_path} name={a.app_name ?? "App"} size={18} />
                          )}
                          <div className="min-w-0 flex items-center gap-1.5 text-[12px] truncate">
                            <span className={unread ? "font-semibold truncate" : "font-medium truncate"}>
                              {a.title}
                            </span>
                            {previewHost && (
                              <span className="inline-flex items-center gap-1 text-[11px] shrink-0" style={{ color: "var(--text-secondary)" }}>
                                {previewHost.country_code && (
                                  <CountryFlag code={previewHost.country_code} />
                                )}
                                <span className="truncate max-w-[180px] xl:max-w-[420px]">{previewHost.host}</span>
                              </span>
                            )}
                          </div>
                        </div>

                        <div
                          className="flex flex-col items-end leading-tight shrink-0 text-[10px] tabular-nums"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          <span>{kindLabel(a.kind)}</span>
                          <span>{clockTime(a.created_at)}</span>
                        </div>
                      </button>

                      {/* Inline expanded details drawer */}
                      {isExpanded && (
                        <div
                          className="px-4 py-3 border-t flex flex-col gap-2.5 text-[11px]"
                          style={{
                            borderColor: "var(--glass-border)",
                            backgroundColor: "var(--glass-subtle-bg)",
                          }}
                        >
                          <p className="text-[12px]">{a.body}</p>

                          {(a.exe_path || data.exe_path) && (
                            <div className="font-mono text-[10px] break-all" style={{ color: "var(--text-secondary)" }}>
                              {a.exe_path ?? data.exe_path}
                            </div>
                          )}

                          {data.hosts && data.hosts.length > 0 && (
                            <div className="grid grid-cols-2 gap-1.5">
                              {data.hosts.map((h) => (
                                <div
                                  key={h.host}
                                  className="glass-subtle rounded px-2.5 py-1 flex items-center justify-between gap-2"
                                >
                                  <span className="flex items-center gap-1.5 min-w-0">
                                    {h.country_code && <CountryFlag code={h.country_code} />}
                                    <span className="truncate">{h.host}</span>
                                  </span>
                                  {typeof h.bytes === "number" && (
                                    <span className="tabular-nums shrink-0" style={{ color: "var(--text-secondary)" }}>
                                      {formatBytes(h.bytes)}
                                    </span>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}

                          {data.domains && data.domains.length > 0 && (
                            <div className="flex flex-wrap gap-1 max-h-24 overflow-y-auto">
                              {data.domains.map((d) => (
                                <span key={d} className="glass-subtle px-2 py-0.5 rounded text-[10px]">
                                  {d}
                                </span>
                              ))}
                            </div>
                          )}

                          {a.kind === "spike" && (
                            <SpikeMiniChart
                              appId={a.app_id}
                              centerTs={data.peak_at ?? a.created_at}
                            />
                          )}

                          <div className="flex flex-wrap items-center gap-1.5 pt-1">
                            <button
                              type="button"
                              disabled={busyId === a.id}
                              onClick={() => handleDismiss(a.id)}
                              className="px-2.5 py-1 rounded glass-subtle cursor-pointer hover:bg-white/10"
                            >
                              Dismiss
                            </button>
                            {a.app_id !== null && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => handleMuteApp(a.app_id!)}
                                  className="px-2.5 py-1 rounded glass-subtle cursor-pointer hover:bg-white/10"
                                >
                                  Mute app alerts
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    const found = apps.find((app) => app.app_id === a.app_id);
                                    if (found) onOpenAppDetail(found);
                                  }}
                                  className="px-2.5 py-1 rounded font-medium cursor-pointer"
                                  style={{
                                    backgroundColor: "var(--accent)",
                                    color: "var(--on-accent)",
                                  }}
                                >
                                  Inspect app
                                </button>
                                {a.kind === "first-app" &&
                                  (() => {
                                    const appBlocks = fwRules.filter(
                                      (r) => r.app_id === a.app_id && r.enabled && r.action === "block",
                                    );
                                    if (appBlocks.length > 0) {
                                      return (
                                        <span
                                          className="px-2 py-0.5 rounded font-medium"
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
                                    const exe = a.exe_path ?? data.exe_path ?? "";
                                    const refusal = getBlockRefusal(exe);
                                    if (refusal) {
                                      return (
                                        <span title={refusal} className="px-2 py-0.5 rounded opacity-60 glass-subtle">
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
                                              appId: a.app_id!,
                                              appName: a.app_name ?? "App",
                                              exePath: exe,
                                              direction: "out",
                                            })
                                          }
                                          className="px-2.5 py-1 rounded font-medium cursor-pointer"
                                          style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
                                        >
                                          Block outbound
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() =>
                                            setBlockPrompt({
                                              appId: a.app_id!,
                                              appName: a.app_name ?? "App",
                                              exePath: exe,
                                              direction: "both",
                                            })
                                          }
                                          className="px-2.5 py-1 rounded font-medium glass-subtle cursor-pointer"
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
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>
          ))
        )}
      </div>

      {blockPrompt && (
        <BlockConfirmModal
          appId={blockPrompt.appId}
          appName={blockPrompt.appName}
          exePath={blockPrompt.exePath}
          initialDirection={blockPrompt.direction}
          onCancel={() => setBlockPrompt(null)}
          onConfirm={async (direction, duration, selectedHelpers) => {
            const targets: Array<{ appId: number; exePath: string | null; appName: string | null }> = [
              { appId: blockPrompt.appId, exePath: null, appName: null },
              ...selectedHelpers.map((h) => ({
                appId: h.app_id ?? 0,
                exePath: h.exe_path,
                appName: h.name,
              })),
            ];
            for (const target of targets) {
              if (direction === "out" || direction === "both") {
                await invoke("create_firewall_rule", {
                  appId: target.appId,
                  exePath: target.exePath,
                  appName: target.appName,
                  direction: "out",
                  action: "block",
                  duration,
                  source: "alert",
                });
              }
              if (direction === "in" || direction === "both") {
                await invoke("create_firewall_rule", {
                  appId: target.appId,
                  exePath: target.exePath,
                  appName: target.appName,
                  direction: "in",
                  action: "block",
                  duration,
                  source: "alert",
                });
              }
            }
            setBlockPrompt(null);
            onFirewallChanged();
          }}
        />
      )}
    </div>
  );
}
