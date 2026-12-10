// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { useEffect, useMemo, useRef, useState } from "react";
import type { AppSummary, ConnectionRow, FirewallStatus, FwLogRow, FwRuleRow } from "../types";
import { getBlockRefusal } from "../utils/firewall";
import { formatBytes, formatRate } from "../utils/format";
import { AppIcon } from "./AppIcon";
import { BlockConfirmModal, type BlockDirectionChoice } from "./BlockConfirmModal";

interface CloseConnectionsReport {
  matched_pids: number;
  attempted: number;
  closed: number;
  failed: number;
}

interface CreateRuleResult {
  rule: FwRuleRow;
  closed_connections: CloseConnectionsReport | null;
}

interface PostBlockWatch {
  appId: number;
  appName: string;
  baselineBytes: number;
  blockedAtSec: number;
  expiresAtMs: number;
}

type SubTab = "apps" | "rules";
type FilterChip = "all" | "active" | "blocked";
type SortKey = "name" | "down" | "up" | "today";

export function FirewallAppsView({
  apps,
  fwStatus,
  rules,
  logs,
  onSelectApp,
  onRefresh,
}: {
  apps: AppSummary[];
  fwStatus: FirewallStatus | null;
  rules: FwRuleRow[];
  logs: FwLogRow[];
  onSelectApp: (app: AppSummary) => void;
  onRefresh: () => void;
}) {
  const [subTab, setSubTab] = useState<SubTab>("apps");
  const [filter, setFilter] = useState<FilterChip>("all");
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("down");
  const [sortAsc, setSortAsc] = useState(false);
  const [showActiveGroup, setShowActiveGroup] = useState(true);
  const [showIdleGroup, setShowIdleGroup] = useState(true);

  const [modalApp, setModalApp] = useState<{
    app: AppSummary;
    direction: BlockDirectionChoice;
  } | null>(null);
  const [confirmPanic, setConfirmPanic] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [blockNotice, setBlockNotice] = useState<{ text: string; tone: "ok" | "warn" } | null>(null);
  const [postBlockWatch, setPostBlockWatch] = useState<PostBlockWatch | null>(null);
  const [leakWarning, setLeakWarning] = useState<{
    appName: string;
    bytesDelta: number;
    hosts: string[];
  } | null>(null);
  const [isHoveringTable, setIsHoveringTable] = useState(false);
  const frozenOrderRef = useRef<{ active: string[]; idle: string[] } | null>(null);

  useEffect(() => {
    if (!postBlockWatch) return;
    const remaining = postBlockWatch.expiresAtMs - Date.now();
    if (remaining <= 0) {
      setPostBlockWatch(null);
      return;
    }
    const timer = setTimeout(() => setPostBlockWatch(null), remaining);
    return () => clearTimeout(timer);
  }, [postBlockWatch]);

  useEffect(() => {
    if (!postBlockWatch || Date.now() > postBlockWatch.expiresAtMs) return;
    const target = apps.find((a) => a.app_id === postBlockWatch.appId);
    if (!target) return;
    const curBytes = target.today_bytes_down + target.today_bytes_up;
    const delta = curBytes - postBlockWatch.baselineBytes;
    if (delta <= 0) return;

    let cancelled = false;
    invoke<ConnectionRow[]>("get_connections", { appId: postBlockWatch.appId, day: null })
      .then((conns) => {
        if (cancelled) return;
        const activeAfter = conns.filter((c) => c.last_seen >= postBlockWatch.blockedAtSec);
        const hostSet = new Set<string>();
        for (const c of activeAfter) {
          hostSet.add(`${c.domain ?? c.remote_addr}:${c.remote_port}`);
          if (hostSet.size >= 6) break;
        }
        setLeakWarning({
          appName: postBlockWatch.appName,
          bytesDelta: delta,
          hosts: Array.from(hostSet),
        });
      })
      .catch(() => {
        if (!cancelled) {
          setLeakWarning({
            appName: postBlockWatch.appName,
            bytesDelta: delta,
            hosts: [],
          });
        }
      });

    return () => {
      cancelled = true;
    };
  }, [apps, postBlockWatch]);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortAsc(!sortAsc);
    else {
      setSortKey(key);
      setSortAsc(key === "name");
    }
  };

  const sortIndicator = (key: SortKey) =>
    sortKey === key ? (sortAsc ? " ↑" : " ↓") : "";

  const rulesByApp = useMemo(() => {
    const map = new Map<number, FwRuleRow[]>();
    for (const r of rules) {
      if (!r.enabled || r.action !== "block") continue;
      const list = map.get(r.app_id) ?? [];
      list.push(r);
      map.set(r.app_id, list);
    }
    return map;
  }, [rules]);

  const activeCount = useMemo(
    () => apps.filter((a) => a.down_bps + a.up_bps > 0).length,
    [apps],
  );
  const blockedAppCount = useMemo(
    () => apps.filter((a) => (rulesByApp.get(a.app_id)?.length ?? 0) > 0).length,
    [apps, rulesByApp],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps
      .filter((a) => {
        if (filter === "active" && a.down_bps + a.up_bps === 0) return false;
        if (filter === "blocked" && (rulesByApp.get(a.app_id)?.length ?? 0) === 0) return false;
        if (!q) return true;
        return a.name.toLowerCase().includes(q) || a.exe_path.toLowerCase().includes(q);
      })
      .sort((a, b) => {
        let cmp = 0;
        switch (sortKey) {
          case "name":
            cmp = a.name.localeCompare(b.name);
            break;
          case "down":
            cmp = a.down_bps - b.down_bps;
            break;
          case "up":
            cmp = a.up_bps - b.up_bps;
            break;
          case "today":
            cmp =
              a.today_bytes_down +
              a.today_bytes_up -
              (b.today_bytes_down + b.today_bytes_up);
            break;
        }
        return sortAsc ? cmp : -cmp;
      });
  }, [apps, filter, search, sortKey, sortAsc, rulesByApp]);

  const liveActiveRows = useMemo(
    () => filtered.filter((a) => a.down_bps + a.up_bps > 0),
    [filtered],
  );
  const liveIdleRows = useMemo(
    () => filtered.filter((a) => a.down_bps + a.up_bps === 0),
    [filtered],
  );

  // Reset frozen snapshot whenever filter/search/sort changes so explicit user actions apply immediately.
  useEffect(() => {
    frozenOrderRef.current = null;
  }, [filter, search, sortKey, sortAsc]);

  const isFrozen = isHoveringTable || modalApp !== null;
  if (!isFrozen || frozenOrderRef.current === null) {
    frozenOrderRef.current = {
      active: liveActiveRows.map((a) => a.exe_path),
      idle: liveIdleRows.map((a) => a.exe_path),
    };
  }

  const { activeRows, idleRows } = useMemo(() => {
    if (!isFrozen || !frozenOrderRef.current) {
      return { activeRows: liveActiveRows, idleRows: liveIdleRows };
    }
    const byExe = new Map(apps.map((a) => [a.exe_path, a]));
    const mapKeys = (keys: string[]) =>
      keys.map((k) => byExe.get(k)).filter((a): a is AppSummary => a !== undefined);
    return {
      activeRows: mapKeys(frozenOrderRef.current.active),
      idleRows: mapKeys(frozenOrderRef.current.idle),
    };
  }, [isFrozen, apps, liveActiveRows, liveIdleRows]);

  const hasWarning =
    fwStatus &&
    (!fwStatus.backend_ok ||
      !fwStatus.active_profile_enabled ||
      fwStatus.third_party_firewalls.length > 0 ||
      fwStatus.gp_override ||
      fwStatus.drift.length > 0);

  const handleToggleRule = async (rule: FwRuleRow) => {
    setError(null);
    try {
      await invoke("set_firewall_rule_enabled", { id: rule.id, enabled: !rule.enabled });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleDeleteRule = async (id: number) => {
    setError(null);
    try {
      await invoke("delete_firewall_rule", { id });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleAdopt = async (winRuleName: string) => {
    setError(null);
    try {
      await invoke("adopt_drift_rule", { winRuleName });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleRemoveDrift = async (winRuleName: string) => {
    setError(null);
    try {
      await invoke("remove_drift_rule", { winRuleName });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handlePanic = async () => {
    setBusy(true);
    setError(null);
    try {
      await invoke("panic_firewall");
      setConfirmPanic(false);
      onRefresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const renderDirectionCell = (app: AppSummary, dir: "in" | "out") => {
    const refusal = getBlockRefusal(app.exe_path);
    if (refusal) {
      return (
        <span
          title={refusal}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] opacity-55 glass-subtle cursor-not-allowed whitespace-nowrap"
        >
          Protected
        </span>
      );
    }
    if (app.app_id <= 0) {
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded text-[10px] opacity-55 glass-subtle whitespace-nowrap">
          Pending
        </span>
      );
    }
    const dirRule = (rulesByApp.get(app.app_id) ?? []).find((r) => r.direction === dir);
    if (dirRule) {
      return (
        <button
          type="button"
          title={`Blocked ${dir === "in" ? "inbound" : "outbound"} — click to allow`}
          onClick={async (e) => {
            e.stopPropagation();
            await handleDeleteRule(dirRule.id);
          }}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-medium cursor-pointer whitespace-nowrap hover:brightness-110"
          style={{
            backgroundColor: "color-mix(in srgb, var(--status-err) 18%, transparent)",
            color: "var(--status-err)",
          }}
        >
          <span>Blocked</span>
          <span>✕</span>
        </button>
      );
    }
    return (
      <button
        type="button"
        title={`Allowed ${dir === "in" ? "inbound" : "outbound"} — click to block (defaults to both directions)`}
        onClick={(e) => {
          e.stopPropagation();
          setModalApp({ app, direction: "both" });
        }}
        className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-medium cursor-pointer whitespace-nowrap hover:brightness-110"
        style={{
          backgroundColor: "color-mix(in srgb, var(--accent) 16%, transparent)",
          color: "var(--accent-text)",
        }}
      >
        <span>Allowed</span>
        <span>✓</span>
      </button>
    );
  };

  const renderAppRow = (app: AppSummary) => (
    <tr
      key={app.exe_path}
      onClick={() => onSelectApp(app)}
      className="border-b last:border-b-0 cursor-pointer row-hover"
      style={{ borderColor: "var(--glass-border)" }}
    >
      <td className="px-3.5 py-1.5">
        <div className="flex items-center gap-2 min-w-0">
          <AppIcon exePath={app.exe_path} name={app.name} size={18} />
          <span className="text-[12px] font-medium truncate" title={app.exe_path}>
            {app.name}
          </span>
        </div>
      </td>
      <td className="px-2 py-1.5 whitespace-nowrap">{renderDirectionCell(app, "in")}</td>
      <td className="px-2 py-1.5 whitespace-nowrap">{renderDirectionCell(app, "out")}</td>
      <td className="px-2.5 py-1.5 text-[11px] tabular-nums whitespace-nowrap">
        {formatRate(app.down_bps)}
      </td>
      <td className="px-2.5 py-1.5 text-[11px] tabular-nums whitespace-nowrap">
        {formatRate(app.up_bps)}
      </td>
      <td className="px-3.5 py-1.5 text-[11px] tabular-nums text-right whitespace-nowrap">
        {formatBytes(app.today_bytes_down + app.today_bytes_up)}
      </td>
    </tr>
  );

  return (
    <div className="flex-1 flex flex-col min-h-0">
      {/* Compact Ribbon */}
      <div
        className="h-11 px-4 border-b flex items-center justify-between gap-3 shrink-0"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}
      >
        <div className="flex items-center gap-3">
          <div className="inline-flex items-center p-0.5 rounded-md glass-subtle">
            <button
              type="button"
              onClick={() => setSubTab("apps")}
              className="px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer"
              style={
                subTab === "apps"
                  ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                  : { color: "var(--text-secondary)" }
              }
            >
              Apps ({apps.length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab("rules")}
              className="px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer"
              style={
                subTab === "rules"
                  ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                  : { color: "var(--text-secondary)" }
              }
            >
              Rules &amp; Log ({rules.length})
            </button>
          </div>

          {subTab === "apps" && (
            <div className="inline-flex items-center gap-1 text-[11px] border-l pl-3" style={{ borderColor: "var(--glass-border)" }}>
              {(
                [
                  { id: "all", label: `All (${apps.length})` },
                  { id: "active", label: `Active (${activeCount})` },
                  { id: "blocked", label: `Blocked (${blockedAppCount})` },
                ] as const
              ).map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => setFilter(c.id)}
                  className="px-2 py-0.5 rounded-full cursor-pointer"
                  style={
                    filter === c.id
                      ? {
                          backgroundColor: "color-mix(in srgb, var(--accent) 18%, transparent)",
                          color: "var(--accent-text)",
                          fontWeight: 600,
                        }
                      : { color: "var(--text-secondary)" }
                  }
                >
                  {c.label}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          {subTab === "apps" && (
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search apps..."
              aria-label="Search applications"
              className="w-48 px-2.5 py-1 rounded-full text-[11px] glass-subtle focus:outline-none"
              style={{ color: "var(--text-primary)" }}
            />
          )}
          <button
            type="button"
            onClick={() => setConfirmPanic(true)}
            className="px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer whitespace-nowrap glass-subtle hover:bg-red-500/15"
            style={{ color: "var(--status-err)" }}
          >
            Clear all rules
          </button>
        </div>
      </div>

      {/* Warnings / Drift Banner */}
      {hasWarning && fwStatus && (
        <div
          className="px-4 py-2 border-b text-[11px] flex flex-col gap-1 shrink-0"
          style={{
            borderColor: "var(--glass-border)",
            backgroundColor: "color-mix(in srgb, var(--status-warn) 10%, transparent)",
          }}
        >
          {!fwStatus.active_profile_enabled && (
            <div style={{ color: "var(--status-warn)" }}>
              Windows Firewall is OFF for the active profile; Nettle rules have no effect until enabled.
            </div>
          )}
          {fwStatus.third_party_firewalls.length > 0 && (
            <div style={{ color: "var(--status-warn)" }}>
              Third-party firewall detected ({fwStatus.third_party_firewalls.join(", ")}).
            </div>
          )}
          {fwStatus.gp_override && (
            <div style={{ color: "var(--status-warn)" }}>
              Group Policy overrides local Windows Firewall rules.
            </div>
          )}
          {fwStatus.last_error && (
            <div style={{ color: "var(--status-err)" }}>
              Firewall backend error: {fwStatus.last_error}
            </div>
          )}
          {fwStatus.drift.map((d) => (
            <div key={d.win_rule_name} className="flex items-center justify-between gap-2">
              <span className="truncate" style={{ color: "var(--status-warn)" }}>
                Drift: {d.win_rule_name} ({d.app_path}, {d.direction} {d.action})
              </span>
              <span className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => handleAdopt(d.win_rule_name)}
                  className="px-2 py-0.5 rounded glass-subtle cursor-pointer"
                >
                  Adopt
                </button>
                <button
                  type="button"
                  onClick={() => handleRemoveDrift(d.win_rule_name)}
                  className="px-2 py-0.5 rounded cursor-pointer"
                  style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
                >
                  Remove
                </button>
              </span>
            </div>
          ))}
        </div>
      )}

      {blockNotice && (
        <div
          className="px-4 py-1.5 border-b text-[11px] flex items-center justify-between gap-2 shrink-0"
          style={{
            borderColor: "var(--glass-border)",
            backgroundColor:
              blockNotice.tone === "warn"
                ? "color-mix(in srgb, var(--status-warn) 10%, transparent)"
                : "color-mix(in srgb, var(--accent) 10%, transparent)",
            color: blockNotice.tone === "warn" ? "var(--status-warn)" : "var(--accent-text)",
          }}
        >
          <span>{blockNotice.text}</span>
          <button
            type="button"
            onClick={() => setBlockNotice(null)}
            className="text-[10px] opacity-75 hover:opacity-100 cursor-pointer"
          >
            ✕
          </button>
        </div>
      )}

      {leakWarning && (
        <div
          className="px-4 py-1.5 border-b text-[11px] flex items-center justify-between gap-2 shrink-0"
          style={{
            borderColor: "var(--glass-border)",
            backgroundColor: "color-mix(in srgb, var(--status-err) 12%, transparent)",
            color: "var(--status-err)",
          }}
        >
          <span className="truncate">
            Warning: {leakWarning.appName} still sent/received {formatBytes(leakWarning.bytesDelta)} within 10s of blocking
            {leakWarning.hosts.length > 0
              ? ` (${leakWarning.hosts.join(", ")})`
              : " (non-IPv4-TCP / UDP / QUIC flow may persist until restart)"}
            .
          </span>
          <button
            type="button"
            onClick={() => setLeakWarning(null)}
            className="text-[10px] opacity-75 hover:opacity-100 cursor-pointer shrink-0"
          >
            ✕
          </button>
        </div>
      )}

      {error && (
        <div
          className="px-4 py-1.5 border-b text-[11px]"
          style={{ borderColor: "var(--glass-border)", color: "var(--status-err)" }}
        >
          {error}
        </div>
      )}

      {/* Main Scrollable Table */}
      <div
        className="flex-1 min-h-0 overflow-y-auto"
        onMouseEnter={() => setIsHoveringTable(true)}
        onMouseLeave={() => setIsHoveringTable(false)}
      >
        {subTab === "apps" ? (
          <table className="w-full table-fixed text-left border-collapse">
            <thead
              className="sticky top-0 z-10 backdrop-blur-md"
              style={{ backgroundColor: "var(--glass-strip-bg)" }}
            >
              <tr
                className="border-b text-[11px] font-medium"
                style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}
              >
                <th className="w-[42%] px-3.5 py-2">
                  <button type="button" onClick={() => toggleSort("name")} className="cursor-pointer">
                    Apps{sortIndicator("name")}
                  </button>
                </th>
                <th className="w-[13%] px-2 py-2 whitespace-nowrap">In Connections</th>
                <th className="w-[13%] px-2 py-2 whitespace-nowrap">Out Connections</th>
                <th className="w-[10%] px-2.5 py-2 whitespace-nowrap">
                  <button type="button" onClick={() => toggleSort("down")} className="cursor-pointer">
                    ↓{sortIndicator("down")}
                  </button>
                </th>
                <th className="w-[10%] px-2.5 py-2 whitespace-nowrap">
                  <button type="button" onClick={() => toggleSort("up")} className="cursor-pointer">
                    ↑{sortIndicator("up")}
                  </button>
                </th>
                <th className="w-[12%] px-3.5 py-2 text-right whitespace-nowrap">
                  <button type="button" onClick={() => toggleSort("today")} className="cursor-pointer">
                    Traffic{sortIndicator("today")}
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-8 text-center text-[11px]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    No applications match the current filter.
                  </td>
                </tr>
              ) : (
                <>
                  {activeRows.length > 0 && (
                    <>
                      <tr
                        className="border-b cursor-pointer"
                        style={{
                          borderColor: "var(--glass-border)",
                          backgroundColor: "var(--glass-subtle-bg)",
                        }}
                        onClick={() => setShowActiveGroup((v) => !v)}
                      >
                        <td colSpan={6} className="px-3.5 py-1.5 text-[11px] font-semibold">
                          {showActiveGroup ? "▾" : "▸"} Active Apps ({activeRows.length})
                        </td>
                      </tr>
                      {showActiveGroup && activeRows.map(renderAppRow)}
                    </>
                  )}
                  {idleRows.length > 0 && (
                    <>
                      <tr
                        className="border-b cursor-pointer"
                        style={{
                          borderColor: "var(--glass-border)",
                          backgroundColor: "var(--glass-subtle-bg)",
                        }}
                        onClick={() => setShowIdleGroup((v) => !v)}
                      >
                        <td colSpan={6} className="px-3.5 py-1.5 text-[11px] font-semibold">
                          {showIdleGroup ? "▾" : "▸"} Inactive / Earlier Today ({idleRows.length})
                        </td>
                      </tr>
                      {showIdleGroup && idleRows.map(renderAppRow)}
                    </>
                  )}
                </>
              )}
            </tbody>
          </table>
        ) : (
          <div className="flex flex-col">
            <table className="w-full table-fixed text-left border-collapse">
              <thead
                className="sticky top-0 z-10"
                style={{ backgroundColor: "var(--glass-strip-bg)" }}
              >
                <tr
                  className="border-b text-[11px] font-medium"
                  style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}
                >
                  <th className="w-[34%] px-3.5 py-2">Application</th>
                  <th className="w-[10%] px-2 py-2">Dir</th>
                  <th className="w-[10%] px-2 py-2">Action</th>
                  <th className="w-[11%] px-2 py-2">Source</th>
                  <th className="w-[17%] px-2 py-2">Expires</th>
                  <th className="w-[9%] px-2 py-2">Enabled</th>
                  <th className="w-[9%] px-3.5 py-2 text-right">Remove</th>
                </tr>
              </thead>
              <tbody>
                {rules.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="px-4 py-6 text-center text-[11px]"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      No firewall rules configured. Click Allowed in the Apps view to block an app.
                    </td>
                  </tr>
                ) : (
                  rules.map((r) => (
                    <tr
                      key={r.id}
                      className="border-b last:border-b-0 row-hover"
                      style={{ borderColor: "var(--glass-border)" }}
                    >
                      <td className="px-3.5 py-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <AppIcon exePath={r.exe_path} name={r.app_name} size={18} />
                          <div className="min-w-0">
                            <div className="text-[12px] font-medium truncate">
                              {r.app_name}
                              {r.exe_missing && (
                                <span
                                  className="ml-1.5 text-[10px] px-1 py-0.5 rounded"
                                  style={{
                                    backgroundColor:
                                      "color-mix(in srgb, var(--status-warn) 20%, transparent)",
                                    color: "var(--status-warn)",
                                  }}
                                >
                                  Exe missing
                                </span>
                              )}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-2 py-2 uppercase text-[11px]">{r.direction}</td>
                      <td className="px-2 py-2">
                        <span
                          className="px-2 py-0.5 rounded text-[10px] font-medium"
                          style={{
                            backgroundColor:
                              r.action === "block"
                                ? "color-mix(in srgb, var(--status-err) 18%, transparent)"
                                : "color-mix(in srgb, var(--accent) 18%, transparent)",
                            color: r.action === "block" ? "var(--status-err)" : "var(--accent-text)",
                          }}
                        >
                          {r.action}
                        </span>
                      </td>
                      <td className="px-2 py-2 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        {r.source}
                      </td>
                      <td className="px-2 py-2 text-[11px] truncate" style={{ color: "var(--text-secondary)" }}>
                        {r.expires_at ? new Date(r.expires_at * 1000).toLocaleString() : "Forever"}
                      </td>
                      <td className="px-2 py-2">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={r.enabled}
                          onClick={() => handleToggleRule(r)}
                          className="relative inline-flex h-4 w-7 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
                          style={{
                            backgroundColor: r.enabled ? "var(--accent)" : "var(--glass-subtle-bg)",
                            border: "1px solid var(--glass-border)",
                          }}
                        >
                          <span
                            className={`inline-block h-3 w-3 rounded-full bg-white shadow transition-transform ${
                              r.enabled ? "translate-x-3" : "translate-x-0"
                            }`}
                          />
                        </button>
                      </td>
                      <td className="px-3.5 py-2 text-right">
                        <button
                          type="button"
                          onClick={() => handleDeleteRule(r.id)}
                          className="px-2 py-0.5 rounded text-[10px] glass-subtle cursor-pointer hover:bg-white/10"
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>

            <div className="border-t p-3.5 flex flex-col gap-2" style={{ borderColor: "var(--glass-border)" }}>
              <h3 className="text-[11px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                Firewall Change Log ({logs.length})
              </h3>
              {logs.length === 0 ? (
                <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  No firewall changes recorded yet.
                </p>
              ) : (
                <div className="flex flex-col gap-1 text-[11px]">
                  {logs.slice(0, 50).map((l) => (
                    <div
                      key={l.id}
                      className="flex items-center justify-between gap-3 py-1 border-b last:border-b-0"
                      style={{ borderColor: "var(--glass-border)" }}
                    >
                      <span className="truncate">
                        <span className="font-semibold uppercase mr-2">{l.action}</span>
                        <span>{l.detail}</span>
                      </span>
                      <span className="shrink-0 tabular-nums text-[10px]" style={{ color: "var(--text-secondary)" }}>
                        {l.actor} · {new Date(l.ts * 1000).toLocaleString()}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {modalApp && (
        <BlockConfirmModal
          appId={modalApp.app.app_id}
          appName={modalApp.app.name}
          exePath={modalApp.app.exe_path}
          initialDirection={modalApp.direction}
          onCancel={() => setModalApp(null)}
          onConfirm={async (direction, duration, selectedHelpers) => {
            const targets: Array<{ appId: number; exePath: string | null; appName: string | null }> = [
              { appId: modalApp.app.app_id, exePath: null, appName: null },
              ...selectedHelpers.map((h) => ({
                appId: h.app_id ?? 0,
                exePath: h.exe_path,
                appName: h.name,
              })),
            ];
            const results: CreateRuleResult[] = [];
            for (const target of targets) {
              if (direction === "out" || direction === "both") {
                results.push(
                  await invoke<CreateRuleResult>("create_firewall_rule", {
                    appId: target.appId,
                    exePath: target.exePath,
                    appName: target.appName,
                    direction: "out",
                    action: "block",
                    duration,
                    source: "user",
                  }),
                );
              }
              if (direction === "in" || direction === "both") {
                results.push(
                  await invoke<CreateRuleResult>("create_firewall_rule", {
                    appId: target.appId,
                    exePath: target.exePath,
                    appName: target.appName,
                    direction: "in",
                    action: "block",
                    duration,
                    source: "user",
                  }),
                );
              }
            }

            const closedTotal = results.reduce(
              (sum, r) => sum + (r.closed_connections?.closed ?? 0),
              0,
            );
            const failedTotal = results.reduce(
              (sum, r) => sum + (r.closed_connections?.failed ?? 0),
              0,
            );
            const matchedPids = results.reduce(
              (max, r) => Math.max(max, r.closed_connections?.matched_pids ?? 0),
              0,
            );

            if (failedTotal > 0) {
              setBlockNotice({
                text: `Blocked ${modalApp.app.name}. Some connections may continue until the app restarts.`,
                tone: "warn",
              });
            } else if (closedTotal > 0 || matchedPids === 0) {
              setBlockNotice({
                text: `Blocked ${modalApp.app.name}. ${closedTotal} connection${closedTotal === 1 ? "" : "s"} closed.`,
                tone: "ok",
              });
            } else {
              setBlockNotice({
                text: `Blocked ${modalApp.app.name}. Some connections may continue until the app restarts.`,
                tone: "warn",
              });
            }

            setLeakWarning(null);
            setPostBlockWatch({
              appId: modalApp.app.app_id,
              appName: modalApp.app.name,
              baselineBytes: modalApp.app.today_bytes_down + modalApp.app.today_bytes_up,
              blockedAtSec: Math.floor(Date.now() / 1000),
              expiresAtMs: Date.now() + 10_000,
            });
            setModalApp(null);
            onRefresh();
          }}
        />
      )}

      {confirmPanic && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-sm p-4"
        >
          <div className="glass-card rounded-lg max-w-sm w-full p-5 flex flex-col gap-3">
            <h3 className="text-[13px] font-semibold">Remove all Nettle firewall rules?</h3>
            <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              This deletes every rule in the Windows Firewall &quot;Nettle&quot; group and clears
              Nettle&apos;s rule list. Windows rules outside Nettle remain untouched.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => setConfirmPanic(false)}
                className="px-3 py-1 rounded text-[11px] glass-subtle cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handlePanic}
                className="px-3 py-1 rounded text-[11px] font-semibold cursor-pointer"
                style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
              >
                {busy ? "Removing..." : "Remove all"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
