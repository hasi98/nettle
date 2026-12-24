// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { useEffect, useMemo, useState } from "react";
import type { AppSummary, ConnectionRow, GroupRow } from "../types";
import { formatBytes, formatDateTime } from "../utils/format";
import { CountryFlag } from "./CountryFlag";
import { ExportButton } from "./ExportButton";
import { connectionTargetKey } from "../utils/connectionTargets";
import { connectionsTable, groupsTable } from "../utils/exportTables";
import { useWindowVisibility } from "../utils/useWindowVisibility";

interface GlobalConnRow extends ConnectionRow {
  appName: string;
}

type GroupMode = "app" | "host" | "country" | "asn" | "port" | "protocol";

const GROUP_MODES: Array<{ key: GroupMode; label: string }> = [
  { key: "app", label: "All" },
  { key: "host", label: "Host" },
  { key: "country", label: "Country" },
  { key: "asn", label: "Network" },
  { key: "port", label: "Port" },
  { key: "protocol", label: "Protocol" },
];

const PAGE_SIZE = 100;

export function ConnectionsView({ apps }: { apps: AppSummary[] }) {
  const visible = useWindowVisibility();
  const [rows, setRows] = useState<GlobalConnRow[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [groupMode, setGroupMode] = useState<GroupMode>("app");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [revision, setRevision] = useState(0);
  const [groupState, setGroupState] = useState<"loading" | "ready" | "error">("loading");
  const [selectedAppId, setSelectedAppId] = useState<number | "all">("all");
  const [direction, setDirection] = useState<"all" | "in" | "out">("all");
  const [page, setPage] = useState(0);

  // Live rate updates replace the apps array every second. Only query again
  // when the selected application IDs or names actually change.
  const targetKey = connectionTargetKey(apps, selectedAppId);

  useEffect(() => {
    if (!visible) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const targetApps = JSON.parse(targetKey) as Array<Pick<AppSummary, "app_id" | "name">>;
    setRows([]);
    setLoadError(false);
    if (!targetApps.length) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setPage(0);
    // Show completed batches immediately and limit concurrent service queries.
    const load = async (initial: boolean) => {
      const merged: GlobalConnRow[] = [];
      let failures = 0;
      for (let i = 0; i < targetApps.length && !cancelled; i += 4) {
        const batches = await Promise.all(targetApps.slice(i, i + 4).map(async app => {
          try {
            const list = await invoke<ConnectionRow[]>("get_connections", { appId: app.app_id, day: null });
            return list.map(c => ({ ...c, appName: app.name }));
          } catch {
            failures++;
            return [];
          }
        }));
        if (cancelled) return;
        merged.push(...batches.flat());
        if (initial) setRows([...merged].sort((a, b) => b.last_seen - a.last_seen || b.id - a.id));
      }
      if (!cancelled) {
        if (!initial && failures < targetApps.length) {
          setRows([...merged].sort((a, b) => b.last_seen - a.last_seen || b.id - a.id));
        }
        setLoadError(failures > 0);
        setLoading(false);
        timer = setTimeout(() => void load(false), 15000);
      }
    };
    void load(true);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [targetKey, revision, visible]);

  useEffect(() => {
    if (!visible) return;
    if (groupMode === "app") {
      setGroups([]);
      return;
    }
    let cancelled = false;
    setGroups([]);
    setGroupState("loading");
    invoke<GroupRow[]>("get_groups", {
      by: groupMode,
      from: null,
      to: null,
      appId: selectedAppId === "all" ? null : selectedAppId,
    })
      .then((res) => {
        if (!cancelled) { setGroups(res); setGroupState("ready"); }
      })
      .catch(() => {
        if (!cancelled) { setGroups([]); setGroupState("error"); }
      });
    return () => {
      cancelled = true;
    };
  }, [groupMode, selectedAppId, revision, visible]);

  const filtered = useMemo(() => {
    return rows.filter((r) => direction === "all" || r.direction === direction);
  }, [rows, direction]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const paged = useMemo(() => {
    const start = page * PAGE_SIZE;
    return filtered.slice(start, start + PAGE_SIZE);
  }, [filtered, page]);

  const matchesGroup = (c: GlobalConnRow, key: string): boolean => {
    switch (groupMode) {
      case "host":
        return (c.domain ?? c.remote_addr) === key;
      case "country":
        return (c.country_code ?? "unknown") === key;
      case "asn":
        return (c.asn != null ? String(c.asn) : "unknown") === key;
      case "port":
        return String(c.remote_port) === key;
      case "protocol":
        return c.proto === key;
      default:
        return true;
    }
  };

  return (
    <div className="flex-1 flex flex-col min-h-0">
      {/* Compact Header Ribbon */}
      <div
        className="h-11 px-4 border-b flex items-center justify-between gap-3 shrink-0"
        style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}
      >
        <div className="flex items-center gap-2.5">
          <div className="inline-flex items-center p-0.5 rounded-md glass-subtle">
            {GROUP_MODES.map((g) => (
              <button
                key={g.key}
                type="button"
                onClick={() => {
                  setGroupMode(g.key);
                  setExpandedKey(null);
                }}
                className="px-2 py-0.5 rounded text-[11px] font-medium cursor-pointer whitespace-nowrap"
                style={
                  groupMode === g.key
                    ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                    : { color: "var(--text-secondary)" }
                }
              >
                {g.label}
              </button>
            ))}
          </div>

          <span className="text-[11px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
            {loading ? "Loading..." : `${filtered.length} today`}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label="Filter by application"
            value={selectedAppId}
            onChange={(e) =>
              setSelectedAppId(
                e.target.value === "all" ? "all" : Number(e.target.value),
              )
            }
            className="px-2 py-1 rounded text-[11px] glass-subtle max-w-[160px]"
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

          <div className="inline-flex items-center p-0.5 rounded-md glass-subtle">
            {(["all", "in", "out"] as const).map((dir) => (
              <button
                key={dir}
                type="button"
                onClick={() => {
                  setDirection(dir);
                  setPage(0);
                }}
                className="px-2 py-0.5 rounded text-[10px] font-medium uppercase cursor-pointer"
                style={
                  direction === dir
                    ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                    : { color: "var(--text-secondary)" }
                }
              >
                {dir}
              </button>
            ))}
          </div>
          <ExportButton
            kind="connections"
            table={() => groupMode === "app"
              ? connectionsTable(filtered, apps)
              : groupsTable(GROUP_MODES.find(g => g.key === groupMode)!.label, groups)}
            disabled={(groupMode === "app" ? filtered : groups).length === 0}
          />
        </div>
      </div>

      {loadError && (
        <div role="status" className="px-4 py-1 text-[11px]" style={{ color: "var(--text-secondary)" }}>
          Some connections couldn’t be loaded.{" "}
          <button type="button" className="underline cursor-pointer" onClick={() => setRevision(v => v + 1)}>Retry</button>
        </div>
      )}
      {/* Edge-to-edge Scrollable Table */}
      <div className="flex-1 min-h-0 overflow-y-auto">
        {groupMode !== "app" ? (
          <table className="w-full table-fixed text-left border-collapse">
            <thead className="sticky top-0 z-10 backdrop-blur-md" style={{ backgroundColor: "var(--glass-strip-bg)" }}>
              <tr className="border-b text-[11px] font-medium" style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}>
                <th className="w-[48%] xl:w-auto px-3.5 py-2">Group</th>
                <th className="w-[18%] xl:w-[210px] px-2.5 py-2">Country</th>
                <th className="w-[17%] xl:w-[170px] px-2.5 py-2">Connections</th>
                <th className="w-[17%] xl:w-[170px] px-3.5 py-2 text-right">Total bytes</th>
              </tr>
            </thead>
            <tbody>
              {groups.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    {groupState === "loading" ? "Loading groups…" : groupState === "error" ? (
                      <>Couldn’t load groups. <button type="button" className="underline cursor-pointer" onClick={() => setRevision(v => v + 1)}>Retry</button></>
                    ) : "No grouped data available."}
                  </td>
                </tr>
              ) : (
                groups.map((g) => {
                  const isExpanded = expandedKey === g.key;
                  const children = isExpanded
                    ? filtered.filter((c) => matchesGroup(c, g.key))
                    : [];
                  return (
                    <>
                      <tr
                        key={g.key}
                        onClick={() => setExpandedKey(isExpanded ? null : g.key)}
                        className="border-b cursor-pointer row-hover"
                        style={{ borderColor: "var(--glass-border)" }}
                      >
                        <td className="px-3.5 py-1.5 text-[12px] font-medium truncate">
                          {isExpanded ? "▾ " : "▸ "}
                          {g.label}
                        </td>
                        <td className="px-2.5 py-1.5">
                          <CountryFlag code={g.country_code} />
                        </td>
                        <td className="px-2.5 py-1.5 text-[11px] tabular-nums">
                          {g.connection_count}
                        </td>
                        <td className="px-3.5 py-1.5 text-[11px] tabular-nums text-right">
                          {formatBytes(g.bytes_down + g.bytes_up)}
                        </td>
                      </tr>
                      {isExpanded &&
                        children.slice(0, 50).map((c) => (
                          <tr
                            key={`exp-${g.key}-${c.app_id}-${c.id}`}
                            className="border-b"
                            style={{
                              borderColor: "var(--glass-border)",
                              backgroundColor: "var(--glass-subtle-bg)",
                            }}
                          >
                            <td className="pl-8 pr-3.5 py-1.5 text-[11px] truncate">
                              {c.appName} → {c.domain ?? c.remote_addr}
                            </td>
                            <td className="px-2.5 py-1.5 text-[11px]">
                              {c.service ?? c.remote_port} / {c.proto.toUpperCase()}
                            </td>
                            <td className="px-2.5 py-1.5 text-[11px] uppercase">{c.direction}</td>
                            <td className="px-3.5 py-1.5 text-[11px] tabular-nums text-right">
                              {formatBytes(c.bytes_down + c.bytes_up)}
                            </td>
                          </tr>
                        ))}
                    </>
                  );
                })
              )}
            </tbody>
          </table>
        ) : (
          <>
            <table className="w-full table-fixed text-left border-collapse">
              <thead className="sticky top-0 z-10 backdrop-blur-md" style={{ backgroundColor: "var(--glass-strip-bg)" }}>
                <tr className="border-b text-[11px] font-medium" style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}>
                  <th className="w-[15%] max-[961px]:w-[14%] px-3 py-2">Application</th>
                  <th className="w-[24%] max-[961px]:w-[22%] xl:w-auto px-2.5 py-2">Host / IP</th>
                  <th className="w-[9%] xl:w-[90px] px-2 py-2">Country</th>
                  <th className="w-[18%] max-[961px]:w-[17%] xl:w-[19%] px-2.5 py-2">Network</th>
                  <th className="w-[15%] xl:w-[215px] px-2 py-2 whitespace-nowrap">Service / Port</th>
                  <th className="w-[10%] max-[961px]:w-[11%] xl:w-[110px] px-2 py-2 whitespace-nowrap">Time</th>
                  <th className="w-[9%] max-[961px]:w-[12%] xl:w-[110px] px-3 py-2 text-right whitespace-nowrap">Bytes</th>
                </tr>
              </thead>
              <tbody>
                {paged.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {loading ? "Loading connections..." : "No connections to show. Check monitoring status and filters."}
                    </td>
                  </tr>
                ) : (
                  paged.map((c) => {
                    const hostDisplay = c.domain ?? c.remote_addr;
                    const shortTime = new Date(c.last_seen * 1000).toLocaleTimeString([], {
                      hour: "2-digit",
                      minute: "2-digit",
                      second: "2-digit",
                    });
                    return (
                      <tr
                        key={`${c.app_id}-${c.id}`}
                        className="border-b last:border-b-0 row-hover"
                        style={{ borderColor: "var(--glass-border)" }}
                      >
                        <td className="px-3 py-1.5 text-[11px] font-medium truncate" title={c.appName}>
                          {c.appName}
                        </td>
                        <td className="px-2.5 py-1.5 text-[11px]" title={c.remote_addr}>
                          <div className="flex items-center gap-1 min-w-0">
                            <span className="truncate">{hostDisplay}</span>
                            {c.domain_is_hint && (
                              <span
                                className="px-1 rounded text-[9px] glass-subtle shrink-0"
                                title="Resolved via reverse DNS (hint)"
                                style={{ color: "var(--text-secondary)" }}
                              >
                                hint
                              </span>
                            )}
                            <button
                              type="button"
                              onClick={() => navigator.clipboard?.writeText(c.remote_addr)}
                              className="text-[10px] opacity-55 hover:opacity-100 cursor-pointer shrink-0"
                              title={`Copy IP ${c.remote_addr}`}
                            >
                              ⧉
                            </button>
                          </div>
                        </td>
                        <td className="px-2 py-1.5 whitespace-nowrap">
                          <CountryFlag code={c.country_code} />
                        </td>
                        <td
                          className="px-2.5 py-1.5 text-[11px] truncate"
                          title={c.asn_org ?? "unknown"}
                          style={{ color: "var(--text-secondary)" }}
                        >
                          {c.asn_org ?? "unknown"}
                        </td>
                        <td className="px-2 py-1.5 text-[11px] tabular-nums whitespace-nowrap truncate">
                          <span className="flex items-center gap-1 min-w-0">
                            {c.likely_encrypted && (
                              <span title="Usually encrypted" aria-label="Usually encrypted">
                                🔒
                              </span>
                            )}
                            <span className="truncate">
                              {c.service ? `${c.service} (${c.remote_port})` : c.remote_port}
                            </span>
                            <span className="text-[9px] uppercase" style={{ color: "var(--text-secondary)" }}>
                              {c.proto}
                            </span>
                          </span>
                        </td>
                        <td
                          className="px-2 py-1.5 text-[10px] tabular-nums whitespace-nowrap"
                          title={formatDateTime(c.last_seen)}
                          style={{ color: "var(--text-secondary)" }}
                        >
                          {shortTime}
                        </td>
                        <td className="px-3 py-1.5 text-[11px] tabular-nums text-right whitespace-nowrap">
                          {formatBytes(c.bytes_down + c.bytes_up)}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>

            {filtered.length > PAGE_SIZE && (
              <div
                className="px-4 py-2 border-t flex items-center justify-between text-[11px]"
                style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}
              >
                <span>
                  Page {page + 1} of {totalPages}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={page === 0}
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                    className="px-2.5 py-0.5 rounded glass-subtle cursor-pointer disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={page + 1 >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                    className="px-2.5 py-0.5 rounded glass-subtle cursor-pointer disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
