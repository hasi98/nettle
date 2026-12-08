// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { AppSummary, ConnectionRow, GroupRow } from "../types";
import { formatBytes, formatDateTime } from "../utils/format";
import { CountryFlag } from "./CountryFlag";

interface GlobalConnRow extends ConnectionRow {
  appName: string;
}

type GroupMode = "app" | "host" | "country" | "asn" | "port" | "protocol";

const GROUP_MODES: Array<{ key: GroupMode; label: string }> = [
  { key: "app", label: "App" },
  { key: "host", label: "Host" },
  { key: "country", label: "Country" },
  { key: "asn", label: "Network (ASN)" },
  { key: "port", label: "Port / Service" },
  { key: "protocol", label: "Protocol" },
];

const PAGE_SIZE = 100;

export function ConnectionsView({ apps }: { apps: AppSummary[] }) {
  const [rows, setRows] = useState<GlobalConnRow[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [groupMode, setGroupMode] = useState<GroupMode>("app");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [selectedAppId, setSelectedAppId] = useState<number | "all">("all");
  const [direction, setDirection] = useState<"all" | "in" | "out">("all");
  const [page, setPage] = useState(0);

  useEffect(() => {
    let cancelled = false;
    const targetApps =
      selectedAppId === "all"
        ? apps.filter((a) => a.app_id > 0).slice(0, 25)
        : apps.filter((a) => a.app_id === selectedAppId);

    if (targetApps.length === 0) {
      setRows([]);
      return;
    }

    setLoading(true);
    Promise.all(
      targetApps.map((app) =>
        invoke<ConnectionRow[]>("get_connections", {
          appId: app.app_id,
          day: null,
        })
          .then((list) =>
            list.map((c) => ({
              ...c,
              appName: app.name,
            })),
          )
          .catch(() => [] as GlobalConnRow[]),
      ),
    ).then((batches) => {
      if (cancelled) return;
      const merged = batches
        .flat()
        .sort((a, b) => b.last_seen - a.last_seen || b.id - a.id);
      setRows(merged);
      setPage(0);
      setLoading(false);
    });

    return () => {
      cancelled = true;
    };
  }, [apps, selectedAppId]);

  useEffect(() => {
    if (groupMode === "app") {
      setGroups([]);
      return;
    }
    let cancelled = false;
    invoke<GroupRow[]>("get_groups", {
      by: groupMode,
      from: null,
      to: null,
      appId: selectedAppId === "all" ? null : selectedAppId,
    })
      .then((res) => {
        if (!cancelled) setGroups(res);
      })
      .catch(() => {
        if (!cancelled) setGroups([]);
      });
    return () => {
      cancelled = true;
    };
  }, [groupMode, selectedAppId]);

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
    <div className="flex flex-col gap-3">
      <header className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-baseline gap-2.5">
          <h1 className="text-[15px] font-semibold">Recent connections (today)</h1>
          <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
            {loading ? "Loading..." : `${filtered.length} records`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-0.5 p-0.5 rounded-lg glass-subtle">
            {GROUP_MODES.map((g) => (
              <button
                key={g.key}
                type="button"
                onClick={() => {
                  setGroupMode(g.key);
                  setExpandedKey(null);
                }}
                className="px-2 py-1 rounded-[6px] text-[11px] font-medium cursor-pointer whitespace-nowrap"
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

          <select
            aria-label="Filter by application"
            value={selectedAppId}
            onChange={(e) =>
              setSelectedAppId(
                e.target.value === "all" ? "all" : Number(e.target.value),
              )
            }
            className="px-2.5 py-1 rounded-lg text-[11px] glass-subtle max-w-[160px]"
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

          <div className="inline-flex items-center gap-0.5 p-0.5 rounded-lg glass-subtle">
            {(["all", "in", "out"] as const).map((dir) => (
              <button
                key={dir}
                type="button"
                onClick={() => {
                  setDirection(dir);
                  setPage(0);
                }}
                className="px-2 py-1 rounded-[6px] text-[11px] font-medium uppercase cursor-pointer"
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
        </div>
      </header>

      {groupMode !== "app" ? (
        <section className="glass-card rounded-2xl overflow-hidden">
          <table className="w-full table-fixed text-left border-collapse">
            <thead>
              <tr className="border-b" style={{ borderColor: "var(--glass-border)" }}>
                <th className="w-[48%] px-3.5 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  Group
                </th>
                <th className="w-[18%] px-3 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  Country
                </th>
                <th className="w-[17%] px-3 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  Connections
                </th>
                <th className="w-[17%] px-3.5 py-2.5 text-[11px] font-medium text-right" style={{ color: "var(--text-secondary)" }}>
                  Total bytes
                </th>
              </tr>
            </thead>
            <tbody>
              {groups.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-5 py-8 text-center text-[13px]" style={{ color: "var(--text-secondary)" }}>
                    No grouped data available.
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
                        className="border-b cursor-pointer hover:bg-white/5"
                        style={{ borderColor: "var(--glass-border)" }}
                      >
                        <td className="px-5 py-3 text-[13px] font-medium">
                          {isExpanded ? "▾ " : "▸ "}
                          {g.label}
                        </td>
                        <td className="px-5 py-3">
                          <CountryFlag code={g.country_code} />
                        </td>
                        <td className="px-5 py-3 text-[13px] tabular-nums">
                          {g.connection_count}
                        </td>
                        <td className="px-5 py-3 text-[13px] tabular-nums text-right">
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
                            <td className="pl-10 pr-5 py-2 text-[12px]">
                              {c.appName} → {c.domain ?? c.remote_addr}
                            </td>
                            <td className="px-5 py-2 text-[12px]">
                              {c.service ?? c.remote_port} / {c.proto.toUpperCase()}
                            </td>
                            <td className="px-5 py-2 text-[12px]">{c.direction}</td>
                            <td className="px-5 py-2 text-[12px] tabular-nums text-right">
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
        </section>
      ) : (
        <section className="glass-card rounded-2xl overflow-hidden">
          <table className="w-full table-fixed text-left border-collapse">
            <thead>
              <tr className="border-b" style={{ borderColor: "var(--glass-border)" }}>
                <th className="w-[15%] px-3 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  Application
                </th>
                <th className="w-[24%] px-3 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  Host / IP
                </th>
                <th className="w-[9%] px-2 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  Country
                </th>
                <th className="w-[18%] px-3 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  Network
                </th>
                <th className="w-[15%] px-2.5 py-2.5 text-[11px] font-medium whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                  Service / Port
                </th>
                <th className="w-[10%] px-2 py-2.5 text-[11px] font-medium whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                  Last seen
                </th>
                <th className="w-[9%] px-3 py-2.5 text-[11px] font-medium text-right whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                  Bytes
                </th>
              </tr>
            </thead>
            <tbody>
              {paged.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center text-[12px]" style={{ color: "var(--text-secondary)" }}>
                    {loading ? "Loading connections..." : "No connections found."}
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
                      className="border-b last:border-b-0 hover:bg-white/5 transition-colors"
                      style={{ borderColor: "var(--glass-border)" }}
                    >
                      <td className="px-3 py-2 text-[12px] font-medium truncate" title={c.appName}>
                        {c.appName}
                      </td>
                      <td className="px-3 py-2 text-[12px]" title={c.remote_addr}>
                        <div className="flex items-center gap-1 min-w-0">
                          <span className="truncate">{hostDisplay}</span>
                          {c.domain_is_hint && (
                            <span
                              className="px-1 py-0.5 rounded text-[9px] glass-subtle shrink-0"
                              title="Resolved via reverse DNS (hint)"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              hint
                            </span>
                          )}
                          <button
                            type="button"
                            onClick={() => navigator.clipboard?.writeText(c.remote_addr)}
                            className="text-[11px] opacity-60 hover:opacity-100 cursor-pointer shrink-0"
                            title={`Copy IP ${c.remote_addr}`}
                          >
                            ⧉
                          </button>
                        </div>
                      </td>
                      <td className="px-2 py-2 whitespace-nowrap">
                        <CountryFlag code={c.country_code} />
                      </td>
                      <td className="px-3 py-2 text-[11px] truncate" title={c.asn_org ?? "unknown"} style={{ color: "var(--text-secondary)" }}>
                        {c.asn_org ?? "unknown"}
                      </td>
                      <td className="px-2.5 py-2 text-[12px] tabular-nums whitespace-nowrap truncate">
                        <span className="inline-flex items-center gap-1">
                          {c.likely_encrypted && (
                            <span title="Usually encrypted" aria-label="Usually encrypted">
                              🔒
                            </span>
                          )}
                          <span className="truncate">
                            {c.service ? `${c.service} (${c.remote_port})` : c.remote_port}
                          </span>
                          <span className="text-[10px] uppercase" style={{ color: "var(--text-secondary)" }}>
                            {c.proto}
                          </span>
                        </span>
                      </td>
                      <td
                        className="px-2 py-2 text-[11px] tabular-nums whitespace-nowrap"
                        title={formatDateTime(c.last_seen)}
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {shortTime}
                      </td>
                      <td className="px-3 py-2 text-[12px] tabular-nums text-right whitespace-nowrap">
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
              className="px-5 py-3 flex items-center justify-between text-[12px]"
              style={{ color: "var(--text-secondary)" }}
            >
              <span>
                Page {page + 1} of {totalPages}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page === 0}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  className="px-3 py-1 rounded glass-subtle cursor-pointer disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page + 1 >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                  className="px-3 py-1 rounded glass-subtle cursor-pointer disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
