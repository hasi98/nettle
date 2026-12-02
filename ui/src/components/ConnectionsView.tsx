// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { AppSummary, ConnectionRow } from "../types";
import { formatBytes, formatDateTime } from "../utils/format";

interface GlobalConnRow extends ConnectionRow {
  appName: string;
}

const PAGE_SIZE = 100;

export function ConnectionsView({ apps }: { apps: AppSummary[] }) {
  const [rows, setRows] = useState<GlobalConnRow[]>([]);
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

  const filtered = useMemo(() => {
    return rows.filter((r) => direction === "all" || r.direction === direction);
  }, [rows, direction]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const paged = useMemo(() => {
    const start = page * PAGE_SIZE;
    return filtered.slice(start, start + PAGE_SIZE);
  }, [filtered, page]);

  return (
    <div className="flex flex-col gap-5">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[20px] font-semibold">Recent connections (today)</h1>
          <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
            {loading ? "Loading..." : `${filtered.length} connection records`}
          </p>
        </div>

        <div className="flex items-center gap-3">
          <select
            aria-label="Filter by application"
            value={selectedAppId}
            onChange={(e) =>
              setSelectedAppId(
                e.target.value === "all" ? "all" : Number(e.target.value),
              )
            }
            className="px-3 py-1.5 rounded-lg text-[13px] glass-subtle"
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

          <div className="inline-flex items-center gap-1 p-1 rounded-[10px] glass-subtle">
            {(["all", "in", "out"] as const).map((dir) => (
              <button
                key={dir}
                type="button"
                onClick={() => {
                  setDirection(dir);
                  setPage(0);
                }}
                className="px-3 py-1 rounded-[6px] text-[12px] font-medium uppercase cursor-pointer"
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

      <section className="glass-card rounded-2xl overflow-hidden">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b" style={{ borderColor: "var(--glass-border)" }}>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Application
              </th>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Remote address
              </th>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Port
              </th>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Protocol
              </th>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Direction
              </th>
              <th className="px-5 py-3 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                Last seen
              </th>
              <th className="px-5 py-3 text-[12px] font-medium text-right" style={{ color: "var(--text-secondary)" }}>
                Bytes
              </th>
            </tr>
          </thead>
          <tbody>
            {paged.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-5 py-8 text-center text-[13px]" style={{ color: "var(--text-secondary)" }}>
                  {loading ? "Loading connections..." : "No connections found."}
                </td>
              </tr>
            ) : (
              paged.map((c) => (
                <tr key={`${c.app_id}-${c.id}`} className="border-b" style={{ borderColor: "var(--glass-border)" }}>
                  <td className="px-5 py-3 text-[13px] font-medium">{c.appName}</td>
                  <td className="px-5 py-3 text-[13px]">{c.remote_addr}</td>
                  <td className="px-5 py-3 text-[13px] tabular-nums">{c.remote_port}</td>
                  <td className="px-5 py-3 text-[13px] uppercase">{c.proto}</td>
                  <td className="px-5 py-3 text-[13px]">{c.direction}</td>
                  <td className="px-5 py-3 text-[12px]" style={{ color: "var(--text-secondary)" }}>
                    {formatDateTime(c.last_seen)}
                  </td>
                  <td className="px-5 py-3 text-[13px] tabular-nums text-right">
                    {formatBytes(c.bytes_down + c.bytes_up)}
                  </td>
                </tr>
              ))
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
    </div>
  );
}
