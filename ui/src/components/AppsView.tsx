// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, useState } from "react";
import type { AppSummary } from "../types";
import { formatBytes, formatRate } from "../utils/format";
import { AppIcon } from "./AppIcon";

type SortKey = "name" | "down" | "up" | "today";
type FilterChip = "all" | "active";

export function AppsView({
  apps,
  onSelectApp,
}: {
  apps: AppSummary[];
  onSelectApp: (app: AppSummary) => void;
}) {
  const [filter, setFilter] = useState<FilterChip>("all");
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("down");
  const [sortAsc, setSortAsc] = useState(false);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortAsc(!sortAsc);
    } else {
      setSortKey(key);
      setSortAsc(key === "name");
    }
  };

  const activeCount = useMemo(
    () => apps.filter((a) => a.down_bps + a.up_bps > 0).length,
    [apps],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps
      .filter((a) => {
        if (filter === "active" && a.down_bps + a.up_bps === 0) return false;
        if (!q) return true;
        return (
          a.name.toLowerCase().includes(q) || a.exe_path.toLowerCase().includes(q)
        );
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
  }, [apps, filter, search, sortKey, sortAsc]);

  const sortIndicator = (key: SortKey) =>
    sortKey === key ? (sortAsc ? " ↑" : " ↓") : "";

  return (
    <div className="flex flex-col gap-5">
      <section className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-2" role="group" aria-label="Filter applications">
          <button
            type="button"
            onClick={() => setFilter("all")}
            className="px-3.5 py-1.5 rounded-full text-[13px] font-medium cursor-pointer"
            style={
              filter === "all"
                ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                : {
                    backgroundColor: "var(--glass-subtle-bg)",
                    border: "1px solid var(--glass-border)",
                    color: "var(--text-secondary)",
                  }
            }
          >
            All ({apps.length})
          </button>
          <button
            type="button"
            onClick={() => setFilter("active")}
            className="px-3.5 py-1.5 rounded-full text-[13px] font-medium cursor-pointer"
            style={
              filter === "active"
                ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                : {
                    backgroundColor: "var(--glass-subtle-bg)",
                    border: "1px solid var(--glass-border)",
                    color: "var(--text-secondary)",
                  }
            }
          >
            Active now ({activeCount})
          </button>
        </div>

        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search applications..."
          aria-label="Search applications"
          className="w-72 px-3.5 py-2 rounded-lg text-[13px] glass-subtle focus:outline-none"
          style={{ color: "var(--text-primary)" }}
        />
      </section>

      <section className="glass-card rounded-2xl overflow-hidden">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b" style={{ borderColor: "var(--glass-border)" }}>
              <th className="px-5 py-3.5 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("name")} className="cursor-pointer">
                  Application{sortIndicator("name")}
                </button>
              </th>
              <th className="px-5 py-3.5 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("down")} className="cursor-pointer">
                  Download{sortIndicator("down")}
                </button>
              </th>
              <th className="px-5 py-3.5 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("up")} className="cursor-pointer">
                  Upload{sortIndicator("up")}
                </button>
              </th>
              <th className="px-5 py-3.5 text-[12px] font-medium text-right" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("today")} className="cursor-pointer">
                  Today total{sortIndicator("today")}
                </button>
              </th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-5 py-8 text-center text-[13px]" style={{ color: "var(--text-secondary)" }}>
                  No applications match the current filter.
                </td>
              </tr>
            ) : (
              filtered.map((app) => (
                <tr
                  key={app.exe_path}
                  onClick={() => onSelectApp(app)}
                  className="border-b cursor-pointer hover:bg-white/5 transition-colors"
                  style={{ borderColor: "var(--glass-border)" }}
                >
                  <td className="px-5 py-3.5">
                    <div className="flex items-center gap-3">
                      <AppIcon exePath={app.exe_path} name={app.name} size={34} />
                      <div className="min-w-0">
                        <div className="text-[14px] font-medium truncate">{app.name}</div>
                        <div className="text-[12px] truncate max-w-[420px]" style={{ color: "var(--text-secondary)" }}>
                          {app.exe_path}
                        </div>
                      </div>
                    </div>
                  </td>
                  <td className="px-5 py-3.5 text-[13px] tabular-nums">
                    {formatRate(app.down_bps)}
                  </td>
                  <td className="px-5 py-3.5 text-[13px] tabular-nums">
                    {formatRate(app.up_bps)}
                  </td>
                  <td className="px-5 py-3.5 text-[13px] tabular-nums text-right">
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
