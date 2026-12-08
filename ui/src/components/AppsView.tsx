// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { useMemo, useState } from "react";
import type { AppSummary, FwRuleRow } from "../types";
import { getBlockRefusal } from "../utils/firewall";
import { formatBytes, formatRate } from "../utils/format";
import { AppIcon } from "./AppIcon";
import { BlockConfirmModal, type BlockDirectionChoice } from "./BlockConfirmModal";

type SortKey = "name" | "down" | "up" | "today";
type FilterChip = "all" | "active";

export function AppsView({
  apps,
  rules,
  onSelectApp,
  onFirewallChanged,
}: {
  apps: AppSummary[];
  rules: FwRuleRow[];
  onSelectApp: (app: AppSummary) => void;
  onFirewallChanged: () => void;
}) {
  const [filter, setFilter] = useState<FilterChip>("all");
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("down");
  const [sortAsc, setSortAsc] = useState(false);
  const [modalApp, setModalApp] = useState<{
    app: AppSummary;
    direction: BlockDirectionChoice;
  } | null>(null);
  const [menuAppId, setMenuAppId] = useState<number | null>(null);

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
    <div className="flex flex-col gap-3">
      <section className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5" role="group" aria-label="Filter applications">
          <button
            type="button"
            onClick={() => setFilter("all")}
            className="px-3 py-1 rounded-full text-[12px] font-medium cursor-pointer"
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
            className="px-3 py-1 rounded-full text-[12px] font-medium cursor-pointer"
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
          className="w-64 px-3 py-1.5 rounded-lg text-[12px] glass-subtle focus:outline-none"
          style={{ color: "var(--text-primary)" }}
        />
      </section>

      <section className="glass-card rounded-2xl overflow-hidden">
        <table className="w-full table-fixed text-left border-collapse">
          <thead>
            <tr className="border-b" style={{ borderColor: "var(--glass-border)" }}>
              <th className="w-[45%] px-3.5 py-2.5 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("name")} className="cursor-pointer">
                  Application{sortIndicator("name")}
                </button>
              </th>
              <th className="w-[13%] px-3 py-2.5 text-[11px] font-medium whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("down")} className="cursor-pointer">
                  Download{sortIndicator("down")}
                </button>
              </th>
              <th className="w-[13%] px-3 py-2.5 text-[11px] font-medium whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("up")} className="cursor-pointer">
                  Upload{sortIndicator("up")}
                </button>
              </th>
              <th className="w-[14%] px-3 py-2.5 text-[11px] font-medium text-right whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                <button type="button" onClick={() => toggleSort("today")} className="cursor-pointer">
                  Today total{sortIndicator("today")}
                </button>
              </th>
              <th className="w-[15%] px-3.5 py-2.5 text-[11px] font-medium text-right whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                Firewall
              </th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-[12px]" style={{ color: "var(--text-secondary)" }}>
                  No applications match the current filter.
                </td>
              </tr>
            ) : (
              filtered.map((app) => {
                const refusal = getBlockRefusal(app.exe_path);
                const appBlocks = rules.filter(
                  (r) => r.app_id === app.app_id && r.enabled && r.action === "block",
                );
                const hasOut = appBlocks.some((r) => r.direction === "out");
                const hasIn = appBlocks.some((r) => r.direction === "in");
                const stateLabel =
                  hasOut && hasIn
                    ? "Blocked both"
                    : hasOut
                      ? "Blocked out"
                      : hasIn
                        ? "Blocked in"
                        : "Allowed";
                const isBlocked = hasOut || hasIn;

                return (
                  <tr
                    key={app.exe_path}
                    onClick={() => onSelectApp(app)}
                    className="border-b last:border-b-0 cursor-pointer hover:bg-white/5 transition-colors"
                    style={{ borderColor: "var(--glass-border)" }}
                  >
                    <td className="px-3.5 py-2.5">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <AppIcon exePath={app.exe_path} name={app.name} size={28} />
                        <div className="min-w-0 flex-1">
                          <div className="text-[13px] font-medium truncate">{app.name}</div>
                          <div className="text-[11px] truncate" style={{ color: "var(--text-secondary)" }}>
                            {app.exe_path}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-[12px] tabular-nums whitespace-nowrap">
                      {formatRate(app.down_bps)}
                    </td>
                    <td className="px-3 py-2.5 text-[12px] tabular-nums whitespace-nowrap">
                      {formatRate(app.up_bps)}
                    </td>
                    <td className="px-3 py-2.5 text-[12px] tabular-nums text-right whitespace-nowrap">
                      {formatBytes(app.today_bytes_down + app.today_bytes_up)}
                    </td>
                    <td
                      className="px-3.5 py-2.5 text-right relative whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {refusal ? (
                        <span
                          title={refusal}
                          className="inline-block px-2.5 py-0.5 rounded-full text-[11px] opacity-60 cursor-not-allowed glass-subtle whitespace-nowrap"
                        >
                          Protected
                        </span>
                      ) : app.app_id <= 0 ? (
                        <span
                          title="Waiting for app to flush to database"
                          className="inline-block px-2.5 py-0.5 rounded-full text-[11px] opacity-60 glass-subtle whitespace-nowrap"
                        >
                          Pending
                        </span>
                      ) : (
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() =>
                              setMenuAppId(menuAppId === app.app_id ? null : app.app_id)
                            }
                            className="px-2.5 py-0.5 rounded-full text-[11px] font-medium cursor-pointer whitespace-nowrap"
                            style={
                              isBlocked
                                ? {
                                    backgroundColor:
                                      "color-mix(in srgb, var(--status-err) 18%, transparent)",
                                    color: "var(--status-err)",
                                  }
                                : {
                                    backgroundColor:
                                      "color-mix(in srgb, var(--accent) 18%, transparent)",
                                    color: "var(--accent-text)",
                                  }
                            }
                          >
                            {stateLabel} ▾
                          </button>

                          {menuAppId === app.app_id && (
                            <div className="absolute right-5 top-11 z-30 glass-card rounded-xl p-1.5 min-w-[140px] flex flex-col gap-0.5 text-left text-[12px] shadow-lg">
                              <button
                                type="button"
                                onClick={() => {
                                  setMenuAppId(null);
                                  setModalApp({ app, direction: "out" });
                                }}
                                className="px-2.5 py-1.5 rounded-lg hover:bg-white/10 text-left cursor-pointer"
                              >
                                Block outbound
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setMenuAppId(null);
                                  setModalApp({ app, direction: "in" });
                                }}
                                className="px-2.5 py-1.5 rounded-lg hover:bg-white/10 text-left cursor-pointer"
                              >
                                Block inbound
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setMenuAppId(null);
                                  setModalApp({ app, direction: "both" });
                                }}
                                className="px-2.5 py-1.5 rounded-lg hover:bg-white/10 text-left cursor-pointer"
                              >
                                Block both
                              </button>
                              {isBlocked && (
                                <button
                                  type="button"
                                  onClick={async () => {
                                    setMenuAppId(null);
                                    for (const r of appBlocks) {
                                      await invoke("delete_firewall_rule", { id: r.id });
                                    }
                                    onFirewallChanged();
                                  }}
                                  className="px-2.5 py-1.5 rounded-lg hover:bg-white/10 text-left cursor-pointer"
                                  style={{ color: "var(--accent-text)" }}
                                >
                                  Allow (unblock)
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </section>

      {modalApp && (
        <BlockConfirmModal
          appName={modalApp.app.name}
          exePath={modalApp.app.exe_path}
          initialDirection={modalApp.direction}
          onCancel={() => setModalApp(null)}
          onConfirm={async (direction, duration) => {
            if (direction === "out" || direction === "both") {
              await invoke("create_firewall_rule", {
                appId: modalApp.app.app_id,
                direction: "out",
                action: "block",
                duration,
                source: "user",
              });
            }
            if (direction === "in" || direction === "both") {
              await invoke("create_firewall_rule", {
                appId: modalApp.app.app_id,
                direction: "in",
                action: "block",
                duration,
                source: "user",
              });
            }
            setModalApp(null);
            onFirewallChanged();
          }}
        />
      )}
    </div>
  );
}
