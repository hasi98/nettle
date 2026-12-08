// SPDX-License-Identifier: GPL-3.0-or-later

import { getCurrentWindow } from "@tauri-apps/api/window";
import type { ConnectionStateEvent, FirewallStatus, ServiceStatus } from "../types";
import { NettleLogo } from "./NettleLogo";

export type NavTab =
  | "graph"
  | "apps"
  | "connections"
  | "usage"
  | "firewall"
  | "alerts"
  | "settings";

const NAV_TABS: Array<{ id: NavTab; label: string }> = [
  { id: "graph", label: "Graph" },
  { id: "apps", label: "Apps" },
  { id: "connections", label: "Connections" },
  { id: "usage", label: "Usage" },
  { id: "firewall", label: "Firewall" },
  { id: "alerts", label: "Alerts" },
];

export function TopBar({
  activeTab,
  onSelectTab,
  connState,
  status,
  fwStatus,
  demoMode,
  unreadAlerts = 0,
}: {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  connState: ConnectionStateEvent;
  status: ServiceStatus | null;
  fwStatus?: FirewallStatus | null;
  demoMode: boolean;
  unreadAlerts?: number;
}) {
  const isConnected = connState.kind === "connected";
  const fwHasWarning =
    fwStatus != null &&
    (!fwStatus.backend_ok ||
      !fwStatus.active_profile_enabled ||
      fwStatus.third_party_firewalls.length > 0 ||
      fwStatus.gp_override ||
      fwStatus.drift.length > 0);
  const fwHealthy =
    fwStatus != null &&
    fwStatus.backend_ok &&
    fwStatus.active_profile_enabled &&
    fwStatus.third_party_firewalls.length === 0 &&
    !fwStatus.gp_override &&
    fwStatus.drift.length === 0;

  const statusLabel = demoMode
    ? "Demo mode"
    : !isConnected
      ? "Service not running"
      : !status?.capture_running
        ? "Connected (idle)"
        : fwStatus && !fwStatus.active_profile_enabled
          ? "Firewall off"
          : fwHasWarning
            ? "Firewall warning"
            : fwHealthy
              ? "Protected"
              : "Monitoring";

  const statusColor = demoMode
    ? "var(--status-ok)"
    : !isConnected
      ? "var(--status-err)"
      : fwHasWarning
        ? "var(--status-warn)"
        : "var(--status-ok)";

  return (
    <header
      data-tauri-drag-region
      className="glass-strip h-12 px-4 flex items-center justify-between sticky top-0 z-20 select-none"
    >
      <div data-tauri-drag-region className="flex items-center gap-2">
        <div
          data-tauri-drag-region
          className="w-6 h-6 rounded-md flex items-center justify-center"
          style={{
            backgroundColor: "color-mix(in srgb, var(--accent) 22%, transparent)",
            border: "1px solid color-mix(in srgb, var(--accent) 40%, transparent)",
            color: "var(--accent-text)",
          }}
        >
          <NettleLogo size={16} />
        </div>
        <span data-tauri-drag-region className="text-[14px] font-semibold tracking-tight">
          Nettle
        </span>
      </div>

      <nav
        aria-label="Primary navigation"
        className="flex items-center gap-1 p-0.5 rounded-[10px] glass-subtle"
      >
        {NAV_TABS.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => onSelectTab(tab.id)}
              aria-current={active ? "page" : undefined}
              className="px-2.5 py-1 rounded-[6px] text-[12px] font-medium transition-colors cursor-pointer"
              style={
                active
                  ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                  : { color: "var(--text-secondary)" }
              }
            >
              <span>{tab.label}</span>
              {tab.id === "alerts" && unreadAlerts > 0 && (
                <span
                  className="ml-1.5 inline-flex items-center justify-center min-w-[18px] h-[18px] px-1 rounded-full text-[11px] font-semibold tabular-nums"
                  style={{
                    backgroundColor: active
                      ? "color-mix(in srgb, var(--on-accent) 22%, transparent)"
                      : "color-mix(in srgb, var(--accent) 25%, transparent)",
                    color: active ? "var(--on-accent)" : "var(--accent-text)",
                  }}
                >
                  {unreadAlerts}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="flex items-center gap-2">
        <div
          className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium"
          style={{
            backgroundColor: `color-mix(in srgb, ${statusColor} 15%, transparent)`,
            border: `1px solid color-mix(in srgb, ${statusColor} 35%, transparent)`,
            color: statusColor,
          }}
        >
          <span
            className="w-1.5 h-1.5 rounded-full"
            style={{ backgroundColor: statusColor }}
          />
          <span>{statusLabel}</span>
        </div>

        <button
          type="button"
          aria-label="Settings"
          onClick={() => onSelectTab("settings")}
          className="w-8 h-8 rounded-full glass-subtle flex items-center justify-center cursor-pointer transition-colors"
          style={
            activeTab === "settings"
              ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
              : { color: "var(--text-secondary)" }
          }
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.41 1.11H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" />
          </svg>
        </button>

        <div className="flex items-center gap-1 pl-1.5 ml-0.5 border-l border-[var(--glass-border)]">
          <button
            type="button"
            aria-label="Minimize"
            title="Minimize"
            onClick={() => void getCurrentWindow().minimize()}
            className="w-7 h-7 rounded-md flex items-center justify-center hover:bg-white/10 transition-colors cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            <svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
              <path d="M2 6h8" strokeLinecap="round" />
            </svg>
          </button>
          <button
            type="button"
            aria-label="Close to tray"
            title="Hide to tray"
            onClick={() => void getCurrentWindow().close()}
            className="w-7 h-7 rounded-md flex items-center justify-center hover:bg-red-500/20 hover:text-red-400 transition-colors cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            <svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
              <path d="M2.5 2.5l7 7M9.5 2.5l-7 7" strokeLinecap="round" />
            </svg>
          </button>
        </div>
      </div>
    </header>
  );
}
