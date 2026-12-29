// SPDX-License-Identifier: GPL-3.0-or-later

import { ModeMenu } from "../networkMode";
import { isTauri } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type { ConnectionStateEvent, FirewallStatus, ServiceStatus } from "../types";
import { useMaximized } from "../utils/useMaximized";
import { NettleLogo } from "./NettleLogo";

export type NavTab = "traffic" | "protect" | "protection" | "connections" | "devices" | "remote" | "alerts";

const NAV_TABS: Array<{ id: NavTab; label: string }> = [
  { id: "traffic", label: "Traffic" },
  { id: "protect", label: "Firewall" },
  { id: "protection", label: "Protection" },
  { id: "connections", label: "Connections" },
  { id: "devices", label: "Devices" },
  { id: "remote", label: "Remote" },
  { id: "alerts", label: "Alerts" },
];

function TabIcon({ id }: { id: NavTab }) {
  switch (id) {
    case "traffic":
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
          <path d="M3 17l5-7 4 4 4-8 5 11H3z" strokeLinejoin="round" />
        </svg>
      );
    case "protect":
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
          <path d="M3 5h18v14H3zM3 9.7h18M3 14.3h18M9 5v4.7M15 9.7v4.6M9 14.3V19" strokeLinejoin="round" />
        </svg>
      );
    case "protection":
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
          <path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" strokeLinejoin="round" />
        </svg>
      );
    case "connections":
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
          <circle cx="6" cy="12" r="2.5" />
          <circle cx="18" cy="6" r="2.5" />
          <circle cx="18" cy="18" r="2.5" />
          <path d="M8.3 10.9l7.4-3.8M8.3 13.1l7.4 3.8" />
        </svg>
      );
    case "devices":
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
          <rect x="3" y="4" width="14" height="11" rx="2" /><path d="M7 19h7M10 15v4" />
          <rect x="17" y="10" width="5" height="11" rx="1" />
        </svg>
      );
    case "remote":
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
          <rect x="3" y="4" width="18" height="12" rx="2" /><path d="M8 20h8M12 16v4M10.5 7.5L8 10l2.5 2.5M13.5 7.5L16 10l-2.5 2.5" />
        </svg>
      );
    case "alerts":
      return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
          <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" strokeLinejoin="round" />
          <path d="M13.73 21a2 2 0 0 1-3.46 0" strokeLinecap="round" />
        </svg>
      );
  }
}

export function TopBar({
  activeTab,
  onSelectTab,
  onOpenSettings,
  onOpenUpdates,
  connState,
  checkingConnection = false,
  status,
  fwStatus,
  demoMode,
  unreadAlerts = 0,
  waitingPrograms = 0,
  updateVersion = null,
}: {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  onOpenSettings: () => void;
  onOpenUpdates?: () => void;
  connState: ConnectionStateEvent;
  checkingConnection?: boolean;
  status: ServiceStatus | null;
  fwStatus?: FirewallStatus | null;
  demoMode: boolean;
  unreadAlerts?: number;
  /** New programs that wait for an answer. */
  waitingPrograms?: number;
  updateVersion?: string | null;
}) {
  const maximized = useMaximized();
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

  const statusLabel = checkingConnection ? "Connecting" : demoMode
    ? "Demo"
    : !isConnected
      ? "Offline"
      : !status?.capture_running
        ? "Idle"
        : fwStatus && !fwStatus.active_profile_enabled
          ? "FW Off"
          : fwHasWarning
            ? "Warning"
            : fwHealthy
              ? "Protected"
              : "Active";

  const statusColor = checkingConnection ? "var(--text-secondary)" : demoMode
    ? "var(--status-ok)"
    : !isConnected
      ? "var(--status-err)"
      : fwHasWarning
        ? "var(--status-warn)"
        : "var(--status-ok)";

  return (
    <header
      data-tauri-drag-region
      className="mast glass-strip h-12 px-3.5 flex items-center justify-between shrink-0 z-20 select-none"
    >
      {/* Left: Brand + compact state */}
      <div data-tauri-drag-region className="mast-brand flex items-center gap-2 min-w-[155px]">
        <div
          data-tauri-drag-region
          className="w-9 h-9 flex items-center justify-center shrink-0 overflow-hidden"
        >
          <div data-tauri-drag-region className="scale-[1.05] flex items-center justify-center">
            <NettleLogo size={34} />
          </div>
        </div>
        <div data-tauri-drag-region className="mast-name flex flex-col leading-tight">
          <span data-tauri-drag-region className="text-[12px] font-semibold tracking-tight">
            Nettle
          </span>
          <span
            data-tauri-drag-region
            className="mast-state text-[10px] inline-flex items-center gap-1"
            style={{ color: statusColor }}
          >
            <span className="w-1.5 h-1.5 rounded-full inline-block" style={{ backgroundColor: statusColor }} />
            {statusLabel}
          </span>
        </div>
        <ModeMenu />
      </div>

      {/* Center: Compact GlassWire-style icon + label tabs */}
      <nav aria-label="Primary navigation" className="flex items-center gap-1">
        {NAV_TABS.map((tab) => {
          const active = activeTab === tab.id;
          const badge = tab.id === "alerts" ? unreadAlerts : tab.id === "protection" ? waitingPrograms : 0;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => onSelectTab(tab.id)}
              aria-current={active ? "page" : undefined}
              className="relative px-3 py-1.5 rounded-md flex items-center gap-1.5 text-[11px] font-medium transition-colors cursor-pointer"
              style={
                active
                  ? {
                      backgroundColor: "color-mix(in srgb, var(--accent) 16%, transparent)",
                      color: "var(--accent-text)",
                    }
                  : { color: "var(--text-secondary)" }
              }
            >
              <TabIcon id={tab.id} />
              <span>{tab.label}</span>
              {badge > 0 && (
                <span
                  title={tab.id === "alerts" ? "Unread alerts" : "Programs that wait for your answer"}
                  className="inline-flex items-center justify-center min-w-[16px] h-4 px-1 rounded-full text-[9px] font-bold tabular-nums"
                  style={{
                    backgroundColor: "var(--status-err)",
                    color: "#fff",
                  }}
                >
                  {badge > 99 ? "99+" : badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Right: Update pill / Service start + Settings + Window Controls */}
      <div data-tauri-drag-region className="flex items-center justify-end gap-1.5 min-w-[155px]">
        {updateVersion && onOpenUpdates && (
          <button
            type="button"
            onClick={onOpenUpdates}
            title={`Nettle v${updateVersion} is available`}
            className="update-pill px-2 py-0.5 rounded-full text-[10px] font-semibold cursor-pointer whitespace-nowrap"
            style={{
              backgroundColor: "color-mix(in srgb, var(--accent) 20%, transparent)",
              border: "1px solid color-mix(in srgb, var(--accent) 45%, transparent)",
              color: "var(--accent-text)",
            }}
          >
            Update<span> v{updateVersion}</span>
          </button>
        )}


        <button
          type="button"
          aria-label="Settings"
          title="Settings"
          onClick={onOpenSettings}
          className="w-7 h-7 rounded-md flex items-center justify-center hover:bg-white/10 cursor-pointer transition-colors"
          style={{ color: "var(--text-secondary)" }}
        >
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" aria-hidden="true">
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.41 1.11H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" />
          </svg>
        </button>

        {isTauri() && <div className="flex items-center gap-0.5 pl-1 border-l border-[var(--glass-border)]">
          <button
            type="button"
            aria-label="Minimize"
            title="Minimize"
            onClick={() => void getCurrentWindow().minimize()}
            className="window-control w-6 h-6 rounded flex items-center justify-center transition-colors cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            <svg width="11" height="11" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
              <line x1="2" y1="6" x2="10" y2="6" />
            </svg>
          </button>
          <button
            type="button"
            aria-label={maximized ? "Restore" : "Maximize"}
            title={maximized ? "Restore" : "Maximize"}
            onClick={() => void getCurrentWindow().toggleMaximize()}
            className="window-control w-6 h-6 rounded flex items-center justify-center transition-colors cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            <svg width="11" height="11" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" aria-hidden="true">
              {maximized
                ? <><rect x="2" y="4" width="6" height="6" /><path d="M4.5 4V2H10v5.5H8" /></>
                : <rect x="2.5" y="2.5" width="7" height="7" />}
            </svg>
          </button>
          <button
            type="button"
            aria-label="Close to tray"
            title="Close to tray"
            onClick={() => void getCurrentWindow().close()}
            className="w-6 h-6 rounded flex items-center justify-center hover:bg-red-500/20 hover:text-red-400 transition-colors cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            <svg width="11" height="11" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
              <line x1="2.5" y1="2.5" x2="9.5" y2="9.5" />
              <line x1="9.5" y1="2.5" x2="2.5" y2="9.5" />
            </svg>
          </button>
        </div>}
      </div>
    </header>
  );
}
