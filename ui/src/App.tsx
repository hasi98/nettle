// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AlertsResponse,
  AppSummary,
  AwaySummary,
  ConnectionStateEvent,
  FirewallStatus,
  FwLogRow,
  FwRuleRow,
  LiveTick,
  ServiceStatus,
  UiSettings,
} from "./types";
import { TopBar, type NavTab } from "./components/TopBar";
import { GraphView } from "./components/GraphView";
import { AppsView } from "./components/AppsView";
import { AppDetailView } from "./components/AppDetailView";
import { ConnectionsView } from "./components/ConnectionsView";
import { UsageView } from "./components/UsageView";
import { FirewallView } from "./components/FirewallView";
import { AlertsView } from "./components/AlertsView";
import { SettingsView } from "./components/SettingsView";
import { TrayPopupView } from "./components/TrayPopupView";

function resolveIsDark(mode: UiSettings["theme"]): boolean {
  if (mode === "dark") return true;
  if (mode === "light") return false;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function App() {
  const isTrayPopup =
    new URLSearchParams(window.location.search).get("view") === "tray";

  if (isTrayPopup) {
    return <TrayPopupView />;
  }

  return <MainApp />;
}

function MainApp() {
  const [activeTab, setActiveTab] = useState<NavTab>("graph");
  const [selectedApp, setSelectedApp] = useState<AppSummary | null>(null);
  const [connState, setConnState] = useState<ConnectionStateEvent>({
    kind: "service_not_running",
    message: "Connecting to Nettle service...",
  });
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [latestTick, setLatestTick] = useState<LiveTick | null>(null);
  const [demoMode, setDemoMode] = useState(false);

  const [windowActive, setWindowActive] = useState(true);
  const [trayPaused, setTrayPaused] = useState(false);
  const paused = !windowActive || trayPaused;

  const [settings, setSettings] = useState<UiSettings>({
    theme: "dark",
    reduce_transparency: false,
    window_vibrancy: false,
    reverse_dns_enabled: true,
    geoip_auto_download: true,
    autostart_prompted: true,
  });
  const [osReduceTransparency, setOsReduceTransparency] = useState(false);
  const [alertsResp, setAlertsResp] = useState<AlertsResponse | null>(null);
  const [awaySummary, setAwaySummary] = useState<AwaySummary | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<number | null>(null);
  const [showAutostartPrompt, setShowAutostartPrompt] = useState(false);
  const [fwStatus, setFwStatus] = useState<FirewallStatus | null>(null);
  const [fwRules, setFwRules] = useState<FwRuleRow[]>([]);
  const [fwLogs, setFwLogs] = useState<FwLogRow[]>([]);

  const isDark = resolveIsDark(settings.theme);
  const themeKey = isDark ? "dark" : "light";

  useEffect(() => {
    document.body.classList.add("nettle-app-bg");
    if (isDark) {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", "light");
    }

    const effectiveReduce = settings.reduce_transparency || osReduceTransparency;
    document.documentElement.classList.toggle("reduce-transparency", effectiveReduce);
  }, [isDark, settings.reduce_transparency, osReduceTransparency]);

  useEffect(() => {
    invoke<UiSettings>("get_ui_settings")
      .then((s) => {
        setSettings(s);
        if (!s.autostart_prompted) {
          setShowAutostartPrompt(true);
        }
      })
      .catch(() => {});
    invoke<boolean>("get_os_reduce_transparency")
      .then(setOsReduceTransparency)
      .catch(() => {});
    invoke<boolean>("is_demo_mode").then(setDemoMode).catch(() => {});
    invoke<AwaySummary | null>("record_ui_seen", { recordOnly: false })
      .then((away) => {
        if (away) setAwaySummary(away);
      })
      .catch(() => {});
  }, []);

  const refreshFirewall = useCallback(async () => {
    try {
      const [fst, fr, fl] = await Promise.all([
        invoke<FirewallStatus>("get_firewall_status"),
        invoke<FwRuleRow[]>("get_firewall_rules"),
        invoke<FwLogRow[]>("get_firewall_log"),
      ]);
      setFwStatus(fst);
      setFwRules(fr);
      setFwLogs(fl);
    } catch {
      // ignore if service not running
    }
  }, []);

  const refreshSnapshots = useCallback(async () => {
    try {
      const [s, a, al] = await Promise.all([
        invoke<ServiceStatus>("get_service_status"),
        invoke<AppSummary[]>("get_apps"),
        invoke<AlertsResponse>("get_alerts", {}),
      ]);
      setStatus(s);
      setApps(a);
      setAlertsResp(al);
      setConnState({ kind: "connected" });
      void refreshFirewall();
    } catch {
      // Connection-state listener updates the banner.
    }
  }, [refreshFirewall]);

  useEffect(() => {
    refreshSnapshots();

    const unlistenConn = listen<ConnectionStateEvent>(
      "nettle:connection-state",
      (ev) => {
        setConnState(ev.payload);
        if (ev.payload.kind === "connected") {
          refreshSnapshots();
        }
      },
    );

    const unlistenTick = listen<LiveTick>("nettle:live-tick", (ev) => {
      const tick = ev.payload;
      setConnState((prev) => (prev.kind === "connected" ? prev : { kind: "connected" }));
      setLatestTick(tick);
      setApps((prev) => {
        const byExe = new Map<string, AppSummary>();
        for (const row of prev) {
          byExe.set(row.exe_path, { ...row, down_bps: 0, up_bps: 0 });
        }
        for (const liveApp of tick.apps) {
          const existing = byExe.get(liveApp.exe_path);
          if (existing) {
            existing.down_bps = liveApp.down_bps;
            existing.up_bps = liveApp.up_bps;
            existing.today_bytes_down += liveApp.down_bps;
            existing.today_bytes_up += liveApp.up_bps;
          } else {
            byExe.set(liveApp.exe_path, {
              app_id: -1,
              name: liveApp.name,
              exe_path: liveApp.exe_path,
              today_bytes_down: liveApp.down_bps,
              today_bytes_up: liveApp.up_bps,
              down_bps: liveApp.down_bps,
              up_bps: liveApp.up_bps,
            });
          }
        }
        return Array.from(byExe.values());
      });
    });

    const unlistenActive = listen<boolean>("nettle:window-active", (ev) => {
      setWindowActive(ev.payload);
    });
    const unlistenPaused = listen<boolean>("nettle:live-paused", (ev) => {
      setTrayPaused(ev.payload);
    });
    const unlistenAlert = listen("nettle:alert-created", () => {
      invoke<AlertsResponse>("get_alerts", {})
        .then(setAlertsResp)
        .catch(() => {});
    });
    const unlistenAway = listen<AwaySummary>("nettle:away-summary", (ev) => {
      setAwaySummary(ev.payload);
    });
    const unlistenToastAlert = listen<number>("nettle:toast-alert-id", (ev) => {
      setSelectedAlertId(ev.payload);
      setActiveTab("alerts");
    });
    const unlistenFw = listen("nettle:firewall-changed", () => {
      void refreshFirewall();
    });

    const interval = setInterval(() => {
      if (!paused) {
        refreshSnapshots();
      }
    }, 10000);

    return () => {
      clearInterval(interval);
      unlistenConn.then((fn) => fn());
      unlistenTick.then((fn) => fn());
      unlistenActive.then((fn) => fn());
      unlistenPaused.then((fn) => fn());
      unlistenAlert.then((fn) => fn());
      unlistenAway.then((fn) => fn());
      unlistenToastAlert.then((fn) => fn());
      unlistenFw.then((fn) => fn());
    };
  }, [paused, refreshSnapshots, refreshFirewall]);

  const handleUpdateSettings = (next: UiSettings) => {
    setSettings(next);
    invoke("save_ui_settings", {
      settings: next,
      isDark: resolveIsDark(next.theme),
    }).catch(() => {});
  };

  const handleSelectApp = (app: AppSummary) => {
    setSelectedApp(app);
    setActiveTab("apps");
  };

  return (
    <div className="min-h-screen relative overflow-x-hidden antialiased">
      {/* Ambient blurred blobs for frosted glass depth */}
      <div className="fixed inset-0 pointer-events-none overflow-hidden" aria-hidden="true">
        <div
          className="absolute -top-32 -left-24 w-[520px] h-[520px] rounded-full blur-[120px]"
          style={{ backgroundColor: "var(--blob-1)" }}
        />
        <div
          className="absolute top-1/3 right-[-120px] w-[480px] h-[480px] rounded-full blur-[130px]"
          style={{ backgroundColor: "var(--blob-2)" }}
        />
        <div
          className="absolute -bottom-32 left-1/3 w-[440px] h-[440px] rounded-full blur-[120px]"
          style={{ backgroundColor: "var(--blob-3)" }}
        />
      </div>

      <div className="relative z-10 min-h-screen flex flex-col max-w-[1280px] mx-auto">
        <TopBar
          activeTab={activeTab}
          onSelectTab={(tab) => {
            setActiveTab(tab);
            setSelectedApp(null);
          }}
          connState={connState}
          status={status}
          fwStatus={fwStatus}
          demoMode={demoMode}
          unreadAlerts={alertsResp?.unread_count ?? 0}
        />

        <main className="flex-1 p-6 flex flex-col gap-5 min-h-0">
          {showAutostartPrompt && (
            <div className="glass-card rounded-xl px-5 py-3.5 flex items-center justify-between gap-4 flex-wrap">
              <div>
                <p className="text-[13px] font-semibold">Start Nettle at login?</p>
                <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                  Launch hidden in the system tray on sign-in so Windows alert notifications work
                  even when the window is closed.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setShowAutostartPrompt(false);
                    handleUpdateSettings({ ...settings, autostart_prompted: true });
                  }}
                  className="px-3 py-1.5 rounded-lg text-[12px] glass-subtle cursor-pointer"
                >
                  Not now
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowAutostartPrompt(false);
                    handleUpdateSettings({ ...settings, autostart_prompted: true });
                    invoke("set_autostart_enabled", { enabled: true }).catch(() => {});
                  }}
                  className="px-3 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer"
                  style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
                >
                  Enable (Recommended)
                </button>
              </div>
            </div>
          )}
          {!demoMode && connState.kind !== "connected" && (
            <div
              role="status"
              className="glass-card rounded-xl px-5 py-3.5 flex items-center justify-between gap-4"
              style={{
                borderColor:
                  connState.kind === "token_permission_error"
                    ? "var(--status-warn)"
                    : "var(--status-err)",
              }}
            >
              <div>
                <p className="text-[14px] font-semibold">
                  {connState.kind === "token_permission_error"
                    ? "API Token Permission Error"
                    : "Service not running"}
                </p>
                <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                  {connState.message} — retrying automatically in the background.
                </p>
              </div>
              <div className="flex items-center gap-2">
                {connState.kind === "service_not_running" && (
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        await invoke("start_local_service");
                        setTimeout(() => {
                          void refreshSnapshots();
                        }, 1500);
                      } catch {
                        // user cancelled UAC
                      }
                    }}
                    className="px-3 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer"
                    style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
                  >
                    Start Service
                  </button>
                )}
                <button
                  type="button"
                  onClick={refreshSnapshots}
                  className="px-3 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
                >
                  Retry now
                </button>
              </div>
            </div>
          )}

          {trayPaused && (
            <div className="glass-subtle rounded-xl px-4 py-2 text-[12px]" style={{ color: "var(--text-secondary)" }}>
              Live updates are paused from the system tray menu.
            </div>
          )}

          {activeTab === "graph" && (
            <GraphView
              apps={apps}
              latestTick={latestTick}
              paused={paused}
              connected={connState.kind === "connected" || demoMode}
              themeKey={themeKey}
              onSelectApp={handleSelectApp}
            />
          )}

          {activeTab === "apps" &&
            (selectedApp ? (
              <AppDetailView
                app={selectedApp}
                themeKey={themeKey}
                onBack={() => setSelectedApp(null)}
              />
            ) : (
              <AppsView
                apps={apps}
                rules={fwRules}
                onSelectApp={setSelectedApp}
                onFirewallChanged={refreshFirewall}
              />
            ))}

          {activeTab === "connections" && <ConnectionsView apps={apps} />}

          {activeTab === "usage" && <UsageView themeKey={themeKey} />}

          {activeTab === "firewall" && (
            <FirewallView
              fwStatus={fwStatus}
              rules={fwRules}
              logs={fwLogs}
              onRefresh={refreshFirewall}
            />
          )}

          {activeTab === "alerts" && (
            <AlertsView
              alertsResp={alertsResp}
              apps={apps}
              fwRules={fwRules}
              awaySummary={awaySummary}
              onDismissAway={() => setAwaySummary(null)}
              onRefreshAlerts={() => {
                invoke<AlertsResponse>("get_alerts", {})
                  .then(setAlertsResp)
                  .catch(() => {});
              }}
              onFirewallChanged={refreshFirewall}
              onOpenAppDetail={handleSelectApp}
              selectedAlertId={selectedAlertId}
              onSelectAlertId={setSelectedAlertId}
            />
          )}

          {activeTab === "settings" && (
            <SettingsView
              settings={settings}
              osReduceTransparency={osReduceTransparency}
              status={status}
              onUpdateSettings={handleUpdateSettings}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
