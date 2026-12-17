// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke, isTauri } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { emit, listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useState } from "react";
import type {
  AlertRow,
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
  UpdateCheckResult,
} from "./types";

const EMPTY_ALERTS: AlertRow[] = [];
import { setUseBinaryUnits } from "./utils/format";
import { TopBar, type NavTab } from "./components/TopBar";
import { TrafficView } from "./components/TrafficView";
import { FirewallAppsView } from "./components/FirewallAppsView";
import { AppDetailView } from "./components/AppDetailView";
import { ConnectionsView } from "./components/ConnectionsView";
import { AlertsView } from "./components/AlertsView";
import { SettingsModal, type SettingsSection } from "./components/SettingsModal";
import { ToastPopupView } from "./components/ToastPopupView";
import { TrayPopupView } from "./components/TrayPopupView";

function resolveIsDark(mode: UiSettings["theme"]): boolean {
  if (mode === "dark") return true;
  if (mode === "light") return false;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

const preview = import.meta.env.DEV && !isTauri() && new URLSearchParams(location.search).has("preview");

export function App() {
  const viewParam = new URLSearchParams(window.location.search).get("view");
  if (viewParam === "tray") {
    return <TrayPopupView />;
  }
  if (viewParam === "toast") {
    return <ToastPopupView />;
  }

  if (viewParam === "settings" && isTauri()) return <SettingsWindow />;
  return <MainApp />;
}

function useAppearance(settings: UiSettings, osReduceTransparency: boolean) {
  const isDark = resolveIsDark(settings.theme);
  const accentColor = settings.accent_color ?? "emerald";
  const themeKey = `${isDark ? "dark" : "light"}-${accentColor}-${Boolean(settings.binary_units)}`;
  setUseBinaryUnits(Boolean(settings.binary_units));

  useEffect(() => {
    document.body.classList.add("nettle-app-bg");
    if (isDark) {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", "light");
    }
    document.documentElement.setAttribute("data-accent", accentColor);

    const effectiveReduce = settings.reduce_transparency || osReduceTransparency;
    document.documentElement.classList.toggle("reduce-transparency", effectiveReduce);
  }, [isDark, accentColor, settings.reduce_transparency, osReduceTransparency]);

  return themeKey;
}

function SettingsWindow() {
  const [settings, setSettings] = useState<UiSettings | null>(null);
  const [reduce, setReduce] = useState(false);
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [section] = useState<SettingsSection>(
    (new URLSearchParams(location.search).get("section") as SettingsSection) || "general"
  );
  const [error, setError] = useState("");
  useEffect(() => {
    invoke<UiSettings>("get_ui_settings").then(setSettings).catch(e => setError(String(e)));
    invoke<boolean>("get_os_reduce_transparency").then(setReduce).catch(() => {});
    invoke<ServiceStatus>("get_service_status").then(setStatus).catch(() => {});
    const changed = listen<UiSettings>("nettle:ui-settings-changed", e => setSettings(e.payload));
    return () => { void changed.then(fn => fn()); };
  }, []);
  if (!settings) return <div data-tauri-drag-region>{error || "Loading settings…"}</div>;
  return <DetachedSettings settings={settings} reduce={reduce} status={status} section={section} />;
}

function DetachedSettings({ settings, reduce, status, section }: {
  settings: UiSettings; reduce: boolean; status: ServiceStatus | null; section: SettingsSection;
}) {
  useAppearance(settings, reduce);
  const [update, setUpdate] = useState<UpdateCheckResult | null>(null);
  useEffect(() => {
    if (section === "updates" || settings.auto_check_updates) {
      invoke<UpdateCheckResult>("check_for_updates").then(setUpdate).catch(() => {});
    }
  }, [section, settings.auto_check_updates]);
  const [error, setError] = useState("");
  return <>
    <SettingsModal detached open initialSection={section}
      onClose={() => void getCurrentWindow().close()}
      settings={settings} osReduceTransparency={reduce} status={status}
      availableUpdate={update}
      onUpdateChecked={result => void emit("nettle:update-checked", result)}
      onDataPlanChanged={() => void emit("nettle:plan-changed")}
      onUpdateSettings={next => {
        setError("");
        invoke("save_ui_settings", { settings: next, isDark: resolveIsDark(next.theme) })
          .catch(e => setError(String(e)));
      }}
    />
    {error && <div role="alert" className="fixed bottom-1 left-2 z-[60] text-red-400">{error}</div>}
  </>;
}

function MainApp() {
  const [activeTab, setActiveTab] = useState<NavTab>("traffic");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsSection, setSettingsSection] = useState<SettingsSection>("general");
  const openSettings = useCallback((section: SettingsSection) => {
    const fallback = () => {
      setSettingsSection(section);
      setSettingsOpen(true);
    };
    if (isTauri()) void invoke("open_settings_window", { section }).catch(fallback);
    else fallback();
  }, []);
  const [dataPlanVersion, setDataPlanVersion] = useState(0);
  const [selectedApp, setSelectedApp] = useState<AppSummary | null>(null);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState("");
  const [connState, setConnState] = useState<ConnectionStateEvent>({
    kind: "service_not_running",
    message: "Connecting to Nettle service...",
  });
  useEffect(() => {
    if (connState.kind === "connected") setStartError("");
  }, [connState.kind]);
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [latestTick, setLatestTick] = useState<LiveTick | null>(null);
  const [demoMode, setDemoMode] = useState(false);

  const [windowActive, setWindowActive] = useState(true);
  const [trayPaused, setTrayPaused] = useState(false);
  const paused = !windowActive || trayPaused;

  const [settings, setSettings] = useState<UiSettings>({
    theme: "dark",
    accent_color: "emerald",
    reduce_transparency: false,
    window_vibrancy: false,
    reverse_dns_enabled: true,
    geoip_auto_download: true,
    autostart_prompted: true,
    desktop_notifications_enabled: true,
    notification_duration_secs: 7,
    auto_check_updates: true,
  });
  const [availableUpdate, setAvailableUpdate] = useState<UpdateCheckResult | null>(null);
  const [osReduceTransparency, setOsReduceTransparency] = useState(false);
  const [alertsResp, setAlertsResp] = useState<AlertsResponse | null>(null);
  const [awaySummary, setAwaySummary] = useState<AwaySummary | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<number | null>(null);
  const [showAutostartPrompt, setShowAutostartPrompt] = useState(false);
  const [fwStatus, setFwStatus] = useState<FirewallStatus | null>(null);
  const [fwRules, setFwRules] = useState<FwRuleRow[]>([]);
  const [fwLogs, setFwLogs] = useState<FwLogRow[]>([]);

  const themeKey = useAppearance(settings, osReduceTransparency);

  useEffect(() => {
    invoke<UiSettings>("get_ui_settings")
      .then((s) => {
        setSettings(s);
        if (!s.autostart_prompted) {
          setShowAutostartPrompt(true);
        }
        if (s.auto_check_updates ?? true) {
          invoke<UpdateCheckResult>("check_for_updates")
            .then((res) => {
              if (res.update_available) setAvailableUpdate(res);
            })
            .catch(() => {});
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

  useEffect(() => {
    if (!isTauri()) return;
    const listeners = [
      listen<UiSettings>("nettle:ui-settings-changed", e => setSettings(e.payload)),
      listen("nettle:plan-changed", () => setDataPlanVersion(v => v + 1)),
      listen<UpdateCheckResult>("nettle:update-checked", e =>
        setAvailableUpdate(e.payload.update_available ? e.payload : null)),
    ];
    return () => { for (const pending of listeners) void pending.then(fn => fn()); };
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
    const unlistenFw = listen("nettle:firewall-changed", () => {
      void refreshFirewall();
    });
    const unlistenNotifSettings = listen("nettle:open-notification-settings", () => {
      openSettings("alerts");
    });
    const unlistenOpenAlert = listen<number | null>("nettle:open-alert", (ev) => {
      setActiveTab("alerts");
      setSelectedApp(null);
      if (typeof ev.payload === "number") {
        setSelectedAlertId(ev.payload);
      }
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
      unlistenFw.then((fn) => fn());
      unlistenNotifSettings.then((fn) => fn());
      unlistenOpenAlert.then((fn) => fn());
    };
  }, [paused, refreshSnapshots, refreshFirewall, openSettings]);

  const handleUpdateSettings = (next: UiSettings) => {
    setUseBinaryUnits(Boolean(next.binary_units));
    setSettings(next);
    invoke("save_ui_settings", {
      settings: next,
      isDark: resolveIsDark(next.theme),
    }).catch(() => {});
  };

  const handleSelectApp = useCallback((app: AppSummary) => {
    setSelectedApp(app);
    setActiveTab("protect");
  }, []);

  const handleSelectAlertFromGraph = useCallback((alertId: number) => {
    setSelectedAlertId(alertId);
    setActiveTab("alerts");
  }, []);

  return (
    <div className="h-screen relative overflow-hidden antialiased">
      {/* Ambient blurred blobs for frosted glass depth */}
      <div className="fixed inset-0 pointer-events-none overflow-hidden" aria-hidden="true">
        <div
          className="absolute -top-32 -left-24 w-[480px] h-[480px] rounded-full blur-[120px]"
          style={{ backgroundColor: "var(--blob-1)" }}
        />
        <div
          className="absolute top-1/3 right-[-120px] w-[420px] h-[420px] rounded-full blur-[130px]"
          style={{ backgroundColor: "var(--blob-2)" }}
        />
        <div
          className="absolute -bottom-32 left-1/3 w-[380px] h-[380px] rounded-full blur-[120px]"
          style={{ backgroundColor: "var(--blob-3)" }}
        />
      </div>

      <div className="studio relative z-10 h-full flex flex-col">
        <TopBar
          activeTab={activeTab}
          onSelectTab={(tab) => {
            setActiveTab(tab);
            setSelectedApp(null);
          }}
          onOpenSettings={() => {
            openSettings("general");
          }}
          onOpenUpdates={() => {
            openSettings("updates");
          }}
          connState={connState}
          status={status}
          fwStatus={fwStatus}
          demoMode={demoMode || preview}
          unreadAlerts={alertsResp?.unread_count ?? 0}
          updateVersion={availableUpdate?.update_available ? availableUpdate.latest_version : null}
        />

        {/* Slim edge-to-edge alert strips when needed */}
        {showAutostartPrompt && (
          <div
            className="px-4 py-1.5 border-b flex items-center justify-between gap-3 text-[11px] shrink-0"
            style={{
              borderColor: "var(--glass-border)",
              backgroundColor: "color-mix(in srgb, var(--accent) 10%, transparent)",
            }}
          >
            <span>
              <strong>Start Nettle at login?</strong> Launch hidden in tray so Windows alert toasts work automatically.
            </span>
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() => {
                  setShowAutostartPrompt(false);
                  handleUpdateSettings({ ...settings, autostart_prompted: true });
                }}
                className="px-2.5 py-0.5 rounded glass-subtle cursor-pointer"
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
                className="px-2.5 py-0.5 rounded font-medium cursor-pointer"
                style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
              >
                Enable
              </button>
            </div>
          </div>
        )}

        {preview && <div className="preview-label">Design preview &nbsp; / &nbsp; Sample traffic only · Windows service disconnected</div>}
        {!preview && !demoMode && connState.kind !== "connected" && (
          <div
            role="status" data-service
            className="px-4 py-1.5 border-b flex items-center justify-between gap-3 text-[11px] shrink-0"
            style={{
              borderColor: "var(--glass-border)",
              backgroundColor:
                connState.kind === "token_permission_error"
                  ? "color-mix(in srgb, var(--status-warn) 12%, transparent)"
                  : "color-mix(in srgb, var(--status-err) 12%, transparent)",
            }}
          >
            <span>
              <strong>
                {connState.kind === "token_permission_error"
                  ? "API Token Permission Error:"
                  : "Monitoring offline."}
              </strong>{" "}
              <span style={{ color: "var(--text-secondary)" }}>
                {!isTauri() ? "Open Nettle for Windows to monitor live traffic." : startError || connState.message + " — retrying automatically."}
              </span>
            </span>
            <div className="flex items-center gap-1.5 shrink-0">
              {isTauri() && connState.kind === "service_not_running" && (
                <button
                  type="button"
                  disabled={starting}
                  onClick={async () => {
                    setStarting(true);
                    setStartError("");
                    try {
                      await invoke("start_local_service");
                      await new Promise(resolve => setTimeout(resolve, 1500));
                      await refreshSnapshots();
                    } catch (error) {
                      setStartError(String(error));
                    } finally {
                      setStarting(false);
                    }
                  }}
                  className="px-2.5 py-0.5 rounded font-medium cursor-pointer"
                  style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
                >
                  {starting ? "Starting…" : "Start monitoring"}
                </button>
              )}
              <button
                type="button"
                hidden={!isTauri()} onClick={refreshSnapshots}
                className="px-2.5 py-0.5 rounded glass-subtle cursor-pointer"
              >
                Retry
              </button>
            </div>
          </div>
        )}

        {trayPaused && (
          <div
            className="px-4 py-1 border-b text-[11px] shrink-0"
            style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}
          >
            Live updates are paused from the system tray menu.
          </div>
        )}

        {/* Active Workspace */}
        <main data-view={activeTab} className="flex-1 flex flex-col min-h-0 overflow-hidden">
          {activeTab !== "traffic" && !selectedApp && (
            <div className="section-heading">
              <h1>{{protect: "Firewall", connections: "Connections", alerts: "Alerts"}[activeTab]}</h1>
              <span>{activeTab === "protect" ? "Manage network access by application" : activeTab === "connections" ? "Explore destinations and services" : "Review changes in network activity"}</span>
            </div>
          )}
          {activeTab === "traffic" &&
            (selectedApp ? (
              <AppDetailView
                app={selectedApp}
                themeKey={themeKey}
                onBack={() => setSelectedApp(null)}
              />
            ) : (
              <TrafficView
                preview={preview}
                apps={apps}
                latestTick={latestTick}
                alerts={alertsResp?.alerts ?? EMPTY_ALERTS}
                paused={paused}
                connected={connState.kind === "connected" || demoMode}
                themeKey={themeKey}
                dataPlanVersion={dataPlanVersion}
                onOpenDataPlanSettings={() => {
                  openSettings("data-plan");
                }}
                onSelectApp={handleSelectApp}
                onSelectAlert={handleSelectAlertFromGraph}
              />
            ))}

          {activeTab === "protect" &&
            (selectedApp ? (
              <AppDetailView
                app={selectedApp}
                themeKey={themeKey}
                onBack={() => setSelectedApp(null)}
              />
            ) : (
              <FirewallAppsView
                apps={apps}
                fwStatus={fwStatus}
                rules={fwRules}
                logs={fwLogs}
                onSelectApp={setSelectedApp}
                onRefresh={refreshFirewall}
              />
            ))}

          {activeTab === "connections" && <ConnectionsView apps={apps} />}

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
        </main>
      </div>

      <SettingsModal
        open={settingsOpen}
        initialSection={settingsSection}
        onClose={() => {
          setSettingsOpen(false);
          setDataPlanVersion((v) => v + 1);
        }}
        settings={settings}
        osReduceTransparency={osReduceTransparency}
        status={status}
        availableUpdate={availableUpdate}
        onUpdateChecked={(res) => setAvailableUpdate(res.update_available ? res : null)}
        onDataPlanChanged={() => setDataPlanVersion((v) => v + 1)}
        onUpdateSettings={handleUpdateSettings}
      />
    </div>
  );
}

export default App;
