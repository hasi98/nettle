// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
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
import { useWindowVisibility } from "./utils/useWindowVisibility";
import { reportOpening } from "./utils/openingTiming";
import { initialTheme, resolveIsDark, useAppearance } from "./appearance";
import { setUseBinaryUnits } from "./utils/format";
import { preview } from "./utils/ask";
import { askPopup, localProtection } from "./remoteApi";
import { sampleApps } from "./sampleTraffic";
import type { PartId } from "./components/protection/logic";
import { TopBar, type NavTab } from "./components/TopBar";
import { NetworkModes } from "./networkMode";
import { GamingProvider } from "./components/protection/GamingSetup";
import { InstalledServiceNotice } from "./components/InstalledServiceNotice";
import { WorkspaceBoundary, WorkspaceError, WorkspaceLoading } from "./components/WorkspaceLoading";
const TrafficView = lazy(() => import("./components/TrafficView").then(m => ({ default: m.TrafficView })));
const FirewallAppsView = lazy(() => import("./components/FirewallAppsView").then(m => ({ default: m.FirewallAppsView })));
const ProtectionPage = lazy(() => import("./components/protection/ProtectionPage").then(m => ({ default: m.ProtectionPage })));
const AppDetailView = lazy(() => import("./components/AppDetailView").then(m => ({ default: m.AppDetailView })));
const ConnectionsView = lazy(() => import("./components/ConnectionsView").then(m => ({ default: m.ConnectionsView })));
const AlertsView = lazy(() => import("./components/AlertsView").then(m => ({ default: m.AlertsView })));
const DevicesView = lazy(() => import("./components/DevicesView").then(m => ({ default: m.DevicesView })));
const RemoteView = lazy(() => import("./components/remote/RemoteView").then(m => ({ default: m.RemoteView })));
const PairRequest = lazy(() => import("./components/remote/PairRequest").then(m => ({ default: m.PairRequest })));
const LockStrip = lazy(() => import("./components/lock/LockStrip").then(m => ({ default: m.LockStrip })));
const LockRequest = lazy(() => import("./components/lock/LockRequest").then(m => ({ default: m.LockRequest })));
const UnlockPrompt = lazy(() => import("./components/lock/LockDialog").then(m => ({ default: m.UnlockPrompt })));
import type { SettingsSection } from "./components/SettingsModal";
const SettingsModal = lazy(() => import("./components/SettingsModal").then(m => ({ default: m.SettingsModal })));
const AskPopup = lazy(() => import("./components/protection/AskPopup").then(m => ({ default: m.AskPopup })));
const ToastPopupView = lazy(() => import("./components/ToastPopupView").then(m => ({ default: m.ToastPopupView })));


export function App() {
  return <AppContent />;
}

function AppContent() {
  const viewParam = new URLSearchParams(window.location.search).get("view");
  if (viewParam === "toast") {
    return <Suspense fallback={null}><ToastPopupView /></Suspense>;
  }
  if (viewParam === "ask") {
    return <Suspense fallback={null}><AskPopup /></Suspense>;
  }

  return <MainApp />;
}

function MainApp() {
  useLayoutEffect(() => {
    let second = 0;
    const first = requestAnimationFrame(() => {
      second = requestAnimationFrame(() => reportOpening("react_frame"));
    });
    return () => { cancelAnimationFrame(first); cancelAnimationFrame(second); };
  }, []);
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
  const [checkingConnection, setCheckingConnection] = useState(true);
  useEffect(() => {
    if (connState.kind === "connected") setStartError("");
  }, [connState.kind]);
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [apps, setApps] = useState<AppSummary[]>(import.meta.env.DEV && preview ? sampleApps : []);
  const [appsLoad, setAppsLoad] = useState<"loading" | "ready" | "error">(preview ? "ready" : "loading");
  const [alertsLoad, setAlertsLoad] = useState<"loading" | "ready" | "error">("loading");
  const [firewallLoad, setFirewallLoad] = useState<"loading" | "ready" | "error">(preview ? "ready" : "loading");
  const [latestTick, setLatestTick] = useState<LiveTick | null>(null);
  const [demoMode, setDemoMode] = useState(false);

  const windowActive = useWindowVisibility();
  const [trayPaused, setTrayPaused] = useState(false);
  const paused = !windowActive || trayPaused;
  const visibleWorkspace = useRef({ tab: activeTab, paused });
  visibleWorkspace.current = { tab: activeTab, paused };

  const [settings, setSettings] = useState<UiSettings>({
    theme: initialTheme(),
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
  /** What the Protection page shows. A new object opens it again. */
  const [shownPart, setShownPart] = useState<{ part: PartId | null }>({ part: null });
  const [waitingPrograms, setWaitingPrograms] = useState(0);
  const showProtection = useCallback((part: PartId | null) => {
    setActiveTab("protection");
    setSelectedApp(null);
    setShownPart({ part });
  }, []);
  /** Counts how often the unlock window was asked for. */
  const [unlockTurn, setUnlockTurn] = useState(0);
  const [showAutostartPrompt, setShowAutostartPrompt] = useState(false);
  const [fwStatus, setFwStatus] = useState<FirewallStatus | null>(null);
  const [fwRules, setFwRules] = useState<FwRuleRow[]>([]);
  const [fwLogs, setFwLogs] = useState<FwLogRow[]>([]);

  const themeKey = useAppearance(settings, osReduceTransparency);
  const [updatesReady, setUpdatesReady] = useState(false);
  const checkedUpdates = useRef(false);

  useEffect(() => {
    if (!updatesReady || settings.auto_check_updates === false || checkedUpdates.current) return;
    let disposed = false;
    let timer: number | undefined;
    async function checkWhenUnmetered() {
      const state = await invoke<{ active: { id: string } | null }>("get_modes").catch(() => null);
      if (disposed) return;
      if (state?.active?.id === "hotspot") {
        timer = window.setTimeout(checkWhenUnmetered, 60000);
        return;
      }
      checkedUpdates.current = true;
      const result = await invoke<UpdateCheckResult>("check_for_updates").catch(() => null);
      if (!disposed && result?.update_available) setAvailableUpdate(result);
    }
    void checkWhenUnmetered();
    return () => { disposed = true; window.clearTimeout(timer); };
  }, [updatesReady, settings.auto_check_updates]);

  useEffect(() => {
    invoke<UiSettings>("get_ui_settings")
      .then((s) => {
        setSettings(s);
        if (!s.autostart_prompted) {
          setShowAutostartPrompt(true);
        }
        setUpdatesReady(true);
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

  useEffect(() => {
    if (!isTauri()) return;
    // The window that asks about a new program can open this one, which then finds here what to show.
    const take = () => void askPopup.takePending().then(pending => {
      if (!pending) return;
      showProtection("ask");
      if (pending.unlock) setUnlockTurn(n => n + 1);
    }, () => {});
    return askPopup.onOpen(take, take);
  }, [showProtection]);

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
      setFirewallLoad("ready");
    } catch {
      setFirewallLoad(previous => previous === "ready" ? previous : "error");
    }
  }, []);

  const refreshSnapshots = useCallback(async () => {
    await Promise.all([
      invoke<ServiceStatus>("get_service_status").then(s => {
        setStatus(s);
        setCheckingConnection(false);
        setConnState({ kind: "connected" });
      }).catch(() => setCheckingConnection(false)),
      invoke<AppSummary[]>("get_apps").then(a => {
        setApps(a);
        setAppsLoad("ready");
      }).catch(() => setAppsLoad(previous => previous === "ready" ? previous : "error")),
      invoke<AlertsResponse>("get_alerts", {}).then(al => {
        setAlertsResp(al);
        setAlertsLoad("ready");
      }).catch(() => setAlertsLoad(previous => previous === "ready" ? previous : "error")),
      invoke<FirewallStatus>("get_firewall_status").then(setFwStatus).catch(() => {}),
      // An older service has no Protection.
      localProtection.ask().then(a => setWaitingPrograms(a.on ? a.waiting.length : 0), () => setWaitingPrograms(0)),
    ]);
  }, []);

  useEffect(() => {
    if (!paused && (activeTab === "protect" || activeTab === "alerts")) void refreshFirewall();
  }, [activeTab, paused, refreshFirewall]);

  useEffect(() => {
    if (!isTauri()) return;
    if (!paused) void refreshSnapshots();

    const unlistenConn = listen<ConnectionStateEvent>(
      "nettle:connection-state",
      (ev) => {
        setCheckingConnection(false);
        setConnState(ev.payload);
        if (ev.payload.kind === "connected" && !paused) {
          refreshSnapshots();
        }
      },
    );

    const unlistenTick = listen<LiveTick>("nettle:live-tick", (ev) => {
      if (paused) return;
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

    const unlistenPaused = listen<boolean>("nettle:live-paused", (ev) => {
      setTrayPaused(ev.payload);
    });
    const unlistenAlert = listen("nettle:alert-created", () => {
      if (paused) return;
      invoke<AlertsResponse>("get_alerts", {})
        .then(response => { setAlertsResp(response); setAlertsLoad("ready"); })
        .catch(() => {});
    });
    const unlistenAway = listen<AwaySummary>("nettle:away-summary", (ev) => {
      setAwaySummary(ev.payload);
    });
    const unlistenFw = listen("nettle:firewall-changed", () => {
      const view = visibleWorkspace.current;
      if (!view.paused && (view.tab === "protect" || view.tab === "alerts")) {
        void refreshFirewall();
      } else if (!view.paused) {
        void invoke<FirewallStatus>("get_firewall_status").then(setFwStatus).catch(() => {});
      }
    });
    const interval = setInterval(() => {
      if (!paused) {
        void refreshSnapshots();
        const tab = visibleWorkspace.current.tab;
        if (tab === "protect" || tab === "alerts") void refreshFirewall();
      }
    }, 10000);

    return () => {
      clearInterval(interval);
      unlistenConn.then((fn) => fn());
      unlistenTick.then((fn) => fn());
      unlistenPaused.then((fn) => fn());
      unlistenAlert.then((fn) => fn());
      unlistenAway.then((fn) => fn());
      unlistenFw.then((fn) => fn());
    };
  }, [paused, refreshSnapshots, refreshFirewall]);

  useEffect(() => {
    if (!isTauri()) return;
    type Navigation = { kind: "alert"; id: number | null } | { kind: "notification_settings" };
    const generation = Number(new URLSearchParams(window.location.search).get("generation"));
    let disposed = false;
    // Subscribe before draining so clicks during startup cannot fall between the two.
    let pending = Promise.resolve();
    const drain = () => {
      pending = pending.then(async () => {
        if (disposed) return;
        const actions = await invoke<Navigation[]>("take_main_navigation", { generation });
        for (const action of actions) {
          if (action.kind === "notification_settings") {
            openSettings("alerts");
          } else {
            setActiveTab("alerts");
            setSelectedApp(null);
            setSelectedAlertId(action.id);
          }
        }
      }).catch(console.error);
    };
    const listener = listen("nettle:main-navigation", drain);
    void listener.then(drain).catch(console.error);
    return () => {
      disposed = true;
      void listener.then(unlisten => unlisten()).catch(console.error);
    };
  }, [openSettings]);

  const handleUpdateSettings = (next: UiSettings) => {
    setUseBinaryUnits(Boolean(next.binary_units));
    setSettings(next);
    invoke("save_ui_settings", {
      settings: next,
      isDark: resolveIsDark(next.theme),
    }).catch((e) => {
      console.error(e);
      // Nothing was applied, so show the saved values again.
      invoke<UiSettings>("get_ui_settings").then(setSettings).catch(() => {});
    });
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

      <GamingProvider apps={apps}>
      <NetworkModes effects={settings.mode_effects ?? "subtle"} manage={() => showProtection("modes")}>
      <div className="studio relative z-10 h-full flex flex-col">
        <TopBar
          activeTab={activeTab}
          onSelectTab={(tab) => {
            setActiveTab(tab);
            setSelectedApp(null);
            setShownPart({ part: null });
          }}
          onOpenSettings={() => {
            openSettings("general");
          }}
          onOpenUpdates={() => {
            openSettings("updates");
          }}
          connState={connState}
          checkingConnection={checkingConnection}
          status={status}
          fwStatus={fwStatus}
          demoMode={demoMode || preview}
          unreadAlerts={alertsResp?.unread_count ?? 0}
          waitingPrograms={waitingPrograms}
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
        {isTauri() && !demoMode && <InstalledServiceNotice connection={connState.kind} onChanged={refreshSnapshots} />}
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
                {checkingConnection ? "Connecting…" : connState.kind === "token_permission_error"
                  ? "API Token Permission Error:"
                  : "Monitoring offline."}
              </strong>{" "}
              <span style={{ color: "var(--text-secondary)" }}>
                {checkingConnection ? "Checking the monitoring service." : !isTauri() ? "Open Nettle for Windows to monitor live traffic." : startError || connState.message + " — retrying automatically."}
              </span>
            </span>
            <div className="flex items-center gap-1.5 shrink-0">
              {!checkingConnection && isTauri() && connState.kind === "service_not_running" && (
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
                hidden={!isTauri() || checkingConnection} onClick={refreshSnapshots}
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

        {(isTauri() || preview) && (activeTab === "protect" || activeTab === "protection" || activeTab === "remote") && <Suspense fallback={null}><LockStrip /></Suspense>}

        {/* Active Workspace */}
        <main data-view={activeTab} className="flex-1 flex flex-col min-h-0 overflow-hidden">
          {activeTab !== "traffic" && !selectedApp && (
            <div className="section-heading">
                <h1>{{protect: "Firewall", protection: "Protection", connections: "Connections", devices: "Devices", remote: "Remote", alerts: "Alerts"}[activeTab]}</h1>
                <span>{activeTab === "protect" ? "Manage network access by application" : activeTab === "protection" ? "Decide what may connect" : activeTab === "connections" ? "Explore destinations and services" : activeTab === "devices" ? "Local network inventory" : activeTab === "remote" ? "Other computers running Nettle" : "Review changes in network activity"}</span>
            </div>
          )}
          <WorkspaceBoundary key={activeTab}><Suspense fallback={<WorkspaceLoading tab={activeTab} />}>
          {activeTab === "devices" && <DevicesView paused={paused} />}
          {activeTab === "protection" && <ProtectionPage apps={apps} show={shownPart} notifications={settings.desktop_notifications_enabled} onWaiting={setWaitingPrograms} />}
          {activeTab === "remote" && <RemoteView paused={paused} themeKey={themeKey} />}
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

          {activeTab === "protect" && !selectedApp && (appsLoad === "error" || firewallLoad === "error") &&
            <WorkspaceError label="Firewall" onRetry={() => { void refreshSnapshots(); void refreshFirewall(); }} />}
          {activeTab === "protect" && !selectedApp && appsLoad !== "error" && firewallLoad !== "error" &&
            (appsLoad === "loading" || firewallLoad === "loading") && <WorkspaceLoading tab="protect" />}
          {activeTab === "protect" &&
            (selectedApp || (appsLoad === "ready" && firewallLoad === "ready")) &&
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
                onShowProtection={() => showProtection("ask")}
              />
            ))}

          {activeTab === "connections" && (appsLoad === "loading" ? <WorkspaceLoading tab="connections" /> :
            appsLoad === "error" ? <WorkspaceError label="applications" onRetry={() => void refreshSnapshots()} /> :
            <ConnectionsView apps={apps} />)}

          {activeTab === "alerts" && alertsLoad === "loading" && <WorkspaceLoading tab="alerts" />}
          {activeTab === "alerts" && alertsLoad === "error" &&
            <WorkspaceError label="alerts" onRetry={() => void refreshSnapshots()} />}
          {activeTab === "alerts" && alertsLoad === "ready" && (
            <AlertsView
              alertsResp={alertsResp}
              apps={apps}
              fwRules={fwRules}
              awaySummary={awaySummary}
              onDismissAway={() => setAwaySummary(null)}
              onRefreshAlerts={() => {
                invoke<AlertsResponse>("get_alerts", {})
                  .then(response => { setAlertsResp(response); setAlertsLoad("ready"); })
                  .catch(() => {});
              }}
              onFirewallChanged={refreshFirewall}
              onOpenAppDetail={handleSelectApp}
              selectedAlertId={selectedAlertId}
              onSelectAlertId={setSelectedAlertId}
            />
          )}
          </Suspense></WorkspaceBoundary>
        </main>
      </div>
      </NetworkModes>
      </GamingProvider>

      {(isTauri() || preview) && <Suspense fallback={null}><PairRequest /><LockRequest /><UnlockPrompt window="main" turn={unlockTurn} /></Suspense>}
      {settingsOpen && <Suspense fallback={null}><SettingsModal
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
      /></Suspense>}
    </div>
  );
}

export default App;
