// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useState } from "react";
import type {
  AccentColor,
  AlertSettings,
  AppAlertPrefRow,
  EnrichmentStatus,
  ServiceStatus,
  ThemeMode,
  UiSettings,
  UpdateCheckResult,
  UpdateProgressEvent,
} from "../types";
import { formatBytes } from "../utils/format";

const ACCENT_THEMES: Array<{ id: AccentColor; label: string; swatch: string }> = [
  { id: "emerald", label: "Emerald", swatch: "#5fa37a" },
  { id: "ocean", label: "Ocean", swatch: "#4c93d4" },
  { id: "indigo", label: "Indigo", swatch: "#7f7ce0" },
  { id: "teal", label: "Teal", swatch: "#3ca8a4" },
  { id: "amber", label: "Amber", swatch: "#d49342" },
  { id: "rose", label: "Rose", swatch: "#cf6b84" },
];

export type SettingsSection = "general" | "appearance" | "alerts" | "privacy" | "updates" | "about";

const SECTIONS: Array<{ id: SettingsSection; label: string }> = [
  { id: "general", label: "General" },
  { id: "appearance", label: "Appearance" },
  { id: "alerts", label: "Alerts & Notifications" },
  { id: "privacy", label: "Privacy & GeoIP" },
  { id: "updates", label: "Updates" },
  { id: "about", label: "About" },
];

export function SettingsModal({
  open,
  initialSection = "general",
  onClose,
  settings,
  osReduceTransparency,
  status,
  availableUpdate,
  onUpdateChecked,
  onUpdateSettings,
}: {
  open: boolean;
  initialSection?: SettingsSection;
  onClose: () => void;
  settings: UiSettings;
  osReduceTransparency: boolean;
  status: ServiceStatus | null;
  availableUpdate?: UpdateCheckResult | null;
  onUpdateChecked?: (res: UpdateCheckResult) => void;
  onUpdateSettings: (next: UiSettings) => void;
}) {
  const [section, setSection] = useState<SettingsSection>(initialSection);
  const [offset, setOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [enrichment, setEnrichment] = useState<EnrichmentStatus | null>(null);
  const [dlHint, setDlHint] = useState<string | null>(null);
  const [alertSettings, setAlertSettings] = useState<AlertSettings | null>(null);
  const [mutedApps, setMutedApps] = useState<AppAlertPrefRow[]>([]);
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [learningResetMsg, setLearningResetMsg] = useState<string | null>(null);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(availableUpdate ?? null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [installingUpdate, setInstallingUpdate] = useState(false);

  const effectiveReduce = settings.reduce_transparency || osReduceTransparency;

  const loadData = useCallback(() => {
    invoke<EnrichmentStatus>("get_enrichment_status")
      .then(setEnrichment)
      .catch(() => setEnrichment(null));
    invoke<AlertSettings>("get_alert_settings")
      .then(setAlertSettings)
      .catch(() => {});
    invoke<AppAlertPrefRow[]>("get_muted_apps")
      .then(setMutedApps)
      .catch(() => {});
    invoke<boolean>("get_autostart_enabled")
      .then(setAutostartEnabled)
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (open) {
      setSection(initialSection);
      setOffset({ x: 0, y: 0 });
      if (availableUpdate) setUpdateResult(availableUpdate);
      loadData();
    }
  }, [open, initialSection, availableUpdate, loadData]);

  useEffect(() => {
    if (!open) return;
    const unlisten = listen<UpdateProgressEvent>("nettle:update-progress", (ev) => {
      setUpdateProgress(ev.payload);
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [open]);

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true);
    setUpdateError(null);
    try {
      const res = await invoke<UpdateCheckResult>("check_for_updates");
      setUpdateResult(res);
      onUpdateChecked?.(res);
    } catch (err) {
      setUpdateError(String(err));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleInstallUpdate = async () => {
    if (!updateResult?.installer_url || !updateResult?.installer_name) return;
    setInstallingUpdate(true);
    setUpdateError(null);
    setUpdateProgress({ stage: "downloading", downloaded: 0, total: updateResult.installer_size, percent: 0 });
    try {
      await invoke("download_and_install_update", {
        downloadUrl: updateResult.installer_url,
        assetName: updateResult.installer_name,
        sha256sumsUrl: updateResult.sha256sums_url,
      });
    } catch (err) {
      setUpdateError(String(err));
      setInstallingUpdate(false);
      setUpdateProgress(null);
    }
  };

  const startDrag = (e: React.MouseEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest("button")) return;
    e.preventDefault();
    const startX = e.clientX - offset.x;
    const startY = e.clientY - offset.y;
    const onMove = (ev: MouseEvent) => {
      const nextX = Math.max(-140, Math.min(140, ev.clientX - startX));
      const nextY = Math.max(-75, Math.min(75, ev.clientY - startY));
      setOffset({ x: nextX, y: nextY });
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  if (!open) return null;

  const updateAlertSettings = async (next: AlertSettings) => {
    setAlertSettings(next);
    try {
      const saved = await invoke<AlertSettings>("save_alert_settings", { settings: next });
      setAlertSettings(saved);
    } catch {
      // ignore
    }
  };

  const formatDbDate = (epoch: number | null | undefined) =>
    epoch ? new Date(epoch * 1000).toLocaleDateString() : "Not installed";

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Settings"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-[2px] p-4"
      onClick={onClose}
    >
      <div
        className="glass-card rounded-lg w-[680px] h-[470px] flex flex-col overflow-hidden shadow-2xl"
        style={{ transform: `translate3d(${offset.x}px, ${offset.y}px, 0)` }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Draggable Title Strip */}
        <div
          onMouseDown={startDrag}
          className="h-9 px-3.5 flex items-center justify-between border-b shrink-0 cursor-default select-none"
          style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-strip-bg)" }}
        >
          <span className="text-[12px] font-semibold">Settings</span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close settings"
            className="w-6 h-6 rounded flex items-center justify-center hover:bg-white/10 cursor-pointer text-[13px]"
            style={{ color: "var(--text-secondary)" }}
          >
            ✕
          </button>
        </div>

        {/* Left Sidebar + Content */}
        <div className="flex-1 flex min-h-0">
          <aside
            className="w-[168px] border-r py-2 flex flex-col gap-0.5 shrink-0"
            style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}
          >
            {SECTIONS.map((s) => {
              const active = section === s.id;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSection(s.id)}
                  className="w-full text-left px-3.5 py-2 text-[12px] font-medium cursor-pointer transition-colors"
                  style={
                    active
                      ? {
                          backgroundColor: "color-mix(in srgb, var(--accent) 16%, transparent)",
                          color: "var(--accent-text)",
                          borderRight: "2px solid var(--accent)",
                        }
                      : { color: "var(--text-secondary)" }
                  }
                >
                  {s.label}
                </button>
              );
            })}
          </aside>

          <div className="flex-1 p-5 overflow-y-auto text-[12px] flex flex-col gap-4">
            {section === "general" && (
              <>
                <h2 className="text-[14px] font-semibold">General</h2>

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autostartEnabled}
                    onChange={async (e) => {
                      const next = await invoke<boolean>("set_autostart_enabled", {
                        enabled: e.target.checked,
                      });
                      setAutostartEnabled(next);
                    }}
                    className="mt-0.5 accent-[var(--accent)]"
                  />
                  <div>
                    <div className="font-medium">Run Nettle at Windows startup (hidden in tray)</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      Delivers alert notifications even when the main window is closed.
                    </div>
                  </div>
                </label>

                <div className="border-t pt-3 flex flex-col gap-2" style={{ borderColor: "var(--glass-border)" }}>
                  <div className="font-medium">Traffic baseline learning</div>
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    New-host alerts are suppressed during the 7-day learning period while Nettle learns normal destinations.
                  </p>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={async () => {
                        await invoke("reset_learning");
                        setLearningResetMsg("Learning period reset to 7 days from now.");
                      }}
                      className="px-3 py-1 rounded text-[11px] font-medium glass-subtle cursor-pointer hover:bg-white/10"
                    >
                      Reset learning period
                    </button>
                    {learningResetMsg && (
                      <span className="text-[11px]" style={{ color: "var(--accent-text)" }}>
                        {learningResetMsg}
                      </span>
                    )}
                  </div>
                </div>
              </>
            )}

            {section === "appearance" && (
              <>
                <h2 className="text-[14px] font-semibold">Appearance</h2>

                <div className="flex flex-col gap-1.5">
                  <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    Theme
                  </span>
                  <div className="inline-flex self-start items-center gap-1 p-0.5 rounded-md glass-subtle">
                    {(["dark", "light", "system"] as ThemeMode[]).map((mode) => {
                      const active = settings.theme === mode;
                      return (
                        <button
                          key={mode}
                          type="button"
                          onClick={() => onUpdateSettings({ ...settings, theme: mode })}
                          className="px-3 py-1 rounded text-[11px] font-medium capitalize cursor-pointer"
                          style={
                            active
                              ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                              : { color: "var(--text-secondary)" }
                          }
                        >
                          {mode}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="flex flex-col gap-1.5">
                  <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    Accent Color
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    {ACCENT_THEMES.map((c) => {
                      const active = (settings.accent_color ?? "emerald") === c.id;
                      return (
                        <button
                          key={c.id}
                          type="button"
                          onClick={() => onUpdateSettings({ ...settings, accent_color: c.id })}
                          className="px-2.5 py-1 rounded-md text-[11px] font-medium inline-flex items-center gap-1.5 cursor-pointer glass-subtle transition-all"
                          style={
                            active
                              ? {
                                  borderColor: c.swatch,
                                  boxShadow: `0 0 0 1px ${c.swatch}`,
                                }
                              : undefined
                          }
                        >
                          <span
                            className="w-2.5 h-2.5 rounded-full shrink-0"
                            style={{ backgroundColor: c.swatch }}
                          />
                          <span>{c.label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <label className="flex items-start gap-2.5 cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={effectiveReduce}
                    onChange={() =>
                      onUpdateSettings({
                        ...settings,
                        reduce_transparency: !settings.reduce_transparency,
                      })
                    }
                    className="mt-0.5 accent-[var(--accent)]"
                  />
                  <div>
                    <div className="font-medium">Reduce transparency</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      Swap frosted glass surfaces for solid backgrounds
                      {osReduceTransparency ? " (enabled by Windows settings)" : ""}.
                    </div>
                  </div>
                </label>

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settings.window_vibrancy}
                    onChange={() =>
                      onUpdateSettings({
                        ...settings,
                        window_vibrancy: !settings.window_vibrancy,
                      })
                    }
                    className="mt-0.5 accent-[var(--accent)]"
                  />
                  <div>
                    <div className="font-medium">Window vibrancy (Mica / Acrylic)</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      Optional native OS blur (Mica on Win 11, Acrylic on Win 10). Default OFF.
                    </div>
                  </div>
                </label>
              </>
            )}

            {section === "alerts" && (
              <>
                <h2 className="text-[14px] font-semibold">Alerts &amp; Notifications</h2>

                {/* Master desktop notifications switch */}
                <div
                  className="glass-subtle rounded-md p-3 flex items-center justify-between gap-3"
                >
                  <div>
                    <div className="font-semibold">Desktop popup notifications</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {settings.desktop_notifications_enabled
                        ? "Show Nettle popups at the bottom-right of your screen for enabled categories."
                        : "All desktop popup notifications are turned off."}
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={settings.desktop_notifications_enabled}
                    aria-label="Enable desktop popup notifications"
                    onClick={() =>
                      onUpdateSettings({
                        ...settings,
                        desktop_notifications_enabled: !settings.desktop_notifications_enabled,
                      })
                    }
                    className="relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
                    style={{
                      backgroundColor: settings.desktop_notifications_enabled
                        ? "var(--accent)"
                        : "var(--glass-subtle-bg)",
                      border: "1px solid var(--glass-border)",
                    }}
                  >
                    <span
                      className={`inline-block h-4 w-4 rounded-full bg-white shadow transition-transform ${
                        settings.desktop_notifications_enabled ? "translate-x-4" : "translate-x-0"
                      }`}
                    />
                  </button>
                </div>

                {/* Notification duration timer */}
                <div
                  className={`flex items-center justify-between gap-3 py-2 border-b transition-opacity ${
                    settings.desktop_notifications_enabled
                      ? ""
                      : "opacity-40 pointer-events-none"
                  }`}
                  style={{ borderColor: "var(--glass-border)" }}
                >
                  <div>
                    <div className="font-medium">Popup display duration</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      How long each notification popup stays visible on screen
                    </div>
                  </div>
                  <div className="inline-flex items-center gap-1 p-0.5 rounded-md glass-subtle shrink-0">
                    {[3, 5, 7, 10, 15, 30].map((secs) => {
                      const active = (settings.notification_duration_secs ?? 7) === secs;
                      return (
                        <button
                          key={secs}
                          type="button"
                          disabled={!settings.desktop_notifications_enabled}
                          onClick={() =>
                            onUpdateSettings({
                              ...settings,
                              notification_duration_secs: secs,
                            })
                          }
                          className="px-2 py-0.5 rounded text-[11px] font-medium cursor-pointer tabular-nums"
                          style={
                            active
                              ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                              : { color: "var(--text-secondary)" }
                          }
                        >
                          {secs}s
                        </button>
                      );
                    })}
                  </div>
                </div>

                {alertSettings ? (
                  <>
                    <div
                      className={`divide-y divide-[var(--glass-border)] transition-opacity ${
                        settings.desktop_notifications_enabled
                          ? ""
                          : "opacity-40 pointer-events-none"
                      }`}
                      style={{ borderColor: "var(--glass-border)" }}
                    >
                      {(
                        [
                          {
                            label: "First activity of a new app",
                            hk: "history_first_app",
                            tk: "toast_first_app",
                          },
                          {
                            label: "New hosts for a known app (daily digest)",
                            hk: "history_new_hosts",
                            tk: "toast_new_hosts",
                          },
                          {
                            label: "Bandwidth spikes",
                            hk: "history_spike",
                            tk: "toast_spike",
                          },
                        ] as const
                      ).map((item) => (
                        <div key={item.hk} className="py-2 flex items-center justify-between gap-3">
                          <span>{item.label}</span>
                          <div className="flex items-center gap-3 text-[11px] shrink-0">
                            <label className="flex items-center gap-1.5 cursor-pointer">
                              <input
                                type="checkbox"
                                disabled={!settings.desktop_notifications_enabled}
                                checked={alertSettings[item.hk]}
                                onChange={(e) =>
                                  updateAlertSettings({
                                    ...alertSettings,
                                    [item.hk]: e.target.checked,
                                  })
                                }
                                className="accent-[var(--accent)]"
                              />
                              <span>History</span>
                            </label>
                            <label className="flex items-center gap-1.5 cursor-pointer">
                              <input
                                type="checkbox"
                                disabled={!settings.desktop_notifications_enabled}
                                checked={alertSettings[item.tk]}
                                onChange={(e) =>
                                  updateAlertSettings({
                                    ...alertSettings,
                                    [item.tk]: e.target.checked,
                                  })
                                }
                                className="accent-[var(--accent)]"
                              />
                              <span>Popup</span>
                            </label>
                          </div>
                        </div>
                      ))}
                    </div>

                    <div className="grid grid-cols-2 gap-3 pt-2 border-t text-[11px]" style={{ borderColor: "var(--glass-border)" }}>
                      <label className="flex items-center justify-between gap-2">
                        <span style={{ color: "var(--text-secondary)" }}>New app floor (KB)</span>
                        <input
                          type="number"
                          min={1}
                          value={Math.round(alertSettings.first_app_min_bytes / 1024)}
                          onChange={(e) =>
                            updateAlertSettings({
                              ...alertSettings,
                              first_app_min_bytes: Math.max(1, Number(e.target.value) || 1) * 1024,
                            })
                          }
                          className="glass-subtle rounded px-2 py-1 w-20 text-[12px] tabular-nums"
                        />
                      </label>
                      <label className="flex items-center justify-between gap-2">
                        <span style={{ color: "var(--text-secondary)" }}>Spike multiplier (× p95)</span>
                        <input
                          type="number"
                          min={1.5}
                          step={0.5}
                          value={alertSettings.spike_multiplier}
                          onChange={(e) =>
                            updateAlertSettings({
                              ...alertSettings,
                              spike_multiplier: Math.max(1.5, Number(e.target.value) || 5),
                            })
                          }
                          className="glass-subtle rounded px-2 py-1 w-20 text-[12px] tabular-nums"
                        />
                      </label>
                      <label className="flex items-center justify-between gap-2">
                        <span style={{ color: "var(--text-secondary)" }}>Download spike (MB/10m)</span>
                        <input
                          type="number"
                          min={1}
                          value={Math.round(alertSettings.spike_min_down_bytes / (1024 * 1024))}
                          onChange={(e) =>
                            updateAlertSettings({
                              ...alertSettings,
                              spike_min_down_bytes:
                                Math.max(1, Number(e.target.value) || 200) * 1024 * 1024,
                            })
                          }
                          className="glass-subtle rounded px-2 py-1 w-20 text-[12px] tabular-nums"
                        />
                      </label>
                      <label className="flex items-center justify-between gap-2">
                        <span style={{ color: "var(--text-secondary)" }}>Upload spike (MB/10m)</span>
                        <input
                          type="number"
                          min={1}
                          value={Math.round(alertSettings.spike_min_up_bytes / (1024 * 1024))}
                          onChange={(e) =>
                            updateAlertSettings({
                              ...alertSettings,
                              spike_min_up_bytes:
                                Math.max(1, Number(e.target.value) || 50) * 1024 * 1024,
                            })
                          }
                          className="glass-subtle rounded px-2 py-1 w-20 text-[12px] tabular-nums"
                        />
                      </label>
                    </div>

                    {mutedApps.length > 0 && (
                      <div className="pt-2 border-t flex flex-col gap-1.5" style={{ borderColor: "var(--glass-border)" }}>
                        <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          Muted apps
                        </span>
                        <div className="flex flex-wrap gap-1.5">
                          {mutedApps.map((m) => (
                            <span
                              key={m.app_id}
                              className="glass-subtle rounded px-2 py-0.5 text-[11px] inline-flex items-center gap-1.5"
                            >
                              {m.app_name}
                              <button
                                type="button"
                                onClick={async () => {
                                  await invoke("set_app_muted", { appId: m.app_id, muted: false });
                                  loadData();
                                }}
                                className="underline cursor-pointer"
                                style={{ color: "var(--accent-text)" }}
                              >
                                Unmute
                              </button>
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                ) : (
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    Alert configuration unavailable while service is offline.
                  </p>
                )}
              </>
            )}

            {section === "privacy" && (
              <>
                <h2 className="text-[14px] font-semibold">Privacy &amp; Enrichment</h2>

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settings.reverse_dns_enabled}
                    onChange={() =>
                      onUpdateSettings({
                        ...settings,
                        reverse_dns_enabled: !settings.reverse_dns_enabled,
                      })
                    }
                    className="mt-0.5 accent-[var(--accent)]"
                  />
                  <div>
                    <div className="font-medium">Look up DNS names for hosts (reverse DNS)</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      Falls back to your system DNS resolver for IPs without a local DNS query.
                    </div>
                  </div>
                </label>

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settings.geoip_auto_download}
                    onChange={() =>
                      onUpdateSettings({
                        ...settings,
                        geoip_auto_download: !settings.geoip_auto_download,
                      })
                    }
                    className="mt-0.5 accent-[var(--accent)]"
                  />
                  <div>
                    <div className="font-medium">Automatic monthly GeoIP database updates</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      City DB: {formatDbDate(enrichment?.geoip.city_db_date)} · ASN DB:{" "}
                      {formatDbDate(enrichment?.geoip.asn_db_date)}
                    </div>
                  </div>
                </label>

                <div>
                  <button
                    type="button"
                    onClick={() => {
                      loadData();
                      setDlHint(
                        "Run 'nettle-service download-geoip' as Administrator, or place dbip-city-lite.mmdb and dbip-asn-lite.mmdb in %ProgramData%\\Nettle\\geo\\.",
                      );
                    }}
                    className="px-3 py-1 rounded text-[11px] font-medium glass-subtle cursor-pointer"
                  >
                    Check GeoIP instructions
                  </button>
                  {dlHint && (
                    <p className="text-[11px] mt-1.5" style={{ color: "var(--accent-text)" }}>
                      {dlHint}
                    </p>
                  )}
                </div>
              </>
            )}

            {section === "updates" && (
              <>
                <h2 className="text-[14px] font-semibold">Software Updates</h2>

                <div className="glass-subtle rounded-md p-3 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold">
                      Nettle v{updateResult?.current_version ?? status?.version ?? "0.1.0"}
                    </div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      Updates are fetched from{" "}
                      <a
                        href="https://github.com/hasi98/nettle/releases"
                        target="_blank"
                        rel="noreferrer"
                        className="underline"
                        style={{ color: "var(--accent-text)" }}
                      >
                        github.com/hasi98/nettle
                      </a>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={checkingUpdate || installingUpdate}
                    onClick={handleCheckUpdates}
                    className="px-3 py-1 rounded text-[11px] font-medium cursor-pointer disabled:opacity-50"
                    style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
                  >
                    {checkingUpdate ? "Checking..." : "Check for updates"}
                  </button>
                </div>

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={settings.auto_check_updates ?? true}
                    onChange={(e) =>
                      onUpdateSettings({
                        ...settings,
                        auto_check_updates: e.target.checked,
                      })
                    }
                    className="mt-0.5 accent-[var(--accent)]"
                  />
                  <div>
                    <div className="font-medium">Automatically check for updates on startup</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      Checks GitHub Releases in the background when Nettle launches.
                    </div>
                  </div>
                </label>

                {updateError && (
                  <div
                    className="rounded-md p-2.5 text-[11px] border"
                    style={{
                      borderColor: "var(--status-err)",
                      color: "var(--status-err)",
                      backgroundColor: "color-mix(in srgb, var(--status-err) 10%, transparent)",
                    }}
                  >
                    {updateError}
                  </div>
                )}

                {updateResult && !updateResult.update_available && (
                  <div className="glass-subtle rounded-md p-3 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    {updateResult.no_releases_yet
                      ? `No published releases found on GitHub yet (running v${updateResult.current_version}).`
                      : `You're up to date — Nettle v${updateResult.current_version} is the latest release.`}
                  </div>
                )}

                {updateResult && updateResult.update_available && (
                  <div
                    className="glass-subtle rounded-md p-3.5 flex flex-col gap-2.5 border"
                    style={{ borderColor: "var(--accent)" }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="text-[13px] font-semibold" style={{ color: "var(--accent-text)" }}>
                          Update available: v{updateResult.latest_version}
                        </div>
                        <div className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
                          {updateResult.release_name}
                          {updateResult.installer_size
                            ? ` · ${formatBytes(updateResult.installer_size)}`
                            : ""}
                          {updateResult.sha256sums_url ? " · SHA-256 verified" : ""}
                        </div>
                      </div>
                      <a
                        href={updateResult.release_url}
                        target="_blank"
                        rel="noreferrer"
                        className="text-[11px] underline shrink-0"
                        style={{ color: "var(--accent-text)" }}
                      >
                        Release notes
                      </a>
                    </div>

                    {updateResult.release_notes && (
                      <pre
                        className="text-[10px] whitespace-pre-wrap max-h-24 overflow-y-auto p-2 rounded bg-black/10"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {updateResult.release_notes}
                      </pre>
                    )}

                    {updateProgress && (
                      <div className="flex flex-col gap-1 text-[11px]">
                        <div className="flex items-center justify-between">
                          <span className="capitalize">
                            {updateProgress.stage === "downloading"
                              ? "Downloading installer..."
                              : updateProgress.stage === "verifying"
                                ? "Verifying SHA-256 checksum..."
                                : "Launching installer..."}
                          </span>
                          <span className="tabular-nums" style={{ color: "var(--text-secondary)" }}>
                            {updateProgress.percent != null ? `${updateProgress.percent}%` : formatBytes(updateProgress.downloaded)}
                          </span>
                        </div>
                        <div className="w-full h-1.5 rounded-full overflow-hidden bg-black/15">
                          <div
                            className="h-full transition-all"
                            style={{
                              width: `${updateProgress.percent ?? 100}%`,
                              backgroundColor: "var(--accent)",
                            }}
                          />
                        </div>
                      </div>
                    )}

                    <div className="flex items-center justify-end gap-2">
                      {updateResult.installer_url ? (
                        <button
                          type="button"
                          disabled={installingUpdate}
                          onClick={handleInstallUpdate}
                          className="px-3 py-1 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                          style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
                        >
                          {installingUpdate ? "Updating..." : "Download & Install Update"}
                        </button>
                      ) : (
                        <a
                          href={updateResult.release_url}
                          target="_blank"
                          rel="noreferrer"
                          className="px-3 py-1 rounded text-[11px] font-semibold"
                          style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
                        >
                          Open GitHub Release
                        </a>
                      )}
                    </div>
                  </div>
                )}
              </>
            )}

            {section === "about" && (
              <>
                <h2 className="text-[14px] font-semibold">About Nettle</h2>
                <p style={{ color: "var(--text-secondary)" }}>
                  Nettle Network Monitor · Licensed under GPL-3.0-or-later.
                </p>
                <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  IP Geolocation and ASN data by{" "}
                  <a
                    href="https://db-ip.com"
                    target="_blank"
                    rel="noreferrer"
                    className="underline"
                    style={{ color: "var(--accent-text)" }}
                  >
                    DB-IP.com
                  </a>{" "}
                  (CC BY 4.0) · Country flag icons by flag-icons (MIT).
                </p>
                {status && (
                  <div className="glass-subtle rounded p-3 text-[11px] flex flex-col gap-1 tabular-nums">
                    <div>Service version: v{status.version}</div>
                    <div>Uptime: {status.uptime_secs}s</div>
                    <div>Database size: {formatBytes(status.db_size_bytes)}</div>
                    <div>Dropped ETW events: {status.dropped_events}</div>
                    {enrichment && (
                      <div>
                        DNS cache: {enrichment.dns_cache_size} · rDNS cache:{" "}
                        {enrichment.rdns_cache_size} (dropped {enrichment.dropped_lookups})
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>

        {/* Footer */}
        <div
          className="h-11 px-4 border-t flex items-center justify-end shrink-0"
          style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-strip-bg)" }}
        >
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1 rounded text-[11px] font-semibold cursor-pointer"
            style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
