// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { listen } from "@tauri-apps/api/event";
import { openUrl } from "@tauri-apps/plugin-opener";
import { useCallback, useEffect, useState } from "react";
import type {
  AccentColor,
  AlertSettings,
  AppAlertPrefRow,
  DataPlanConfig,
  DataPlanCycle,
  DataPlanStatus,
  EnrichmentStatus,
  ServiceStatus,
  ThemeMode,
  UiSettings,
  UpdateCheckResult,
  UpdateProgressEvent,
} from "../types";
import { formatBytes } from "../utils/format";
import { LockSection } from "./lock/LockSection";
import { ProblemReport } from "./ProblemReport";

const ACCENT_THEMES: Array<{ id: AccentColor; label: string; swatch: string }> = [
  { id: "emerald", label: "Emerald", swatch: "#22c55e" },
  { id: "ocean", label: "Ocean", swatch: "#3b82f6" },
  { id: "indigo", label: "Indigo", swatch: "#818cf8" },
  { id: "teal", label: "Teal", swatch: "#14b8a6" },
  { id: "amber", label: "Amber", swatch: "#f59e0b" },
  { id: "rose", label: "Rose", swatch: "#f43f5e" },
];

export type SettingsSection = "general" | "appearance" | "data-plan" | "alerts" | "lock" | "privacy" | "updates" | "about";

const SECTIONS: Array<{ id: SettingsSection; label: string }> = [
  { id: "general", label: "General" },
  { id: "appearance", label: "Appearance" },
  { id: "data-plan", label: "Data Plan" },
  { id: "alerts", label: "Alerts & Notifications" },
  { id: "lock", label: "Lock" },
  { id: "privacy", label: "Privacy & GeoIP" },
  { id: "updates", label: "Updates" },
  { id: "about", label: "About" },
];

export function SettingsModal({
  detached = false,
  open,
  initialSection = "general",
  onClose,
  settings,
  osReduceTransparency,
  status,
  availableUpdate,
  onUpdateChecked,
  onDataPlanChanged,
  onUpdateSettings,
}: {
  detached?: boolean;
  open: boolean;
  initialSection?: SettingsSection;
  onClose: () => void;
  settings: UiSettings;
  osReduceTransparency: boolean;
  status: ServiceStatus | null;
  availableUpdate?: UpdateCheckResult | null;
  onUpdateChecked?: (res: UpdateCheckResult) => void;
  onDataPlanChanged?: (status: DataPlanStatus) => void;
  onUpdateSettings: (next: UiSettings) => void;
}) {
  const [section, setSection] = useState<SettingsSection>(initialSection);
  const [offset, setOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [enrichment, setEnrichment] = useState<EnrichmentStatus | null>(null);
  const [alertSettings, setAlertSettings] = useState<AlertSettings | null>(null);
  const [dataPlan, setDataPlan] = useState<DataPlanStatus | null>(null);
  const [dataPlanError, setDataPlanError] = useState<string | null>(null);
  const [dataPlanUnit, setDataPlanUnit] = useState<"GB" | "MB">("GB");
  const [limitDraft, setLimitDraft] = useState("100");
  const [resetDayDraft, setResetDayDraft] = useState("1");
  const [offsetDraft, setOffsetDraft] = useState("0");
  const [warn1Draft, setWarn1Draft] = useState("75");
  const [warn2Draft, setWarn2Draft] = useState("90");
  const [dataPlanSavedMsg, setDataPlanSavedMsg] = useState<string | null>(null);
  const [mutedApps, setMutedApps] = useState<AppAlertPrefRow[]>([]);
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [learningResetMsg, setLearningResetMsg] = useState<string | null>(null);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(availableUpdate ?? null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [installingUpdate, setInstallingUpdate] = useState(false);

  const effectiveReduce = settings.reduce_transparency || osReduceTransparency;
  const unitBase = settings.binary_units ? 1024 : 1000;
  const unitKbLabel = settings.binary_units ? "KiB" : "KB";
  const unitMbLabel = settings.binary_units ? "MiB" : "MB";
  const unitGbLabel = settings.binary_units ? "GiB" : "GB";

  const loadData = useCallback(() => {
    invoke<EnrichmentStatus>("get_enrichment_status")
      .then(setEnrichment)
      .catch(() => setEnrichment(null));
    invoke<AlertSettings>("get_alert_settings")
      .then(setAlertSettings)
      .catch(() => {});
    setDataPlanError(null);
    invoke<DataPlanStatus>("get_data_plan")
      .then((dp) => {
        setDataPlan(dp);
        setDataPlanError(null);
        const gb = dp.config.limit_bytes / (unitBase * unitBase * unitBase);
        const unit: "GB" | "MB" = gb >= 1 || dp.config.limit_bytes === 0 ? "GB" : "MB";
        setDataPlanUnit(unit);
        const mult = unit === "GB" ? unitBase * unitBase * unitBase : unitBase * unitBase;
        setLimitDraft(String(Math.max(1, Math.round(dp.config.limit_bytes / mult))));
        setResetDayDraft(String(dp.config.reset_day));
        setOffsetDraft(String(Math.round(dp.config.offset_bytes / (unitBase * unitBase))));
        setWarn1Draft(String(dp.config.warn_pct_1));
        setWarn2Draft(String(dp.config.warn_pct_2));
      })
      .catch((err) => {
        setDataPlan(null);
        setDataPlanError(String(err));
      });
    invoke<AppAlertPrefRow[]>("get_muted_apps")
      .then(setMutedApps)
      .catch(() => {});
    invoke<boolean>("get_autostart_enabled")
      .then(setAutostartEnabled)
      .catch(() => {});
  }, [unitBase]);

  useEffect(() => {
    if (open) {
      setSection(initialSection);
      setOffset({ x: 0, y: 0 });
    }
  }, [open, initialSection]);

  useEffect(() => {
    if (open) loadData();
  }, [open, loadData]);

  useEffect(() => {
    if (open && availableUpdate) setUpdateResult(availableUpdate);
  }, [open, availableUpdate]);

  useEffect(() => {
    if (!open) return;
    const unlisten = listen<UpdateProgressEvent>("nettle:update-progress", (ev) => {
      setUpdateProgress(ev.payload);
    });
    return () => {
      unlisten.then((fn) => fn());
    };
  }, [open, detached]);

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
    if (!updateResult?.installer_url || !updateResult?.installer_name || !updateResult.sha256sums_url) return;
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
    if (e.button !== 0) return;
    if (detached) {
      void getCurrentWindow().startDragging();
      return;
    }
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
      className={(detached ? "detached " : "") + "fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-[2px] p-4"}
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
          className="settings-title h-9 px-3.5 flex items-center justify-between border-b shrink-0 cursor-default select-none"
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
            className="w-[168px] max-w-[36%] border-r py-2 flex flex-col gap-0.5 shrink-0 overflow-y-auto [&>*]:shrink-0"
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

          <div className="flex-1 min-w-0 p-5 overflow-auto text-[12px] flex flex-col gap-4 [&>*]:shrink-0 [overflow-wrap:anywhere]">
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

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(settings.binary_units)}
                    onChange={(e) => {
                      const nextBinary = e.target.checked;
                      onUpdateSettings({ ...settings, binary_units: nextBinary });
                      if (alertSettings) {
                        const nextAlerts = { ...alertSettings, binary_units: nextBinary };
                        setAlertSettings(nextAlerts);
                        invoke("update_alert_settings", { settings: nextAlerts }).catch(() => {});
                      }
                    }}
                    className="mt-0.5 accent-[var(--accent)]"
                  />
                  <div>
                    <div className="font-medium">Binary units (MiB/KiB)</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      Use 1024-based units (KiB, MiB, GiB) instead of decimal SI units (KB, MB, GB) used by ISPs and GlassWire.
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

                <div>
                  <div className="flex items-center justify-between gap-3">
                    <strong className="font-semibold">Mode visual effects</strong>
                    <div role="group" aria-label="Mode visual effects" className="inline-flex glass-subtle rounded-md p-0.5">
                      {(["off", "subtle", "enhanced"] as const).map(level => {
                        const active = (settings.mode_effects ?? "subtle") === level;
                        return <button type="button" key={level} aria-pressed={active}
                          className="px-3 py-1 rounded text-[11px] font-medium capitalize cursor-pointer"
                          style={active ? { backgroundColor: "var(--accent)", color: "var(--accent-on, #101816)" } : undefined}
                          onClick={() => onUpdateSettings({ ...settings, mode_effects: level })}>{level}</button>;
                      })}
                    </div>
                  </div>
                  <p className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
                    Highlight the active mode around the window and on the tray icon.
                  </p>
                </div>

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

            {section === "data-plan" && (
              <>
                <h2 className="text-[14px] font-semibold">Data Plan &amp; Bandwidth Counter</h2>
                {dataPlan ? (
                  <div className="flex flex-col gap-3">
                    <label className="flex items-start gap-2.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={dataPlan.config.enabled}
                        onChange={async () => {
                          const nextCfg: DataPlanConfig = {
                            ...dataPlan.config,
                            enabled: !dataPlan.config.enabled,
                          };
                          const saved = await invoke<DataPlanStatus>("save_data_plan", { config: nextCfg });
                          setDataPlan(saved);
                          onDataPlanChanged?.(saved);
                        }}
                        className="mt-0.5 accent-[var(--accent)]"
                      />
                      <div>
                        <div className="font-medium">Enable data plan quota tracking</div>
                        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          Tracks total download + upload in your billing cycle and notifies you as you approach the limit.
                        </div>
                      </div>
                    </label>

                    <label className="flex items-start gap-2.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={dataPlan.config.exclude_lan}
                        onChange={async () => {
                          const nextCfg: DataPlanConfig = {
                            ...dataPlan.config,
                            exclude_lan: !dataPlan.config.exclude_lan,
                          };
                          const saved = await invoke<DataPlanStatus>("save_data_plan", { config: nextCfg });
                          setDataPlan(saved);
                          onDataPlanChanged?.(saved);
                        }}
                        className="mt-0.5 accent-[var(--accent)]"
                      />
                      <div>
                        <div className="font-medium">Ignore local / LAN traffic</div>
                        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          Excludes private network, link-local, and multicast transfers from your data cap meter while still showing them in Traffic Monitor.
                        </div>
                      </div>
                    </label>

                    {/* Live Cycle Meter */}
                    <div className="glass-subtle rounded-lg p-3 flex flex-col gap-2">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="font-medium">
                          {formatBytes(dataPlan.used_bytes)} / {formatBytes(dataPlan.config.limit_bytes)}
                        </span>
                        <span
                          className="tabular-nums font-medium"
                          style={{
                            color:
                              dataPlan.used_pct >= 100
                                ? "var(--status-err)"
                                : dataPlan.used_pct >= dataPlan.config.warn_pct_1
                                  ? "var(--status-warn)"
                                  : "var(--accent-text)",
                          }}
                        >
                          {dataPlan.overage_bytes > 0
                            ? `Over by ${formatBytes(dataPlan.overage_bytes)}`
                            : `${formatBytes(dataPlan.remaining_bytes)} left (${Math.min(100, dataPlan.used_pct).toFixed(1)}%)`}
                        </span>
                      </div>
                      <div
                        className="w-full h-2 rounded-full overflow-hidden"
                        style={{ backgroundColor: "var(--glass-border)" }}
                      >
                        <div
                          className="h-full transition-all"
                          style={{
                            width: `${Math.min(100, Math.max(0, dataPlan.used_pct))}%`,
                            backgroundColor:
                              dataPlan.used_pct >= 100
                                ? "var(--status-err)"
                                : dataPlan.used_pct >= dataPlan.config.warn_pct_1
                                  ? "var(--status-warn)"
                                  : "var(--accent)",
                          }}
                        />
                      </div>
                      <div className="flex items-center justify-between text-[10px]" style={{ color: "var(--text-secondary)" }}>
                        <span>
                          Since {new Date(dataPlan.cycle_start_ts * 1000).toLocaleDateString()}
                          {dataPlan.cycle_end_ts
                            ? ` · Resets ${new Date(dataPlan.cycle_end_ts * 1000).toLocaleDateString()}`
                            : " · One-time"}
                        </span>
                        <button
                          type="button"
                          onClick={async () => {
                            const reset = await invoke<DataPlanStatus>("reset_data_plan");
                            setDataPlan(reset);
                            onDataPlanChanged?.(reset);
                            setDataPlanSavedMsg("Counter reset.");
                            setTimeout(() => setDataPlanSavedMsg(null), 2000);
                          }}
                          className="px-2 py-0.5 rounded glass-subtle hover:bg-white/10 cursor-pointer"
                        >
                          Reset counter
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 gap-3 text-[11px]">
                      <label className="flex flex-col gap-1">
                        <span style={{ color: "var(--text-secondary)" }}>Data limit</span>
                        <div className="flex gap-1.5">
                          <input
                            type="number"
                            min={1}
                            max={100000}
                            value={limitDraft}
                            onChange={(e) => setLimitDraft(e.target.value)}
                            onBlur={async () => {
                              const mult = dataPlanUnit === "GB" ? unitBase * unitBase * unitBase : unitBase * unitBase;
                              const maxVal = dataPlanUnit === "GB" ? 100000 : 100000 * unitBase;
                              const parsed = Math.min(maxVal, Math.max(1, Math.round(Number(limitDraft) || 1)));
                              setLimitDraft(String(parsed));
                              const saved = await invoke<DataPlanStatus>("save_data_plan", {
                                config: { ...dataPlan.config, limit_bytes: parsed * mult },
                              });
                              setDataPlan(saved);
                              onDataPlanChanged?.(saved);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") (e.currentTarget as HTMLInputElement).blur();
                            }}
                            className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg glass-subtle outline-none text-[12px]"
                          />
                          <select
                            value={dataPlanUnit}
                            onChange={async (e) => {
                              const nextUnit = e.target.value as "GB" | "MB";
                              setDataPlanUnit(nextUnit);
                              const mult = nextUnit === "GB" ? unitBase * unitBase * unitBase : unitBase * unitBase;
                              const parsed = Math.max(1, Math.round(Number(limitDraft) || 1));
                              const saved = await invoke<DataPlanStatus>("save_data_plan", {
                                config: { ...dataPlan.config, limit_bytes: parsed * mult },
                              });
                              setDataPlan(saved);
                              onDataPlanChanged?.(saved);
                            }}
                            className="px-2 py-1.5 rounded-lg glass-subtle outline-none text-[11px] cursor-pointer"
                          >
                            <option value="GB">{unitGbLabel}</option>
                            <option value="MB">{unitMbLabel}</option>
                          </select>
                        </div>
                      </label>

                      <label className="flex flex-col gap-1">
                        <span style={{ color: "var(--text-secondary)" }}>Billing cycle</span>
                        <select
                          value={dataPlan.config.cycle}
                          onChange={async (e) => {
                            const cycle = e.target.value as DataPlanCycle;
                            const nextReset = cycle === "weekly" ? 1 : cycle === "monthly" ? 1 : dataPlan.config.reset_day;
                            setResetDayDraft(String(nextReset));
                            const saved = await invoke<DataPlanStatus>("save_data_plan", {
                              config: {
                                ...dataPlan.config,
                                cycle,
                                reset_day: nextReset,
                              },
                            });
                            setDataPlan(saved);
                            onDataPlanChanged?.(saved);
                          }}
                          className="px-2.5 py-1.5 rounded-lg glass-subtle outline-none text-[12px] cursor-pointer"
                        >
                          <option value="monthly">Monthly</option>
                          <option value="weekly">Weekly</option>
                          <option value="daily">Daily</option>
                          <option value="custom">One-time / Custom</option>
                        </select>
                      </label>

                      {dataPlan.config.cycle === "monthly" && (
                        <label className="flex flex-col gap-1">
                          <span style={{ color: "var(--text-secondary)" }}>Reset day of month (1–31)</span>
                          <input
                            type="number"
                            min={1}
                            max={31}
                            value={resetDayDraft}
                            onChange={(e) => setResetDayDraft(e.target.value)}
                            onBlur={async () => {
                              const d = Math.min(31, Math.max(1, Math.round(Number(resetDayDraft) || 1)));
                              setResetDayDraft(String(d));
                              const saved = await invoke<DataPlanStatus>("save_data_plan", {
                                config: { ...dataPlan.config, reset_day: d },
                              });
                              setDataPlan(saved);
                              onDataPlanChanged?.(saved);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") (e.currentTarget as HTMLInputElement).blur();
                            }}
                            className="px-2.5 py-1.5 rounded-lg glass-subtle outline-none text-[12px]"
                          />
                        </label>
                      )}

                      {dataPlan.config.cycle === "weekly" && (
                        <label className="flex flex-col gap-1">
                          <span style={{ color: "var(--text-secondary)" }}>Reset day of week</span>
                          <select
                            value={dataPlan.config.reset_day % 7}
                            onChange={async (e) => {
                              const saved = await invoke<DataPlanStatus>("save_data_plan", {
                                config: { ...dataPlan.config, reset_day: Number(e.target.value) || 0 },
                              });
                              setDataPlan(saved);
                              onDataPlanChanged?.(saved);
                            }}
                            className="px-2.5 py-1.5 rounded-lg glass-subtle outline-none text-[12px] cursor-pointer"
                          >
                            <option value={0}>Sunday</option>
                            <option value={1}>Monday</option>
                            <option value={2}>Tuesday</option>
                            <option value={3}>Wednesday</option>
                            <option value={4}>Thursday</option>
                            <option value={5}>Friday</option>
                            <option value={6}>Saturday</option>
                          </select>
                        </label>
                      )}

                      <label className="flex flex-col gap-1">
                        <span style={{ color: "var(--text-secondary)" }}>Already used offset ({unitMbLabel})</span>
                        <input
                          type="number"
                          min={0}
                          value={offsetDraft}
                          onChange={(e) => setOffsetDraft(e.target.value)}
                          onBlur={async () => {
                            const mb = Math.max(0, Math.round(Number(offsetDraft) || 0));
                            setOffsetDraft(String(mb));
                            const saved = await invoke<DataPlanStatus>("save_data_plan", {
                              config: { ...dataPlan.config, offset_bytes: mb * unitBase * unitBase },
                            });
                            setDataPlan(saved);
                            onDataPlanChanged?.(saved);
                          }}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") (e.currentTarget as HTMLInputElement).blur();
                          }}
                          className="px-2.5 py-1.5 rounded-lg glass-subtle outline-none text-[12px]"
                        />
                      </label>
                    </div>

                    <div className="pt-2 border-t flex flex-col gap-2" style={{ borderColor: "var(--glass-border)" }}>
                      <div className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                        Notification thresholds
                      </div>
                      <div className="grid grid-cols-2 gap-3 text-[11px]">
                        <label className="flex flex-col gap-1">
                          <span style={{ color: "var(--text-secondary)" }}>First warning (%)</span>
                          <input
                            type="number"
                            min={10}
                            max={98}
                            value={warn1Draft}
                            onChange={(e) => setWarn1Draft(e.target.value)}
                            onBlur={async () => {
                              const v = Math.min(98, Math.max(10, Math.round(Number(warn1Draft) || 75)));
                              setWarn1Draft(String(v));
                              const saved = await invoke<DataPlanStatus>("save_data_plan", {
                                config: { ...dataPlan.config, warn_pct_1: v },
                              });
                              setDataPlan(saved);
                              onDataPlanChanged?.(saved);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") (e.currentTarget as HTMLInputElement).blur();
                            }}
                            className="px-2.5 py-1.5 rounded-lg glass-subtle outline-none text-[12px]"
                          />
                        </label>
                        <label className="flex flex-col gap-1">
                          <span style={{ color: "var(--text-secondary)" }}>Second warning (%)</span>
                          <input
                            type="number"
                            min={10}
                            max={99}
                            value={warn2Draft}
                            onChange={(e) => setWarn2Draft(e.target.value)}
                            onBlur={async () => {
                              const v = Math.min(99, Math.max(10, Math.round(Number(warn2Draft) || 90)));
                              setWarn2Draft(String(v));
                              const saved = await invoke<DataPlanStatus>("save_data_plan", {
                                config: { ...dataPlan.config, warn_pct_2: v },
                              });
                              setDataPlan(saved);
                              onDataPlanChanged?.(saved);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") (e.currentTarget as HTMLInputElement).blur();
                            }}
                            className="px-2.5 py-1.5 rounded-lg glass-subtle outline-none text-[12px]"
                          />
                        </label>
                      </div>
                      <label className="flex items-center gap-2 text-[11px] cursor-pointer">
                        <input
                          type="checkbox"
                          checked={dataPlan.config.warn_at_100}
                          onChange={async () => {
                            const saved = await invoke<DataPlanStatus>("save_data_plan", {
                              config: { ...dataPlan.config, warn_at_100: !dataPlan.config.warn_at_100 },
                            });
                            setDataPlan(saved);
                            onDataPlanChanged?.(saved);
                          }}
                          className="accent-[var(--accent)]"
                        />
                        <span>Notify when 100% of limit is reached</span>
                      </label>
                      {dataPlanSavedMsg && (
                        <span className="text-[11px]" style={{ color: "var(--accent-text)" }}>
                          {dataPlanSavedMsg}
                        </span>
                      )}
                    </div>
                  </div>
                ) : dataPlanError ? (
                  <div className="flex flex-col gap-2 text-[11px]">
                    <p style={{ color: "var(--status-err)" }}>
                      Could not load data plan settings: {dataPlanError}
                    </p>
                    <button
                      type="button"
                      onClick={loadData}
                      className="self-start px-3 py-1 rounded glass-subtle hover:bg-white/10 cursor-pointer"
                    >
                      Retry
                    </button>
                  </div>
                ) : (
                  <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    Loading data plan settings...
                  </p>
                )}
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
                    className="relative inline-flex items-center h-[18px] w-[30px] shrink-0 cursor-pointer rounded-full p-[2px] transition-colors"
                    style={{
                      backgroundColor: settings.desktop_notifications_enabled
                        ? "var(--accent)"
                        : "var(--glass-subtle-bg)",
                      border: "1px solid var(--glass-border)",
                    }}
                  >
                    <span
                      className={`inline-block h-[12px] w-[12px] rounded-full bg-white shadow transition-transform ${
                        settings.desktop_notifications_enabled ? "translate-x-[12px]" : "translate-x-0"
                      }`}
                    />
                  </button>
                </div>

                {/* Notification duration timer */}
                <label className="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" disabled={!settings.desktop_notifications_enabled}
                    checked={settings.mode_notifications ?? true}
                    onChange={event => onUpdateSettings({ ...settings, mode_notifications: event.target.checked })} />
                  Notify me when a network mode starts automatically
                </label>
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
                          {
                            label: "Data plan limits and used up allowances",
                            hk: "history_data_plan",
                            tk: "toast_data_plan",
                          },
                            {
                              label: "New devices on local networks",
                              hk: "history_device",
                              tk: "toast_device",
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
                        <span style={{ color: "var(--text-secondary)" }}>New app floor ({unitKbLabel})</span>
                        <input
                          type="number"
                          min={1}
                          value={Math.round(alertSettings.first_app_min_bytes / unitBase)}
                          onChange={(e) =>
                            updateAlertSettings({
                              ...alertSettings,
                              first_app_min_bytes: Math.max(1, Number(e.target.value) || 1) * unitBase,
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
                        <span style={{ color: "var(--text-secondary)" }}>Download spike ({unitMbLabel}/10m)</span>
                        <input
                          type="number"
                          min={1}
                          value={Math.round(alertSettings.spike_min_down_bytes / (unitBase * unitBase))}
                          onChange={(e) =>
                            updateAlertSettings({
                              ...alertSettings,
                              spike_min_down_bytes:
                                Math.max(1, Number(e.target.value) || 200) * unitBase * unitBase,
                            })
                          }
                          className="glass-subtle rounded px-2 py-1 w-20 text-[12px] tabular-nums"
                        />
                      </label>
                      <label className="flex items-center justify-between gap-2">
                        <span style={{ color: "var(--text-secondary)" }}>Upload spike ({unitMbLabel}/10m)</span>
                        <input
                          type="number"
                          min={1}
                          value={Math.round(alertSettings.spike_min_up_bytes / (unitBase * unitBase))}
                          onChange={(e) =>
                            updateAlertSettings({
                              ...alertSettings,
                              spike_min_up_bytes:
                                Math.max(1, Number(e.target.value) || 50) * unitBase * unitBase,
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

            {section === "lock" && <LockSection />}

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
                          {updateResult.sha256sums_url ? " · SHA-256 manifest available" : ""}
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
                      {updateResult.installer_url && updateResult.sha256sums_url ? (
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
                <ProblemReport />
              </>
            )}
          </div>
        </div>

        {/* Footer */}
        <div
          className="h-11 px-4 border-t flex items-center justify-between shrink-0"
          style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-strip-bg)" }}
        >
          <button
            type="button"
            title="Donate on Ko-fi (opens in your browser)"
            className="group flex items-center gap-1.5 py-1 rounded text-[11px] cursor-pointer hover:underline"
            style={{ color: "var(--text-secondary)" }}
            onClick={() => {
              const url = "https://ko-fi.com/nettleapp";
              void openUrl(url).catch(() => window.alert(`Couldn't open your browser. Visit ${url}`));
            }}
          >
            <svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24"
              stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round"
              className="fill-transparent transition-colors group-hover:text-rose-500 group-hover:fill-rose-500">
              <path d="M12 21 3.5 12.5a5.7 5.7 0 0 1 8-8l.5.5.5-.5a5.7 5.7 0 0 1 8 8Z" />
            </svg>
            Support Nettle
          </button>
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
