// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type {
  AlertSettings,
  AppAlertPrefRow,
  EnrichmentStatus,
  ServiceStatus,
  ThemeMode,
  UiSettings,
} from "../types";
import { formatBytes } from "../utils/format";

export function SettingsView({
  settings,
  osReduceTransparency,
  status,
  onUpdateSettings,
}: {
  settings: UiSettings;
  osReduceTransparency: boolean;
  status: ServiceStatus | null;
  onUpdateSettings: (next: UiSettings) => void;
}) {
  const effectiveReduce = settings.reduce_transparency || osReduceTransparency;
  const [enrichment, setEnrichment] = useState<EnrichmentStatus | null>(null);
  const [dlHint, setDlHint] = useState<string | null>(null);
  const [alertSettings, setAlertSettings] = useState<AlertSettings | null>(null);
  const [mutedApps, setMutedApps] = useState<AppAlertPrefRow[]>([]);
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [learningResetMsg, setLearningResetMsg] = useState<string | null>(null);

  const loadEnrichment = useCallback(() => {
    invoke<EnrichmentStatus>("get_enrichment_status")
      .then(setEnrichment)
      .catch(() => setEnrichment(null));
  }, []);

  const loadAlertsConfig = useCallback(() => {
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
    loadEnrichment();
    loadAlertsConfig();
  }, [loadEnrichment, loadAlertsConfig]);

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
    <div className="flex flex-col gap-3.5">
      <section className="glass-card rounded-2xl p-4 flex flex-col gap-3">
        <h2 className="text-[14px] font-semibold">Appearance</h2>
        <div className="divide-y" style={{ borderColor: "var(--glass-border)" }}>
          <div className="py-2.5 flex items-center justify-between gap-4">
            <div>
              <p className="text-[13px] font-medium">Theme</p>
              <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Choose frosted dark, frosted light, or follow Windows
              </p>
            </div>
            <div className="inline-flex items-center gap-1 p-0.5 rounded-lg glass-subtle shrink-0">
              {(["dark", "light", "system"] as ThemeMode[]).map((mode) => {
                const active = settings.theme === mode;
                return (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => onUpdateSettings({ ...settings, theme: mode })}
                    className="px-3 py-1 rounded-[6px] text-[12px] font-medium capitalize cursor-pointer"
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

          <div className="py-3 flex items-center justify-between gap-4">
            <div>
              <p className="text-[14px] font-medium">Reduce transparency</p>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                Swap frosted glass surfaces for solid surfaces
                {osReduceTransparency ? " (enabled by Windows settings)" : ""}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={effectiveReduce}
              aria-label="Reduce transparency"
              onClick={() =>
                onUpdateSettings({
                  ...settings,
                  reduce_transparency: !settings.reduce_transparency,
                })
              }
              className="relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
              style={{
                backgroundColor: effectiveReduce
                  ? "var(--accent)"
                  : "var(--glass-subtle-bg)",
                border: "1px solid var(--glass-border)",
              }}
            >
              <span
                className={`inline-block h-5 w-5 rounded-full bg-white shadow transition-transform ${
                  effectiveReduce ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          <div className="py-3 flex items-center justify-between gap-4">
            <div>
              <p className="text-[14px] font-medium">
                Window vibrancy (Mica / Acrylic)
              </p>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                Optional native window blur (Mica on Windows 11, Acrylic on Windows 10 — Windows 10 Acrylic can stutter on resize). Default OFF.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={settings.window_vibrancy}
              aria-label="Window vibrancy"
              onClick={() =>
                onUpdateSettings({
                  ...settings,
                  window_vibrancy: !settings.window_vibrancy,
                })
              }
              className="relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
              style={{
                backgroundColor: settings.window_vibrancy
                  ? "var(--accent)"
                  : "var(--glass-subtle-bg)",
                border: "1px solid var(--glass-border)",
              }}
            >
              <span
                className={`inline-block h-5 w-5 rounded-full bg-white shadow transition-transform ${
                  settings.window_vibrancy ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>
        </div>
      </section>

      <section className="glass-card rounded-2xl p-4 flex flex-col gap-3">
        <h2 className="text-[14px] font-semibold">Privacy &amp; Enrichment</h2>
        <div className="divide-y" style={{ borderColor: "var(--glass-border)" }}>
          <div className="py-2.5 flex items-center justify-between gap-4">
            <div>
              <p className="text-[13px] font-medium">Look up hostnames (reverse DNS)</p>
              <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Falls back to your system DNS resolver for IPs without a local DNS query; reveals queried IPs to your resolver.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={settings.reverse_dns_enabled}
              aria-label="Look up hostnames (reverse DNS)"
              onClick={() =>
                onUpdateSettings({
                  ...settings,
                  reverse_dns_enabled: !settings.reverse_dns_enabled,
                })
              }
              className="relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
              style={{
                backgroundColor: settings.reverse_dns_enabled
                  ? "var(--accent)"
                  : "var(--glass-subtle-bg)",
                border: "1px solid var(--glass-border)",
              }}
            >
              <span
                className={`inline-block h-5 w-5 rounded-full bg-white shadow transition-transform ${
                  settings.reverse_dns_enabled ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          <div className="py-3 flex items-center justify-between gap-4">
            <div>
              <p className="text-[14px] font-medium">Download GeoIP database updates</p>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                Monthly DB-IP Lite download to %ProgramData%\Nettle\geo\ (City DB:{" "}
                {formatDbDate(enrichment?.geoip.city_db_date)}, ASN DB:{" "}
                {formatDbDate(enrichment?.geoip.asn_db_date)}).
              </p>
              {dlHint && (
                <p className="text-[12px] mt-1" style={{ color: "var(--accent-text)" }}>
                  {dlHint}
                </p>
              )}
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => {
                  loadEnrichment();
                  setDlHint(
                    "To trigger an immediate manual download, run 'nettle-service download-geoip' as Administrator, or drop dbip-city-lite.mmdb and dbip-asn-lite.mmdb into %ProgramData%\\Nettle\\geo\\.",
                  );
                }}
                className="px-3 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
              >
                Download now
              </button>
              <button
                type="button"
                role="switch"
                aria-checked={settings.geoip_auto_download}
                aria-label="Download GeoIP database updates"
                onClick={() =>
                  onUpdateSettings({
                    ...settings,
                    geoip_auto_download: !settings.geoip_auto_download,
                  })
                }
                className="relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
                style={{
                  backgroundColor: settings.geoip_auto_download
                    ? "var(--accent)"
                    : "var(--glass-subtle-bg)",
                  border: "1px solid var(--glass-border)",
                }}
              >
                <span
                  className={`inline-block h-5 w-5 rounded-full bg-white shadow transition-transform ${
                    settings.geoip_auto_download ? "translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>
          </div>
        </div>
      </section>

      <section className="glass-card rounded-2xl p-4 flex flex-col gap-3">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-[14px] font-semibold">Alerts &amp; Startup</h2>
            <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Configure toast delivery, detector thresholds, muted apps, and login startup.
            </p>
          </div>
          <button
            type="button"
            onClick={async () => {
              await invoke("reset_learning");
              setLearningResetMsg("Learning period reset to 7 days from now.");
            }}
            className="px-3 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
          >
            Reset learning period
          </button>
        </div>

        {learningResetMsg && (
          <p className="text-[12px]" style={{ color: "var(--accent-text)" }}>
            {learningResetMsg}
          </p>
        )}

        <div className="divide-y divide-[var(--glass-border)]">
          <div className="py-3 flex items-center justify-between gap-4">
            <div>
              <p className="text-[14px] font-medium">Start Nettle at login (hidden in tray)</p>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                Runs the UI in the system tray so Windows alert notifications can be delivered.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autostartEnabled}
              onClick={async () => {
                const next = await invoke<boolean>("set_autostart_enabled", {
                  enabled: !autostartEnabled,
                });
                setAutostartEnabled(next);
              }}
              className="relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
              style={{
                backgroundColor: autostartEnabled ? "var(--accent)" : "var(--glass-subtle-bg)",
                border: "1px solid var(--glass-border)",
              }}
            >
              <span
                className={`inline-block h-5 w-5 rounded-full bg-white shadow transition-transform ${
                  autostartEnabled ? "translate-x-5" : "translate-x-0"
                }`}
              />
            </button>
          </div>

          {alertSettings && (
            <>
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
                <div key={item.hk} className="py-3 flex items-center justify-between gap-4 flex-wrap">
                  <span className="text-[13px] font-medium">{item.label}</span>
                  <div className="flex items-center gap-4 text-[12px]">
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={alertSettings[item.hk]}
                        onChange={(e) =>
                          updateAlertSettings({
                            ...alertSettings,
                            [item.hk]: e.target.checked,
                          })
                        }
                      />
                      <span>Alert in history</span>
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={alertSettings[item.tk]}
                        onChange={(e) =>
                          updateAlertSettings({
                            ...alertSettings,
                            [item.tk]: e.target.checked,
                          })
                        }
                      />
                      <span>Show toast</span>
                    </label>
                  </div>
                </div>
              ))}

              <div className="py-2.5 grid grid-cols-2 md:grid-cols-4 gap-3 text-[12px]">
                <label className="flex flex-col gap-1">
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
                    className="glass-subtle rounded-lg px-2.5 py-1.5 text-[13px]"
                  />
                </label>
                <label className="flex flex-col gap-1">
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
                    className="glass-subtle rounded-lg px-2.5 py-1.5 text-[13px]"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span style={{ color: "var(--text-secondary)" }}>Download spike floor (MB / 10m)</span>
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
                    className="glass-subtle rounded-lg px-2.5 py-1.5 text-[13px]"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span style={{ color: "var(--text-secondary)" }}>Upload spike floor (MB / 10m)</span>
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
                    className="glass-subtle rounded-lg px-2.5 py-1.5 text-[13px]"
                  />
                </label>
              </div>
            </>
          )}
        </div>

        {mutedApps.length > 0 && (
          <div className="flex flex-col gap-2 pt-2 border-t border-[var(--glass-border)]">
            <span className="text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
              Muted apps
            </span>
            <div className="flex flex-wrap gap-2">
              {mutedApps.map((m) => (
                <div
                  key={m.app_id}
                  className="glass-subtle rounded-lg px-3 py-1.5 text-[12px] flex items-center gap-2"
                >
                  <span>{m.app_name}</span>
                  <button
                    type="button"
                    onClick={async () => {
                      await invoke("set_app_muted", { appId: m.app_id, muted: false });
                      loadAlertsConfig();
                    }}
                    className="underline cursor-pointer"
                    style={{ color: "var(--accent-text)" }}
                  >
                    Unmute
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="glass-card rounded-2xl p-4 flex flex-col gap-1.5">
        <h2 className="text-[14px] font-semibold">About &amp; Attribution</h2>
        <p className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
          Nettle Network Monitor · Licensed under GPL-3.0-or-later
        </p>
        <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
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
          <p className="text-[12px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
            Service v{status.version} · Uptime {status.uptime_secs}s · DB size{" "}
            {formatBytes(status.db_size_bytes)} · Dropped ETW events{" "}
            {status.dropped_events}
            {enrichment
              ? ` · DNS cache ${enrichment.dns_cache_size} · rDNS cache ${enrichment.rdns_cache_size} (dropped ${enrichment.dropped_lookups})`
              : ""}
          </p>
        )}
      </section>
    </div>
  );
}
