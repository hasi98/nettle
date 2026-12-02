// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { EnrichmentStatus, ServiceStatus, ThemeMode, UiSettings } from "../types";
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

  const loadEnrichment = () => {
    invoke<EnrichmentStatus>("get_enrichment_status")
      .then(setEnrichment)
      .catch(() => setEnrichment(null));
  };

  useEffect(() => {
    loadEnrichment();
  }, []);

  const formatDbDate = (epoch: number | null | undefined) =>
    epoch ? new Date(epoch * 1000).toLocaleDateString() : "Not installed";

  return (
    <div className="flex flex-col gap-5">
      <section className="glass-card rounded-2xl p-6 flex flex-col gap-4">
        <h2 className="text-[16px] font-semibold">Appearance</h2>
        <div className="divide-y" style={{ borderColor: "var(--glass-border)" }}>
          <div className="py-3 flex items-center justify-between gap-4">
            <div>
              <p className="text-[14px] font-medium">Theme</p>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                Choose frosted dark, frosted light, or follow Windows
              </p>
            </div>
            <div className="inline-flex items-center gap-1 p-1 rounded-[10px] glass-subtle">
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

      <section className="glass-card rounded-2xl p-6 flex flex-col gap-4">
        <h2 className="text-[16px] font-semibold">Privacy &amp; Enrichment</h2>
        <div className="divide-y" style={{ borderColor: "var(--glass-border)" }}>
          <div className="py-3 flex items-center justify-between gap-4">
            <div>
              <p className="text-[14px] font-medium">Look up hostnames (reverse DNS)</p>
              <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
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

      <section className="glass-card rounded-2xl p-6 flex flex-col gap-2">
        <h2 className="text-[16px] font-semibold">About &amp; Attribution</h2>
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
