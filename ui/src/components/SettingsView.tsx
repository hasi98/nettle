// SPDX-License-Identifier: GPL-3.0-or-later

import type { ServiceStatus, ThemeMode, UiSettings } from "../types";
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

      <section className="glass-card rounded-2xl p-6 flex flex-col gap-2">
        <h2 className="text-[16px] font-semibold">About Nettle</h2>
        <p className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
          Nettle Network Monitor · Licensed under GPL-3.0-or-later
        </p>
        {status && (
          <p className="text-[12px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
            Service v{status.version} · Uptime {status.uptime_secs}s · DB size{" "}
            {formatBytes(status.db_size_bytes)} · Dropped ETW events{" "}
            {status.dropped_events}
          </p>
        )}
      </section>
    </div>
  );
}
