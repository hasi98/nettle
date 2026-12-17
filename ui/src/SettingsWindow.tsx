// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { emit, listen } from "@tauri-apps/api/event";
import { useEffect, useState } from "react";
import type { UiSettings, ServiceStatus, UpdateCheckResult } from "./types";
import { SettingsModal, type SettingsSection } from "./components/SettingsModal";
import { resolveIsDark, useAppearance } from "./appearance";

export function SettingsWindow() {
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
  useEffect(() => {
    if (error) void invoke("settings_ui_ready").catch(console.error);
  }, [error]);
  if (!settings) return <div data-tauri-drag-region>{error || "Loading settings…"}</div>;
  return <DetachedSettings settings={settings} reduce={reduce} status={status} section={section} />;
}

function DetachedSettings({ settings, reduce, status, section }: {
  settings: UiSettings; reduce: boolean; status: ServiceStatus | null; section: SettingsSection;
}) {
  useAppearance(settings, reduce);
  useEffect(() => {
    // The themed DOM is committed. Hidden WebView2 windows may suspend animation frames.
    void invoke("settings_ui_ready").catch(console.error);
  }, []);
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
