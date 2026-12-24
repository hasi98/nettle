// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { emit, listen } from "@tauri-apps/api/event";
import { useEffect, useState } from "react";
import type { UiSettings, ServiceStatus, UpdateCheckResult } from "./types";
import { SettingsModal, type SettingsSection } from "./components/SettingsModal";
import { UnlockPrompt } from "./components/lock/LockDialog";
import { resolveIsDark, useAppearance } from "./appearance";

export function SettingsWindow() {
  const [settings, setSettings] = useState<UiSettings | null>(null);
  const [reduce, setReduce] = useState(false);
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [section, setSection] = useState<SettingsSection>("general");
  const [listenerReady, setListenerReady] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    invoke<UiSettings>("get_ui_settings").then(setSettings).catch(e => setError(String(e)));
    invoke<boolean>("get_os_reduce_transparency").then(setReduce).catch(() => {});
    invoke<ServiceStatus>("get_service_status").then(setStatus).catch(() => {});
    let disposed = false;
    const changed = listen<UiSettings>("nettle:ui-settings-changed", e => setSettings(e.payload));
    const sectionChanged = listen<SettingsSection>("nettle:settings-section", e => setSection(e.payload));
    void sectionChanged.then(() => { if (!disposed) setListenerReady(true); }).catch(console.error);
    return () => {
      disposed = true;
      void changed.then(fn => fn());
      void sectionChanged.then(fn => fn());
    };
  }, []);
  useEffect(() => {
    if (!listenerReady || (!settings && !error)) return;
    // Give WebView2 a rendering opportunity before the native window is shown.
    // Hidden WebViews can suspend animation frames, so also allow a timer.
    let frame = 0;
    let sent = false;
    const ready = () => {
      if (sent) return;
      sent = true;
      void invoke("settings_ui_ready").catch(console.error);
    };
    frame = requestAnimationFrame(() => { frame = requestAnimationFrame(ready); });
    const timer = window.setTimeout(ready, 250);
    return () => {
      sent = true;
      cancelAnimationFrame(frame);
      clearTimeout(timer);
    };
  }, [settings, error, listenerReady]);
  if (!settings) return <div className="settings-loading" data-tauri-drag-region>{error || "Loading settings…"}</div>;
  return <DetachedSettings settings={settings} reduce={reduce} status={status} section={section} />;
}

function DetachedSettings({ settings, reduce, status, section }: {
  settings: UiSettings; reduce: boolean; status: ServiceStatus | null; section: SettingsSection;
}) {
  useAppearance(settings, reduce);
  const [update, setUpdate] = useState<UpdateCheckResult | null>(null);
  useEffect(() => {
    if (section === "updates") {
      invoke<UpdateCheckResult>("check_for_updates").then(setUpdate).catch(() => {});
    }
  }, [section]);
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
    <UnlockPrompt window="settings" />
    {error && <div role="alert" className="fixed bottom-1 left-2 z-[60] text-red-400">{error}</div>}
  </>;
}
