// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke, isTauri } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { useTheme } from "../theme";
import { Segments } from "../ui";
import { Failure, messageOf, Switch, useAction } from "./parts";

interface DesktopSettings { autostart: boolean; notifications: boolean; close_to_tray: boolean }

export function DesktopSection() {
  const [theme, setTheme] = useTheme();
  const [settings, setSettings] = useState<DesktopSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const { busy, error, run } = useAction();
  useEffect(() => {
    if (!isTauri()) return;
    let gone = false;
    invoke<DesktopSettings>("get_desktop_settings")
      .then((found) => { if (!gone) setSettings(found); }, (e) => { if (!gone) setLoadError(messageOf(e)); });
    return () => { gone = true; };
  }, []);
  const set = (change: Partial<DesktopSettings>) => run("desktop", async () => {
    const next = { ...settings!, ...change };
    await invoke("set_desktop_settings", { settings: next });
    setSettings(next);
  });

  return <section className="mg-section"><h2>This app</h2>
    <div className="mg-field"><span>Theme</span>
      <Segments value={theme} onChange={setTheme} label="Theme"
        options={[{ value: "system", label: "System" }, { value: "light", label: "Light" }, { value: "dark", label: "Dark" }]} />
    </div>
    {!isTauri() && <p className="mg-hint">Start with the desktop and notifications can be set in the installed app, not in this preview.</p>}
    {settings && <>
      <Switch on={settings.autostart} disabled={busy !== null} onChange={(autostart) => void set({ autostart })}>
        <strong>Start with the desktop</strong><small>The Nettle service counts traffic also without this app.</small></Switch>
      <Switch on={settings.notifications} disabled={busy !== null} onChange={(notifications) => void set({ notifications })}>
        <strong>Desktop notifications</strong><small>For alerts that matter, while this app runs.</small></Switch>
      <Switch on={settings.close_to_tray} disabled={busy !== null} onChange={(close_to_tray) => void set({ close_to_tray })}>
        <strong>Keep running when the window is closed</strong><small>The app stays in the system tray.</small></Switch>
    </>}
    <Failure error={loadError ?? error} />
  </section>;
}
