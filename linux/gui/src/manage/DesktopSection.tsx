// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke, isTauri } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { ACCENTS, useLook } from "../theme";
import { Segments } from "../ui";
import { Check, Failure, messageOf, useAction } from "./parts";

interface DesktopSettings { autostart: boolean; notifications: boolean; close_to_tray: boolean }
/** Shown in the preview, where nothing can be saved. */
const SAMPLE: DesktopSettings = { autostart: true, notifications: true, close_to_tray: true };

/** What the app does on this desktop. The app keeps it, not the service. */
export function useDesktop() {
  const [settings, setSettings] = useState<DesktopSettings | null>(isTauri() ? null : SAMPLE);
  const [loadError, setLoadError] = useState<string | null>(null);
  const { busy, error, run } = useAction();
  useEffect(() => {
    if (!isTauri()) return;
    let gone = false;
    invoke<DesktopSettings>("get_desktop_settings")
      .then((found) => { if (!gone) setSettings(found); }, (e) => { if (!gone) setLoadError(messageOf(e)); });
    return () => { gone = true; };
  }, []);
  const set = (change: Partial<DesktopSettings>) => void run("desktop", async () => {
    if (!settings) return;
    const next = { ...settings, ...change };
    if (isTauri()) await invoke("set_desktop_settings", { settings: next });
    setSettings(next);
  });
  return { settings, set, busy: busy !== null, error: loadError ?? error };
}

export function GeneralSection() {
  const { settings, set, busy, error } = useDesktop();
  const [{ binaryUnits }, setLook] = useLook();
  return <>
    <h2>General</h2>
    {settings && <>
      <Check on={settings.autostart} disabled={busy} onChange={(autostart) => set({ autostart })} title="Run Nettle when you sign in (hidden in tray)"
        text="Delivers alert notifications even when the main window is closed. The service counts traffic also without this app." />
      <Check on={settings.close_to_tray} disabled={busy} onChange={(close_to_tray) => set({ close_to_tray })} title="Keep running when the window is closed"
        text="The app stays in the system tray." />
    </>}
    <Failure error={error} />
    <Check on={binaryUnits} onChange={(on) => setLook({ binaryUnits: on })} title="Binary units (MiB/KiB)"
      text="Use 1024-based units (KiB, MiB, GiB) instead of decimal SI units (KB, MB, GB) used by ISPs." />
  </>;
}

export function AppearanceSection() {
  const [{ theme, accent, solid }, setLook] = useLook();
  return <>
    <h2>Appearance</h2>
    <div className="mg-field"><small>Theme</small>
      <Segments value={theme} onChange={(next) => setLook({ theme: next })} label="Theme"
        options={[{ value: "dark", label: "Dark" }, { value: "light", label: "Light" }, { value: "system", label: "System" }]} />
    </div>
    <div className="mg-field"><small>Accent Color</small>
      <div className="st-accents" role="group" aria-label="Accent color">
        {ACCENTS.map((a) => <button key={a.id} type="button" className="mg-button" aria-pressed={accent === a.id}
          style={accent === a.id ? { borderColor: a.color, boxShadow: `0 0 0 1px ${a.color}` } : undefined} onClick={() => setLook({ accent: a.id })}>
          <i style={{ background: a.color }} />{a.label}</button>)}
      </div>
    </div>
    <Check on={solid} onChange={(on) => setLook({ solid: on })} title="Reduce transparency" text="Swap frosted glass surfaces for solid backgrounds." />
  </>;
}
