// SPDX-License-Identifier: GPL-3.0-or-later
import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useState } from "react";

// Also marks the page, because the window frame is not drawn while maximized.
export function useMaximized(): boolean {
  const [maximized, setMaximized] = useState(false);
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    const update = (value: boolean) => { if (!disposed) setMaximized(value); };
    const pending = listen<boolean>("nettle:window-maximized", event => update(event.payload));
    void pending.then(() => getCurrentWindow().isMaximized()).then(update).catch(() => {});
    return () => {
      disposed = true;
      void pending.then(unlisten => unlisten()).catch(() => {});
    };
  }, []);
  useEffect(() => {
    document.documentElement.toggleAttribute("data-maximized", maximized);
  }, [maximized]);
  return maximized;
}
