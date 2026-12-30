// SPDX-License-Identifier: GPL-3.0-or-later
import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useEffect, useState } from "react";

export function isWindowVisible(pageVisible: boolean, nativeActive: boolean): boolean {
  return pageVisible && nativeActive;
}

// Combine browser visibility with the native window's minimized state.
export function useWindowVisibility(): boolean {
  const [pageVisible, setPageVisible] = useState(() => !document.hidden);
  const [nativeActive, setNativeActive] = useState(true);
  useEffect(() => {
    const update = () => setPageVisible(!document.hidden);
    document.addEventListener("visibilitychange", update);
    update();
    let disposed = false;
    let unlisten: (() => void) | undefined;
    if (isTauri()) {
      void listen<boolean>("nettle:window-active", event => {
        update();
        setNativeActive(event.payload);
      })
        .then(fn => { if (disposed) fn(); else unlisten = fn; })
        .catch(() => {});
    }
    return () => {
      disposed = true;
      document.removeEventListener("visibilitychange", update);
      unlisten?.();
    };
  }, []);
  return isWindowVisible(pageVisible, nativeActive);
}
