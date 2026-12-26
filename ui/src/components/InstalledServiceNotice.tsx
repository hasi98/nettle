// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

const isRunning = () => invoke<boolean>("installed_service_running").catch(() => false);
const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

/** Only the standalone copy ever shows this: it cannot change anything while the installed service runs. */
export function InstalledServiceNotice({ connection, onChanged }: { connection: string; onChanged: () => unknown }) {
  const [running, setRunning] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    void isRunning().then(value => current && setRunning(value));
    return () => { current = false; };
  }, [connection]);

  const takeOver = useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      await invoke("start_local_service", { replaceInstalled: true });
      for (let i = 0; i < 20 && await isRunning(); i++) await wait(1000);
      setRunning(await isRunning());
      await onChanged();
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }, [onChanged]);

  if (!running || dismissed) return null;
  return (
    <div
      role="status"
      className="px-4 py-1.5 border-b flex items-center justify-between gap-3 text-[11px] shrink-0"
      style={{ borderColor: "var(--glass-border)", backgroundColor: "color-mix(in srgb, var(--status-warn) 12%, transparent)" }}
    >
      <span>
        <strong>The installed Nettle is running too.</strong>{" "}
        <span style={{ color: "var(--text-secondary)" }}>
          {error || "This standalone copy can show its data, but not block or limit apps. If you use this copy, the installed one starts again when you quit."}
        </span>
      </span>
      <div className="flex items-center gap-1.5 shrink-0">
        <button type="button" disabled={busy} onClick={() => setDismissed(true)} className="px-2.5 py-0.5 rounded glass-subtle cursor-pointer">
          Not now
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={takeOver}
          className="px-2.5 py-0.5 rounded font-medium cursor-pointer"
          style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
        >
          {busy ? "Switching…" : "Use this copy"}
        </button>
      </div>
    </div>
  );
}
