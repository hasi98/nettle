// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { lockApi } from "../../remoteApi";
import { formatTime } from "../../utils/format";
import { plain } from "../remote/logic";
import { LockDialog } from "./LockDialog";
import { lockState } from "./logic";
import { useLock } from "./useLock";

/** Says above the page that changes need permission. Shows nothing while there is no lock. */
export function LockStrip() {
  const { lock, now } = useLock();
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState("");
  if (!lock?.locked) return null;
  const open = lockState(lock, now) === "open";
  const close = () => { setError(""); lockApi.close().catch(e => setError(String(e))); };
  return <>
    <div role="status" className="px-4 py-1.5 border-b flex items-center justify-between gap-3 text-[11px] shrink-0"
      style={{ borderColor: "var(--glass-border)", backgroundColor: `color-mix(in srgb, var(${open ? "--status-warn" : "--accent"}) 10%, transparent)` }}>
      <span>
        <strong>{lock.owner ? `Managed by ${plain(lock.owner.name)}.` : "Nettle is locked."}</strong>{" "}
        <span style={{ color: "var(--text-secondary)" }}>
          {error || (open ? `Changes are allowed until ${formatTime(lock.open_until!)}.` : "You can look at everything. Changes need permission.")}
        </span>
      </span>
      <button type="button" onClick={open ? close : () => setAsking(true)} className="px-2.5 py-0.5 rounded glass-subtle cursor-pointer shrink-0">
        {open ? "Lock now" : "Unlock"}
      </button>
    </div>
    {asking && <LockDialog task="open" lock={lock} onClose={() => setAsking(false)} />}
  </>;
}
