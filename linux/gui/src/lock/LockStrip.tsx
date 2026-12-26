// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { lockApi } from "../remoteApi";
import { messageOf } from "../manage/parts";
import { plain } from "../remote/logic";
import { LockDialog } from "./LockDialog";
import { clockTime, lockState } from "./logic";
import { useLock } from "./useLock";

/** Says above the page that changes need permission. Shows nothing while there is no lock. */
export function LockStrip() {
  const { lock, now } = useLock();
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState("");
  if (!lock?.locked) return null;
  const open = lockState(lock, now) === "open";
  const close = () => { setError(""); lockApi.close().catch(e => setError(messageOf(e))); };
  return <>
    <div role="status" className="lock-strip" data-open={open || undefined}>
      <span>
        <strong>{lock.owner ? `Managed by ${plain(lock.owner.name)}.` : "Nettle is locked."}</strong>{" "}
        <span>
          {error || (open ? `Changes are allowed until ${clockTime(lock.open_until!)}.` : "You can look at everything. Changes need permission.")}
        </span>
      </span>
      <button type="button" onClick={open ? close : () => setAsking(true)} className="mg-button mg-small">
        {open ? "Lock now" : "Unlock"}
      </button>
    </div>
    {asking && <LockDialog task="open" lock={lock} onClose={() => setAsking(false)} />}
  </>;
}
