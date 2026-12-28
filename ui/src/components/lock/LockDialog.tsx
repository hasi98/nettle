// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import { lockApi, type AdminAction } from "../../remoteApi";
import type { LockStatus } from "../../remoteTypes";
import { formatTime } from "../../utils/format";
import { plain } from "../remote/logic";
import { Dialog, useAction } from "../remote/ui";
import "../remote/remote.css";
import { NewPasscodeFields, NO_PASSCODE, PasscodeField } from "./fields";
import { mustWait, newPasscodeProblem } from "./logic";
import { useLock } from "./useLock";

export type LockTask = "open" | "remove" | "change";

const TASKS: Record<LockTask, { title: string; text: string; action: string; admin: AdminAction }> = {
  open: { title: "Nettle is locked on this PC", text: "Unlock it for 10 minutes, then try again.", action: "Unlock", admin: "open" },
  remove: { title: "Remove the lock?", text: "Everyone who uses this PC can then change blocks, speed limits and settings.", action: "Remove lock", admin: "off" },
  change: { title: "Set a new passcode", text: "The new passcode opens the lock on this PC.", action: "Save passcode", admin: "passcode" },
};

/** Asks for the passcode, or lets Windows ask for an administrator. */
export function LockDialog({ task, lock, onClose }: { task: LockTask; lock: LockStatus; onClose: () => void }) {
  const { now } = useLock();
  const { title, text, action, admin } = TASKS[task];
  const [passcode, setPasscode] = useState("");
  const [fresh, setFresh] = useState(NO_PASSCODE);
  const { busy, error, setError, run } = useAction();
  const waits = mustWait(lock, now);
  const problem = () => (task === "change" ? newPasscodeProblem(fresh.passcode, fresh.again) : null);

  const withPasscode = () => {
    const wrong = passcode ? problem() : "Enter the passcode.";
    if (wrong) return setError(wrong);
    void run(async () => {
      try {
        await (task === "open" ? lockApi.open(passcode) : task === "remove" ? lockApi.remove(passcode) : lockApi.setPasscode(fresh.passcode, passcode));
      } catch (e) {
        setPasscode("");
        throw e;
      }
    }, onClose);
  };
  const withAdmin = () => {
    const wrong = problem();
    if (wrong) return setError(wrong);
    void run(async () => {
      if (!await lockApi.asAdmin(admin, task === "change" ? fresh.passcode : null)) throw new Error("Nothing was changed. A Windows administrator has to agree.");
    }, onClose);
  };

  return (
    <Dialog title={title} onClose={onClose}>
      <form onSubmit={e => { e.preventDefault(); if (busy) return; if (lock.has_passcode && !waits) withPasscode(); else withAdmin(); }}>
        <p>{text}</p>
        {lock.owner && <p>This PC is managed by <b>{plain(lock.owner.name)}</b>. {task === "open" ? "You can also ask for the change to be made there." : task === "remove" ? "After this, it no longer manages the lock." : ""}</p>}
        {lock.has_passcode && <PasscodeField focus label={task === "change" ? "Old passcode" : "Passcode"} value={passcode} disabled={waits} bad={!!error} onChange={setPasscode} />}
        {waits && <p role="status">There were too many wrong tries. The passcode works again at {formatTime(lock.wait_until!)}.</p>}
        {task === "change" && <NewPasscodeFields focus={!lock.has_passcode} value={fresh} onChange={setFresh} />}
        {error && <p role="alert" className="rm-error">{plain(error)}</p>}
        {busy && <p role="status">Please wait. If Windows asks, an administrator has to agree.</p>}
        <div className="rm-actions">
          {lock.has_passcode && <button type="button" className="rm-btn rm-first" disabled={busy} onClick={withAdmin}>Use an administrator</button>}
          <button type="button" className="rm-btn" disabled={busy} onClick={onClose}>Cancel</button>
          <button className={`rm-btn ${task === "remove" ? "rm-danger" : "rm-primary"}`} disabled={busy || (lock.has_passcode && waits)}>
            {lock.has_passcode ? action : "Ask an administrator"}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/** Opens by itself when the service refuses a change made in this window. */
export function UnlockPrompt({ window, turn = 0 }: { window: "main" | "settings"; turn?: number }) {
  const { lock } = useLock();
  const [open, setOpen] = useState(false);
  useEffect(() => lockApi.onRefused(target => { if (target === window) setOpen(true); }), [window]);
  // Someone wants to unlock Nettle from another window.
  useEffect(() => { if (turn) setOpen(true); }, [turn]);
  return open && lock?.locked ? <LockDialog task="open" lock={lock} onClose={() => setOpen(false)} /> : null;
}
