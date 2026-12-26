// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { lockApi } from "../../remoteApi";
import { formatTime } from "../../utils/format";
import { plain } from "../remote/logic";
import { useAction } from "../remote/ui";
import "../remote/remote.css";
import { NewPasscodeFields, NO_PASSCODE, OpensWith, type Opens } from "./fields";
import { LockDialog, type LockTask } from "./LockDialog";
import { lockState, newPasscodeProblem } from "./logic";
import { useLock } from "./useLock";

/** The Lock page of Settings. */
export function LockSection() {
  const { lock, error, now } = useLock();
  const [task, setTask] = useState<LockTask | null>(null);
  const closing = useAction();
  const state = lock && lockState(lock, now);
  return (
    <div className="lock-page">
      <h2>Lock</h2>
      {!lock ? <p>{error || "Loading…"}</p>
        : !lock.available ? <p>The lock needs the installed Nettle. This is the portable one, which stops when you close it.</p>
          : state === "off" ? <TurnOn admin={lock.admin_account} />
            : <>
              <div className="rm-box">
                <strong>{state === "open" ? `Unlocked until ${formatTime(lock.open_until!)}` : "Nettle is locked on this PC"}</strong>
                <p>{lock.owner ? <>Managed by <b>{plain(lock.owner.name)}</b>. </> : null}
                  Everyone can look. Blocks, speed limits and settings need {lock.has_passcode ? "the passcode or a Windows administrator" : "a Windows administrator"}.</p>
                <div className="lock-buttons">
                  {state === "open"
                    ? <button type="button" className="rm-btn rm-primary" disabled={closing.busy} onClick={() => void closing.run(lockApi.close, () => {}).then(closing.reset)}>Lock now</button>
                    : <button type="button" className="rm-btn rm-primary" onClick={() => setTask("open")}>Unlock for 10 minutes</button>}
                  <button type="button" className="rm-btn" onClick={() => setTask("change")}>{lock.has_passcode ? "Change passcode" : "Set a passcode"}</button>
                  <button type="button" className="rm-btn rm-red" onClick={() => setTask("remove")}>Remove lock</button>
                </div>
                {closing.error && <p role="alert" className="rm-error">{plain(closing.error)}</p>}
              </div>
              {lock.admin_account && <AdminWarning />}
            </>}
      {task && lock?.locked && <LockDialog task={task} lock={lock} onClose={() => setTask(null)} />}
    </div>
  );
}

function AdminWarning() {
  return <p className="lock-warning"><b>This Windows account is an administrator.</b> Whoever uses it can remove the lock. For a child or a guest, make a standard Windows account.</p>;
}

function TurnOn({ admin }: { admin: boolean }) {
  const [opens, setOpens] = useState<Opens>("admin");
  const [fresh, setFresh] = useState(NO_PASSCODE);
  const { busy, error, setError, run, reset } = useAction();
  const turnOn = () => {
    const wrong = opens === "passcode" ? newPasscodeProblem(fresh.passcode, fresh.again) : null;
    if (wrong) return setError(wrong);
    void run(async () => {
      if (!await lockApi.asAdmin("on", opens === "passcode" ? fresh.passcode : null)) throw new Error("Nothing was changed. A Windows administrator has to agree.");
    }, reset);
  };
  return (
    <form className="lock-page" onSubmit={e => { e.preventDefault(); if (!busy) turnOn(); }}>
      <p>With the lock on, everyone who uses this PC can still look at Nettle, but blocks, speed limits and settings can only be changed with permission.</p>
      <OpensWith value={opens} onChange={next => { setOpens(next); setError(""); }} />
      {opens === "passcode" && <NewPasscodeFields value={fresh} onChange={setFresh} />}
      {admin && <AdminWarning />}
      <p>To lock this PC from another one, open Nettle there and go to <b>Remote</b>.</p>
      {error && <p role="alert" className="rm-error">{plain(error)}</p>}
      <div className="lock-buttons"><button className="rm-btn rm-primary" disabled={busy}>{busy ? "Waiting for an administrator…" : "Turn on the lock"}</button></div>
    </form>
  );
}
