// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { createPortal } from "react-dom";
import { lockApi } from "../remoteApi";
import { Failure } from "../manage/parts";
import { plain } from "../remote/logic";
import { useAction } from "../remote/ui";
import "../remote/remote.css";
import { NewPasscodeFields, NO_PASSCODE, OpensWith, Problem, type Opens } from "./fields";
import { LockDialog, type LockTask } from "./LockDialog";
import { clockTime, lockState, newPasscodeProblem } from "./logic";
import { useLock } from "./useLock";

/** The Lock page of Settings. */
export function LockSection() {
  const { lock, error, now } = useLock();
  const [task, setTask] = useState<LockTask | null>(null);
  const closing = useAction();
  const state = lock && lockState(lock, now);
  return (
    <>
      <h2>Lock</h2>
      <div className="lock-page">
        {!lock ? error ? <Failure error={error} /> : <p role="status">Loading…</p>
          : !lock.available ? <p>The service on this PC cannot be locked. Update the package nettle-monitor.</p>
            : state === "off" ? <TurnOn admin={lock.admin_account} />
              : <>
                <div className="rm-box">
                  <strong>{state === "open" ? `Unlocked until ${clockTime(lock.open_until!)}` : "Nettle is locked on this PC"}</strong>
                  <p>{lock.owner ? <>Managed by <b>{plain(lock.owner.name)}</b>. </> : null}
                    Everyone can look. Blocks, speed limits and settings need {lock.has_passcode ? "the passcode or an administrator" : "an administrator"}.</p>
                  <div className="lock-buttons">
                    {state === "open"
                      ? <button type="button" className="rm-btn rm-primary" disabled={closing.busy} onClick={() => void closing.run(lockApi.close, () => {}).then(closing.reset)}>Lock now</button>
                      : <button type="button" className="rm-btn rm-primary" onClick={() => setTask("open")}>Unlock for 10 minutes</button>}
                    <button type="button" className="rm-btn" onClick={() => setTask("change")}>{lock.has_passcode ? "Change passcode" : "Set a passcode"}</button>
                    <button type="button" className="rm-btn rm-red" onClick={() => setTask("remove")}>Remove lock</button>
                  </div>
                  {closing.error && <Problem text={closing.error} />}
                </div>
                {lock.admin_account && <AdminWarning />}
              </>}
        {/* Outside this page, whose rules for headings and texts do not fit a dialog. */}
        {task && lock?.locked && createPortal(<LockDialog task={task} lock={lock} onClose={() => setTask(null)} />, document.body)}
      </div>
    </>
  );
}

function AdminWarning() {
  return <p className="lock-warning"><b>This account is an administrator: it can use sudo.</b> Whoever uses it can remove the lock. For a child or a guest, make a standard account.</p>;
}

function TurnOn({ admin }: { admin: boolean }) {
  const [opens, setOpens] = useState<Opens>("admin");
  const [fresh, setFresh] = useState(NO_PASSCODE);
  const { busy, error, setError, run, reset } = useAction();
  const turnOn = () => {
    const wrong = opens === "passcode" ? newPasscodeProblem(fresh.passcode, fresh.again) : null;
    if (wrong) return setError(wrong);
    void run(async () => {
      if (!await lockApi.asAdmin("on", opens === "passcode" ? fresh.passcode : null)) throw new Error("Nothing was changed. An administrator has to agree.");
    }, reset);
  };
  return (
    <form className="lock-page" onSubmit={e => { e.preventDefault(); if (!busy) turnOn(); }}>
      <p>With the lock on, everyone who uses this PC can still look at Nettle, but blocks, speed limits and settings can only be changed with permission.</p>
      <OpensWith os="linux" value={opens} onChange={next => { setOpens(next); setError(""); }} />
      {opens === "passcode" && <NewPasscodeFields value={fresh} onChange={setFresh} />}
      {admin && <AdminWarning />}
      <p>To lock this PC from another one, open Nettle there and go to <b>Remote</b>.</p>
      {error && <Problem text={error} />}
      <div className="lock-buttons"><button className="rm-btn rm-primary" disabled={busy}>{busy ? "Waiting for an administrator…" : "Turn on the lock"}</button></div>
    </form>
  );
}
