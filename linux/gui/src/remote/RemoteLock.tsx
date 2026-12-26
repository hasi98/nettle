// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState } from "react";
import { remote } from "../remoteApi";
import type { RemoteHello, RemoteLockStatus } from "../remoteTypes";
import { NewPasscodeFields, NO_PASSCODE, OpensWith, type Opens } from "../lock/fields";
import { newPasscodeProblem } from "../lock/logic";
import { plain, toRemoteError } from "./logic";
import { Dialog, useAction } from "./ui";

const ASK_MS = 2000;

/** Locks another PC, or changes the lock that this PC manages. */
export function RemoteLock({ id, os, computer, onClose, onDone }: { id: string; os: RemoteHello["os"]; computer: string; onClose: () => void; onDone: (text: string) => void }) {
  const [lock, setLock] = useState<RemoteLockStatus | null>(null);
  const [opens, setOpens] = useState<Opens>("admin");
  const [fresh, setFresh] = useState(NO_PASSCODE);
  const [waiting, setWaiting] = useState(false);
  const { busy, error, setError, run, reset } = useAction();
  const open = useRef(true);
  useEffect(() => {
    open.current = true;
    remote.lockStatus(id).then(status => { setLock(status); setOpens(status.has_passcode ? "passcode" : "admin"); }, e => setError(toRemoteError(e).message));
    return () => { open.current = false; };
  }, [id, setError]);

  const admin = os === "windows" ? "a Windows administrator" : "an administrator";
  const problem = () => (opens === "passcode" ? newPasscodeProblem(fresh.passcode, fresh.again) : null);
  /** Asks the user there, and waits until an administrator agreed. */
  const start = () => {
    const wrong = problem();
    if (wrong) return setError(wrong);
    void run(async () => {
      await remote.lockRequest(id);
      setWaiting(true);
      let status = await remote.lockStatus(id);
      while (open.current && !status.mine) {
        await new Promise(resolve => setTimeout(resolve, ASK_MS));
        if (open.current) status = await remote.lockStatus(id);
      }
      if (!open.current) return;
      setLock(status);
      if (opens === "passcode") await remote.lockPasscode(id, fresh.passcode);
    }, () => { if (open.current) onDone(`Nettle on ${computer} is locked. Only this PC can change it now.`); }).finally(() => setWaiting(false));
  };
  const save = () => {
    const wrong = problem();
    if (wrong) return setError(wrong);
    void run(() => remote.lockPasscode(id, opens === "passcode" ? fresh.passcode : null),
      () => onDone(opens === "passcode" ? `The passcode for ${computer} is saved.` : `On ${computer}, only ${admin} can open the lock now.`));
  };
  const remove = () => void run(() => remote.lockOff(id), () => onDone(`The lock on ${computer} is removed.`));

  const mine = lock?.locked && lock.mine;
  return (
    <Dialog title={mine ? `The lock on ${computer}` : `Lock Nettle on ${computer}?`} onClose={onClose}>
      {!lock ? <p>{error ? null : "Loading…"}</p>
        : !lock.available ? <p>{os === "windows" ? `The lock needs the installed Nettle. ${computer} runs the portable one.` : `The Nettle service on ${computer} cannot be locked. Update it there.`}</p>
          : waiting ? <>
            <p role="status" className="rm-looking"><i className="rm-spinner" aria-hidden="true" />Waiting for an answer on {computer}…</p>
            <p>A question is on the screen there. Choose <b>Allow</b>, and then {admin} has to agree. This is needed only once.</p>
          </> : <>
            <p>{mine ? "This PC manages the lock. Your changes from here always work."
              : "Whoever uses that PC can still look at Nettle, but can’t change blocks, speed limits or settings. You can, from here."}</p>
            {lock.locked && !mine && <p>It is locked already{lock.owner ? <>, by <b>{plain(lock.owner.name)}</b></> : null}. If an administrator there agrees, this PC takes over.</p>}
            <div className="rm-field"><span>To open the lock on that PC itself</span><OpensWith os={os} value={opens} onChange={next => { setOpens(next); setError(""); }} /></div>
            {opens === "passcode" && <NewPasscodeFields value={fresh} onChange={setFresh} />}
            {lock.admin_account && <p className="lock-warning"><b>{os === "windows" ? "The Windows account in use there is an administrator." : "The account in use there is an administrator: it can use sudo."}</b> Whoever uses it can remove the lock. For a child, make a standard {os === "windows" ? "Windows account" : "account"}.</p>}
          </>}
      {error && <p role="alert" className="rm-error">{plain(error)}</p>}
      <div className="rm-actions">
        {mine && !waiting && <button type="button" className="rm-btn rm-red rm-first" disabled={busy} onClick={remove}>Remove lock</button>}
        <button type="button" className="rm-btn" onClick={() => { reset(); onClose(); }}>{lock && !lock.available ? "Close" : "Cancel"}</button>
        {lock?.available && !waiting && (mine
          ? <button type="button" className="rm-btn rm-primary" disabled={busy || (opens === "admin" && !lock.has_passcode)} onClick={save}>Save</button>
          : <button type="button" className="rm-btn rm-primary" disabled={busy} onClick={start}>Ask on that PC</button>)}
      </div>
    </Dialog>
  );
}
