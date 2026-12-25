// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef } from "react";
import { lockApi } from "../remoteApi";
import { plain } from "../remote/logic";
import { Dialog } from "../remote/ui";
import { useHost } from "../remote/useRemote";
import { Problem } from "./fields";

/** Clicks and keys that were meant for something else must not answer a request that just appeared. */
const SETTLE_MS = 700;

/** Another PC wants to manage this one. Shows on every tab. */
export function LockRequest() {
  const host = useHost().host;
  const request = host?.request ? null : host?.lock_request;
  return request ? <Question key={request.id} id={request.id} name={plain(request.name) || "Another PC"} /> : null;
}

function Question({ id, name }: { id: string; name: string }) {
  const { error, busy, run } = useHost();
  const settled = useRef(false);
  useEffect(() => {
    const timer = setTimeout(() => { settled.current = true; }, SETTLE_MS);
    return () => clearTimeout(timer);
  }, []);
  const answer = (accept: boolean) => { if (settled.current && !busy) void run(() => lockApi.answer(id, accept)); };
  return (
    <Dialog alert title={<><span className="rm-asker" title={name}>{name}</span> wants to lock Nettle on this PC</>} onClose={() => answer(false)}>
      <p>Only that PC, or someone with permission, can then change blocks, speed limits and settings here. You can still look at everything.</p>
      <p>This PC then asks for the password of an administrator.</p>
      {error && <Problem text={error.message} />}
      <div className="rm-actions">
        <button type="button" className="rm-btn" data-focus disabled={busy} onClick={() => answer(false)}>Refuse</button>
        <button type="button" className="rm-btn rm-primary" disabled={busy} onClick={() => answer(true)}>{busy ? "Waiting for an administrator…" : "Allow"}</button>
      </div>
    </Dialog>
  );
}
