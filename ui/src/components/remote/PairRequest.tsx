// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef } from "react";
import { remote } from "../../remoteApi";
import type { RemoteAccess } from "../../remoteTypes";
import { plain } from "./logic";
import "./remote.css";
import { Dialog } from "./ui";
import { useHost } from "./useRemote";

/** Clicks and keys that were meant for something else must not answer a request that just appeared. */
const SETTLE_MS = 700;

/** Asks what another PC may do. Part of the main window, so it shows on every tab. */
export function PairRequest() {
  const request = useHost().host?.request;
  return request ? <Question key={request.id} id={request.id} name={plain(request.name) || "Another PC"} /> : null;
}

function Question({ id, name }: { id: string; name: string }) {
  const { error, busy, run } = useHost();
  const settled = useRef(false);
  useEffect(() => {
    const timer = setTimeout(() => { settled.current = true; }, SETTLE_MS);
    return () => clearTimeout(timer);
  }, []);
  const answer = (access: RemoteAccess | null) => {
    if (settled.current && !busy) void run(() => remote.hostAnswer(id, access));
  };
  return (
    <Dialog alert title={<><span className="rm-asker" title={name}>{name}</span> wants to connect to this PC</>} onClose={() => answer(null)}>
      <p>It has the code you showed. Allow it only if you know this computer.</p>
      <div className="rm-cards rm-answers">
        <button type="button" data-focus disabled={busy} onClick={() => answer("view")}>
          <span className="rm-names"><strong>View only</strong><small>It can see your apps, the sites they use and your traffic.</small></span>
        </button>
        <button type="button" disabled={busy} onClick={() => answer("control")}>
          <span className="rm-names"><strong>Allow changes</strong><small>It can also block your apps and limit their speed.</small></span>
        </button>
      </div>
      {error && <p role="alert" className="rm-error">{plain(error.message)}</p>}
      <div className="rm-actions"><button type="button" className="rm-btn" disabled={busy} onClick={() => answer(null)}>Refuse</button></div>
    </Dialog>
  );
}
