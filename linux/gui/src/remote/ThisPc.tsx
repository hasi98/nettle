// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import { remote } from "../remoteApi";
import type { HostStatus, RemoteAccess, RemoteController } from "../remoteTypes";
import { formatDateTime } from "../format";
import { countdown, formatCode, plain, seenText, shortDate, splitCommand } from "./logic";
import { Command, Confirm, OsMark, Switch } from "./ui";
import { showHost, useHost } from "./useRemote";

const nameOf = (controller: { name: string }) => plain(controller.name) || "Unnamed computer";

/** Who can see or control this PC. */
export function ThisPc() {
  const { host, error, busy, run } = useHost();
  const [forget, setForget] = useState<RemoteController | null>(null);
  const problem = error?.message ?? host?.error;
  // A firewall that is on is no error: the message tells what to run.
  const advice = problem ? splitCommand(problem) : null;
  return (
    <section className="rm-main" aria-label="This PC">
      <header className="rm-head">
        <OsMark os={null} />
        <div className="rm-names"><h2>This PC</h2><small title={plain(host?.name ?? "")}>{host ? `Other PCs see it as ${plain(host.name)}` : "Loading…"}</small></div>
      </header>
      <div className="rm-scroll rm-this-page">
        {problem && !advice?.command && <p role="alert" className="rm-error">{plain(problem)}</p>}
        {host && <>
          <div className="rm-box">
            <Switch label="Allow remote control of this PC" checked={host.enabled} disabled={busy} onChange={on => void run(() => remote.hostEnable(on))}
              hint="PCs you allow can see your apps, the sites they use and your traffic. It works while Nettle is open or in the tray." />
          </div>
          {host.enabled && <Code host={host} busy={busy} run={run} />}
          {advice?.command && <div className="rm-box" role="status"><p>{advice.message}</p><Command text={advice.command} /></div>}
          <Paired host={host} busy={busy} run={run} onForget={setForget} />
        </>}
      </div>
      {forget && (
        <Confirm title={`Forget ${nameOf(forget)}?`} action="Forget" onClose={() => setForget(null)}
          onConfirm={() => remote.hostForget(forget.id).then(showHost)}>
          It can’t see or control this PC any more. To connect again, it needs a new code.
        </Confirm>
      )}
    </section>
  );
}

type Run = ReturnType<typeof useHost>["run"];

function Code({ host: { pairing, name }, busy, run }: { host: HostStatus; busy: boolean; run: Run }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!pairing) return;
    const tick = () => setNow(Date.now() / 1000);
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [pairing]);
  const show = () => void run(remote.hostStartPairing);
  if (!pairing) {
    return (
      <div className="rm-box rm-row">
        <span className="rm-names"><strong>Add another PC</strong><small>Show a code here and type it on the other PC.</small></span>
        <button type="button" className="rm-btn rm-primary" disabled={busy} onClick={show}>Show code</button>
      </div>
    );
  }
  const expired = pairing.expires_at <= now;
  return (
    <div className="rm-box">
      <div className="rm-code">
        <span role="status">
          <span className="sr-only">Code: </span>
          <strong data-old={expired || undefined} translate="no">{formatCode(pairing.code)}</strong>
        </span>
        <span className="rm-code-time">{expired ? "This code is too old." : <>Works once. Time left: <b>{countdown(pairing.expires_at, now)}</b></>}</span>
        {expired
          ? <button type="button" className="rm-btn rm-primary" disabled={busy} onClick={show}>Show new code</button>
          : <button type="button" className="rm-btn" disabled={busy} onClick={() => void run(remote.hostStopPairing)}>Stop</button>}
      </div>
      <p>On the other PC, open <b>Nettle &gt; Remote &gt; Add computer</b> and choose <b>Desktop PC</b> or <b>Windows PC</b>. Then choose <b>{plain(name)}</b> and type this code. Then come back here to allow it.</p>
    </div>
  );
}

function Paired({ host, busy, run, onForget }: { host: HostStatus; busy: boolean; run: Run; onForget: (controller: RemoteController) => void }) {
  if (!host.controllers.length) {
    return host.enabled ? <p className="rm-empty">No other PC can see or control this one yet.</p> : null;
  }
  const now = Date.now() / 1000;
  return <>
    <h3>PCs that can connect</h3>
    {!host.enabled && <p className="rm-note">Remote control is off, so none of them can connect now.</p>}
    <table className="rm-table rm-paired">
      <thead><tr><th>PC</th><th>Last seen</th><th>Access</th><th><span className="sr-only">Forget</span></th></tr></thead>
      <tbody>
        {host.controllers.map(c => (
          <tr key={c.id}>
            <td><div className="rm-app"><OsMark os={null} />
              <span className="rm-names"><strong title={nameOf(c)}>{nameOf(c)}</strong><small title={formatDateTime(c.paired_at)}>Added {shortDate(c.paired_at, now)}</small></span></div></td>
            <td title={c.last_seen ? formatDateTime(c.last_seen) : undefined}>
              {c.connected ? <span className="rm-state" data-state="connected">Connected now</span> : c.last_seen ? seenText(c.last_seen, now) : "Never"}
            </td>
            <td>
              <select aria-label={`Access for ${nameOf(c)}`} disabled={busy} value={c.access}
                onChange={e => { const access = e.target.value as RemoteAccess; void run(() => remote.hostSetAccess(c.id, access)); }}>
                <option value="view">View only</option><option value="control">Allow changes</option>
              </select>
            </td>
            <td><button type="button" className="rm-btn" disabled={busy} aria-label={`Forget ${nameOf(c)}`} onClick={() => onForget(c)}>Forget</button></td>
          </tr>
        ))}
      </tbody>
    </table>
    <p className="rm-note">Allow changes means: that PC can also block apps here and limit their speed.</p>
  </>;
}
