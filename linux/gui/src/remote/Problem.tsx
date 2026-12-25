// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { remote } from "../remoteApi";
import type { HostKey, RemoteDevice, RemoteError } from "../remoteTypes";
import { hostKeyCommand, plain, problemHelp, toRemoteError } from "./logic";
import { Icon } from "../ui";
import { Command } from "./ui";

interface Actions { onRetry: () => void; onCancel: () => void; onEdit: () => void; onRemove: () => void }

/** Explains why a computer is not connected, and what to do about it. */
export function Problem({ device, error, ...actions }: { device: RemoteDevice; error: RemoteError } & Actions) {
  const help = problemHelp(error.code, device);
  const danger = error.code === "host_key_changed";
  return (
    <div className="rm-scroll">
      <section className="rm-problem" data-danger={danger || undefined} aria-label={help.title}>
        <h3><Icon size={18} path="M12 4 2.500 20h19ZM12 10v4M12 17.200h.01" />{help.title}</h3>
        <p>{help.text}</p>
        {help.steps && <ul>{help.steps.map(step => <li key={step}>{step}</li>)}</ul>}
        {error.code === "host_key_unknown"
          ? <TrustServer id={device.id} onTrusted={actions.onRetry} onCancel={actions.onCancel} />
          : <>
            {help.command && <><p>{help.where}</p><Command text={help.command} /></>}
            {help.after && <p>{help.after}</p>}
            <Buttons device={device} error={error} {...actions} />
          </>}
        {error.message && <p className="rm-details"><span>Details:</span> {plain(error.message)}</p>}
      </section>
    </div>
  );
}

function Buttons({ device, error, onRetry, onEdit, onRemove }: { device: RemoteDevice; error: RemoteError } & Actions) {
  // A changed key has no button here on purpose: it must be solved outside Nettle first.
  if (error.code === "host_key_changed") return null;
  const unpaired = error.code === "not_paired";
  return (
    <div className="rm-buttons">
      {unpaired
        ? <button type="button" className="rm-btn rm-primary" onClick={onRemove}>Remove this PC</button>
        : <button type="button" className="rm-btn rm-primary" onClick={onRetry}>Try again</button>}
      {device.kind === "server" && ["auth_failed", "unreachable", "other"].includes(error.code)
        && <button type="button" className="rm-btn" onClick={onEdit}>Edit address or user</button>}
    </div>
  );
}

function TrustServer({ id, onTrusted, onCancel }: { id: string; onTrusted: () => void; onCancel: () => void }) {
  const [keys, setKeys] = useState<HostKey[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const read = useCallback(() => {
    setError("");
    remote.hostKeys(id).then(setKeys, e => setError(toRemoteError(e).message));
  }, [id]);
  useEffect(read, [read]);
  const trust = async () => {
    setBusy(true);
    setError("");
    try {
      await remote.trustHost(id, (keys ?? []).map(k => k.fingerprint));
      onTrusted();
    } catch (e) {
      setError(toRemoteError(e).message);
      setBusy(false);
    }
  };
  let body: ReactNode = !error && <p role="status">Reading the fingerprint…</p>;
  if (keys?.length) {
    body = <>
      <p>The server at this address shows:</p>
      <dl className="rm-keys">{keys.map(k => <div key={k.fingerprint}><dt>{plain(k.key_type)}</dt><dd translate="no">{plain(k.fingerprint)}</dd></div>)}</dl>
      <p>To see its real fingerprint, run this on the server itself, for example in the web console of your hosting provider:</p>
      <Command text={hostKeyCommand(keys)} />
    </>;
  } else if (keys) body = <p>The server did not show a fingerprint.</p>;
  return <>
    {body}
    {error && <p role="alert" className="rm-error">{plain(error)}</p>}
    <div className="rm-buttons">
      {keys?.length
        ? <button type="button" className="rm-btn rm-primary" disabled={busy} onClick={() => void trust()}>{busy ? "Saving…" : "Trust this server"}</button>
        : <button type="button" className="rm-btn rm-primary" disabled={!keys && !error} onClick={read}>Try again</button>}
      <button type="button" className="rm-btn" onClick={onCancel}>Cancel</button>
    </div>
  </>;
}
