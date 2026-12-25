// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { remote } from "../../remoteApi";
import type { FoundPc, RemoteDevice, RemoteKind, ServerInput } from "../../remoteTypes";
import { CODE_LENGTH, codeDigits, formatCode, plain, readServerFields, serverFields, toRemoteError, type ServerFields } from "./logic";
import { startPoll } from "./poll";
import { knownOs } from "./systems";
import { Choice, Dialog, OsMark, Switch, useAction } from "./ui";

const LOOK_MS = 3000;
const HINT_MS = 10_000;

export function AddComputer({ first, onClose, onAdded }: {
  first: RemoteKind | null;
  onClose: () => void;
  /** `open` is false when the window was closed while waiting for the other PC. */
  onAdded: (device: RemoteDevice, open: boolean) => void;
}) {
  const [kind, setKind] = useState(first);
  const [waiting, setWaiting] = useState(false);
  return (
    <Dialog title="Add computer" onClose={onClose}>
      {!waiting && <Choice<RemoteKind> look="cards" label="What do you want to add?" value={kind} onChange={setKind} options={[
        { id: "server", label: <><OsMark os="linux" /><span className="rm-names"><strong>Linux server</strong><small>Uses your SSH key</small></span></> },
        { id: "pc", label: <><OsMark os={null} /><span className="rm-names"><strong>Desktop PC</strong><small>Windows or Linux, on the same network</small></span></> },
      ]} />}
      {kind === "server" && <ServerForm server={null} saveLabel="Add server" onClose={onClose}
        save={remote.addServer} onSaved={device => onAdded(device, true)} />}
      {kind === "pc" && <PairForm onWaiting={setWaiting} onClose={onClose} onAdded={onAdded} />}
      {!kind && <div className="rm-actions"><button type="button" className="rm-btn" onClick={onClose}>Cancel</button></div>}
    </Dialog>
  );
}

export function EditServer({ device, onClose, onSaved }: { device: RemoteDevice; onClose: () => void; onSaved: (before: ServerInput | null, after: ServerInput) => void }) {
  return (
    <Dialog title="Edit server" onClose={onClose}>
      <ServerForm server={device.server} saveLabel="Save" onClose={onClose}
        save={input => remote.updateServer(device.id, input)} onSaved={(_, input) => onSaved(device.server, input)} />
    </Dialog>
  );
}

function ServerForm({ server, saveLabel, save, onSaved, onClose }: {
  server: ServerInput | null; saveLabel: string; save: (input: ServerInput) => Promise<RemoteDevice>;
  onSaved: (device: RemoteDevice, input: ServerInput) => void; onClose: () => void;
}) {
  const [form, setForm] = useState(() => serverFields(server));
  const [wrong, setWrong] = useState<{ field: keyof ServerFields; error: string } | null>(null);
  const { busy, error, run } = useAction();
  const root = useRef<HTMLFormElement>(null);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const read = readServerFields(form);
    if ("error" in read) {
      setWrong(read);
      root.current?.querySelector<HTMLElement>(`[name=${read.field}]`)?.focus();
      return;
    }
    let device: RemoteDevice | undefined;
    void run(async () => { device = await save(read.input); }, () => device && onSaved(device, read.input));
  };
  const field = (name: Exclude<keyof ServerFields, "view_only">, label: string, placeholder: string, hint?: ReactNode) => (
    <div className="rm-field">
      <label htmlFor={`rm-${name}`}>{label}</label>
      <input id={`rm-${name}`} name={name} data-focus={name === "name" ? "" : undefined} placeholder={placeholder} autoComplete="off" spellCheck={false}
        inputMode={name === "port" ? "numeric" : undefined} maxLength={name === "key" ? 400 : 250}
        aria-invalid={wrong?.field === name || undefined} aria-describedby={wrong?.field === name || hint ? `rm-${name}-note` : undefined}
        value={form[name]} onChange={e => { setForm({ ...form, [name]: e.target.value }); setWrong(null); }} />
      {wrong?.field === name ? <small id={`rm-${name}-note`} role="alert" className="rm-error">{wrong.error}</small>
        : hint && <small id={`rm-${name}-note`}>{hint}</small>}
    </div>
  );
  return (
    <form ref={root} noValidate onSubmit={submit}>
      <div className="rm-columns">
        {field("name", "Name", "Home server")}
        {field("host", "Address", "server.example.com")}
        {field("user", "User", "root", "Leave empty to use SSH settings.")}
        {field("port", "Port", "22")}
      </div>
      {field("key", "Key file", "C:\\Users\\me\\.ssh\\id_ed25519", "Leave empty to use your normal SSH key.")}
      <Switch label="View only" hint="Nettle can’t block or limit apps on this server." checked={form.view_only} onChange={view_only => setForm({ ...form, view_only })} />
      <p>Nettle uses your SSH key. It never asks for the server’s password.</p>
      {error && <p role="alert" className="rm-error">{plain(error)}</p>}
      <div className="rm-actions">
        <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
        <button className="rm-btn rm-primary" disabled={busy}>{busy ? "Saving…" : saveLabel}</button>
      </div>
    </form>
  );
}

function PairForm({ onWaiting, onClose, onAdded }: {
  onWaiting: (waiting: boolean) => void; onClose: () => void; onAdded: (device: RemoteDevice, open: boolean) => void;
}) {
  const [found, setFound] = useState<FoundPc[]>([]);
  const [searchError, setSearchError] = useState("");
  const [slow, setSlow] = useState(false);
  const [pc, setPc] = useState<FoundPc | null>(null);
  const [code, setCode] = useState("");
  const { busy, error, setError, run } = useAction();
  const open = useRef(false);

  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  useEffect(() => { onWaiting(busy); }, [busy, onWaiting]);
  useEffect(() => {
    if (busy) return;
    return startPoll("find pcs", LOOK_MS, remote.findPcs,
      list => { setFound(list); setSearchError(""); }, e => setSearchError(plain(toRemoteError(e).message)));
  }, [busy]);
  useEffect(() => {
    const timer = setTimeout(() => setSlow(true), HINT_MS);
    return () => clearTimeout(timer);
  }, []);

  if (busy && pc) {
    return <>
      <div className="rm-waiting" role="status"><i className="rm-spinner" aria-hidden="true" /><strong>Waiting for the other PC to allow you…</strong>
        <p>On {plain(pc.name)}, press View only or Allow changes. You can close this window. The PC appears in your list when it is allowed.</p></div>
      <div className="rm-actions"><button type="button" className="rm-btn" data-focus onClick={onClose}>Close</button></div>
    </>;
  }

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!pc) return setError("Choose the PC first.");
    if (codeDigits(code).length < CODE_LENGTH) return setError(`Type all ${CODE_LENGTH} digits of the code.`);
    let device: RemoteDevice | undefined;
    void run(async () => { device = await remote.pair(pc, codeDigits(code)); }, () => device && onAdded(device, open.current));
  };
  // A PC that was chosen stays in the list, also when one search misses it.
  const pcs = pc && !found.some(f => f.endpoint_id === pc.endpoint_id) ? [...found, pc] : found;
  const twin = (a: FoundPc) => pcs.some(b => b !== a && b.name === a.name);
  return (
    <form noValidate onSubmit={submit}>
      <ol className="rm-steps">
        <li><p>On the other PC, open <b>Nettle &gt; Remote &gt; This PC</b>. Turn on remote control and press <b>Show code</b>.</p></li>
        <li>
          <p>Choose that PC:</p>
          {pcs.length > 0 && <Choice look="list" label="PCs on this network" value={pc?.endpoint_id ?? null}
            onChange={id => { setPc(pcs.find(p => p.endpoint_id === id) ?? null); setError(""); }}
            options={pcs.map(p => ({ id: p.endpoint_id, label: <><OsMark os={knownOs(p.endpoint_id)} /><span title={plain(p.name)}>{plain(p.name)}</span>{twin(p) && <small>{plain(p.endpoint_id).slice(0, 6)}</small>}</> }))} />}
          {!pcs.length && <p className="rm-looking" role="status"><i className="rm-spinner" aria-hidden="true" />Looking for PCs on this network…</p>}
          {searchError && <p role="alert" className="rm-error">{searchError}</p>}
          {!pcs.length && slow && <div className="rm-hints"><b>Nothing found yet. Check that:</b><ul>
            <li>both PCs use the same Wi-Fi or network</li>
            <li>Nettle is open on both PCs</li>
            <li>on a Windows PC, also this one, the network is set to Private in Windows Settings</li>
            <li>you chose Allow if Windows Firewall asked about Nettle</li>
            <li>on a Linux PC, its firewall (ufw, for example) lets Nettle through. <b>Remote &gt; This PC</b> there shows the command</li>
          </ul></div>}
        </li>
        <li><label htmlFor="rm-code">Type the code that PC shows:</label><CodeInput value={code} onChange={text => { setCode(text); setError(""); }} /></li>
      </ol>
      {error && <p role="alert" className="rm-error">{plain(error)}</p>}
      <div className="rm-actions">
        <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
        <button className="rm-btn rm-primary">Connect</button>
      </div>
    </form>
  );
}

/** Shows the digits as "1234 5678" and keeps the cursor where the user is typing. */
function CodeInput({ value, onChange }: { value: string; onChange: (code: string) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const digitsBefore = useRef<number | null>(null);
  useLayoutEffect(() => {
    if (digitsBefore.current == null) return;
    const at = formatCode(value.slice(0, digitsBefore.current)).length;
    input.current?.setSelectionRange(at, at);
    digitsBefore.current = null;
  });
  return (
    <input ref={input} id="rm-code" className="rm-code-input" inputMode="numeric" autoComplete="one-time-code" placeholder="1234 5678" spellCheck={false}
      value={formatCode(value)} onChange={e => {
        digitsBefore.current = codeDigits(e.target.value.slice(0, e.target.selectionStart ?? undefined)).length;
        onChange(codeDigits(e.target.value));
      }} />
  );
}
