// SPDX-License-Identifier: GPL-3.0-or-later

import { memo, useState } from "react";
import { remote } from "../../remoteApi";
import type { RemoteDevice, RemoteKind, ServerInput } from "../../remoteTypes";
import { AddComputer, EditServer } from "./AddComputer";
import { DeviceList, nameOf } from "./DeviceList";
import { DevicePane, Waiting } from "./DevicePane";
import { plain } from "./logic";
import "./remote.css";
import { ThisPc } from "./ThisPc";
import { Confirm, Dialog, OsMark, useAction } from "./ui";
import { useDevices, useHost, useLive } from "./useRemote";

const THIS_PC = "this-pc";
/** The page that was open last, so another tab can be visited in between. */
let lastPage: string | null = null;

type Open = { kind: "add"; first: RemoteKind | null } | { kind: "edit" | "rename" | "remove"; device: RemoteDevice } | null;

/** `themeKey` only makes the view draw again: it also changes with the units setting. */
export const RemoteView = memo(function RemoteView({ paused }: { paused: boolean; themeKey: string }) {
  const { devices, error, load, connect, disconnect } = useDevices(paused);
  const { rates, trail } = useLive(devices, paused);
  const { host } = useHost();
  const [page, setPage] = useState(lastPage);
  const [open, setOpen] = useState<Open>(null);
  const go = (next: string | null) => { lastPage = next; setPage(next); };
  const close = () => setOpen(null);

  const thisPc = page === THIS_PC;
  const device = thisPc ? null : devices?.find(d => d.id === page) ?? devices?.[0] ?? null;

  const added = async (made: RemoteDevice, show: boolean) => {
    close();
    await load();
    if (show) go(made.id);
    if (made.status.state === "disconnected") void connect(made.id);
  };
  const edited = async (id: string, before: ServerInput | null, after: ServerInput) => {
    close();
    await load();
    const same = JSON.stringify({ ...before, name: "" }) === JSON.stringify({ ...after, name: "" });
    if (same) return;
    await disconnect(id);
    void connect(id);
  };

  return (
    <div className="rm">
      <DeviceList devices={devices ?? []} loading={!devices && !error} rates={rates} host={host} selected={device?.id ?? null} thisPc={thisPc}
        onSelect={go} onThisPc={() => go(THIS_PC)} onAdd={() => setOpen({ kind: "add", first: null })} />
      {thisPc ? <ThisPc />
        : device ? (
          <DevicePane key={device.id} device={device} live={device.status.state === "connected" ? rates[device.id] : undefined}
            trail={trail(device.id)} paused={paused}
            onConnect={() => void connect(device.id)} onDisconnect={() => void disconnect(device.id)}
            onRename={() => setOpen({ kind: "rename", device })} onEdit={() => setOpen({ kind: "edit", device })}
            onRemove={() => setOpen({ kind: "remove", device })} />
        ) : (
          <section className="rm-main" aria-label="Computers">
            {devices ? <Welcome onAdd={first => setOpen({ kind: "add", first })} onThisPc={() => go(THIS_PC)} />
              : error ? <Waiting text="Couldn’t load your computers"><p>{plain(error.message)}</p><button type="button" className="rm-btn rm-primary" onClick={() => void load()}>Try again</button></Waiting>
                : <Waiting text="Loading…" busy />}
          </section>
        )}

      {open?.kind === "add" && <AddComputer first={open.first} onClose={close} onAdded={(made, show) => void added(made, show)} />}
      {open?.kind === "edit" && <EditServer device={open.device} onClose={close} onSaved={(before, after) => void edited(open.device.id, before, after)} />}
      {open?.kind === "rename" && <Rename device={open.device} onClose={close} onDone={() => { close(); void load(); }} />}
      {open?.kind === "remove" && (
        <Confirm title={`Remove ${nameOf(open.device)}?`} action="Remove" onClose={close}
          onConfirm={() => remote.remove(open.device.id)} onDone={() => { close(); void load(); }}>
          It disappears from this list. Blocks and limits on that computer stay as they are.
        </Confirm>
      )}
    </div>
  );
});

function Welcome({ onAdd, onThisPc }: { onAdd: (kind: RemoteKind) => void; onThisPc: () => void }) {
  return (
    <div className="rm-welcome">
      <h2>See your other computers here</h2>
      <p>Watch the traffic of a Linux server or another desktop PC. If that computer allows it, you can also block its apps and limit their speed.</p>
      <div className="rm-cards">
        <button type="button" onClick={() => onAdd("server")}><OsMark os="linux" />
          <span className="rm-names"><strong>Add a Linux server</strong><small>Uses your SSH key</small></span></button>
        <button type="button" onClick={() => onAdd("pc")}><OsMark os={null} />
          <span className="rm-names"><strong>Add a desktop PC</strong><small>Windows or Linux, on the same network</small></span></button>
      </div>
      <p>Want to see this PC from another one? <button type="button" className="rm-link" onClick={onThisPc}>Open This PC</button></p>
    </div>
  );
}

function Rename({ device, onClose, onDone }: { device: RemoteDevice; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState(device.name);
  const { busy, error, setError, run } = useAction();
  return (
    <Dialog title="Rename" onClose={onClose}>
      <form onSubmit={e => {
        e.preventDefault();
        if (!name.trim()) return setError("Type a name.");
        void run(() => remote.rename(device.id, name.trim()), onDone);
      }}>
        <div className="rm-field"><label htmlFor="rm-rename">Name</label>
          <input id="rm-rename" data-focus maxLength={64} autoComplete="off" spellCheck={false} value={name} onChange={e => setName(e.target.value)} onFocus={e => e.target.select()} /></div>
        <p>Only the name in this list changes.</p>
        {error && <p role="alert" className="rm-error">{plain(error)}</p>}
        <div className="rm-actions">
          <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
          <button className="rm-btn rm-primary" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
        </div>
      </form>
    </Dialog>
  );
}
