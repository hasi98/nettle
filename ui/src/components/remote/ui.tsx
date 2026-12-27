// SPDX-License-Identifier: GPL-3.0-or-later

// Small shared pieces of the Remote tab.

import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import type { RemoteHello, RemoteState } from "../../remoteTypes";
import { appColor } from "../../utils/format";
import { loadIcon, savedIcon } from "./icons";
import { toRemoteError } from "./logic";

export function Icon({ path, size = 15 }: { path: string; size?: number }) {
  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round"><path d={path} /></svg>
  );
}

/** `os` is null while it is not known what the computer runs. */
export function OsMark({ os }: { os: RemoteHello["os"] | null }) {
  if (!os) return <i className="rm-os"><Icon path="M4 5h16v11H4zM9 20h6M12 16v4" /></i>;
  return (
    <i className="rm-os" title={os === "linux" ? "Linux" : "Windows"}>
      <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" fillRule="evenodd" role="img" aria-label={os === "linux" ? "Linux" : "Windows"}>
        {os === "linux"
          ? <path d="M12 2C9.2 2 7.6 4 7.6 6.9c0 1.7 0 2.7-.9 4.2-1.2 2-2.3 3.8-2.3 5.9l-1.6 2.1c-.5.6-.2 1.4.5 1.6l4.3 1.2c.7.2 1.4-.1 1.8-.7h5.2c.4.6 1.1.9 1.8.7l4.3-1.2c.7-.2 1-1 .5-1.6L19.6 17c0-2.1-1.1-3.9-2.3-5.9-.9-1.5-.9-2.5-.9-4.2C16.4 4 14.8 2 12 2Zm-1.7 4a1 1 0 1 1 0 2 1 1 0 0 1 0-2Zm3.4 0a1 1 0 1 1 0 2 1 1 0 0 1 0-2ZM12 11c2.2 0 3.7 2.7 3.7 5.3 0 1.7-1.4 2.9-3.7 2.9s-3.7-1.2-3.7-2.9C8.3 13.7 9.8 11 12 11Zm-1.5-2.4h3L12 10.1Z" />
          : <path d="M3 5.5 10.8 4.4v7.1H3Zm8.9-1.3L21 3v8.5h-9.1ZM3 12.6h7.8v7.1L3 18.6Zm8.9 0H21V21l-9.1-1.3Z" />}
      </svg>
    </i>
  );
}

/** The program's icon as the other PC sends it, or a letter. The path is on that computer and must not be opened here. */
export function AppMark({ name, path, from }: { name: string; path: string; from: string | null }) {
  const color = appColor(path);
  const mark = useRef<HTMLSpanElement>(null);
  const [icon, setIcon] = useState(() => (from && savedIcon(from, path)) || null);

  // Only rows on screen ask for their icon.
  useEffect(() => {
    if (!from || icon || !mark.current) return;
    let gone = false;
    const seen = new IntersectionObserver(entries => {
      if (!entries.some(e => e.isIntersecting)) return;
      seen.disconnect();
      void loadIcon(from, path, () => !gone).then(found => { if (found && !gone) setIcon(found); });
    });
    seen.observe(mark.current);
    return () => { gone = true; seen.disconnect(); };
  }, [from, path, icon]);

  if (icon) return <img className="rm-app-icon" src={icon} alt="" width={22} height={22} />;
  return (
    <span ref={mark} className="rm-app-mark" aria-hidden="true" style={{ backgroundColor: `${color}33`, borderColor: `${color}55`, color }}>
      {(name[0] ?? "?").toUpperCase()}
    </span>
  );
}

const STATE_TEXT = { connected: "Connected", connecting: "Connecting…", disconnected: "Not connected", error: "Problem" };
export const stateText = (status: RemoteState) => STATE_TEXT[status.state];

export function StateDot({ status }: { status: RemoteState }) {
  return <span className="rm-state" data-state={status.state}>{stateText(status)}</span>;
}

/** Choose one of a few. Arrow keys move, like in any tab bar or radio group. */
export function Choice<T extends string | number>({ label, value, options, onChange, tabs = false, look }: {
  label: string;
  value: T | null;
  options: ReadonlyArray<{ id: T; label: ReactNode }>;
  onChange: (id: T) => void;
  tabs?: boolean;
  look?: "cards" | "list";
}) {
  const at = options.findIndex(o => o.id === value);
  const move = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const next = (Math.max(at, 0) + step + options.length) % options.length;
    onChange(options[next].id);
    (e.currentTarget.children[next] as HTMLElement).focus();
  };
  return (
    <div role={tabs ? "tablist" : "radiogroup"} aria-label={label} className={look ? `rm-${look}` : "rm-choice"} onKeyDown={move}>
      {options.map((o, i) => (
        <button key={o.id} type="button" role={tabs ? "tab" : "radio"} tabIndex={i === Math.max(at, 0) ? 0 : -1}
          {...(tabs ? { "aria-selected": i === at } : { "aria-checked": i === at })} onClick={() => onChange(o.id)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Switch({ label, hint, checked, disabled, onChange }: {
  label: string; hint?: string; checked: boolean; disabled?: boolean; onChange: (on: boolean) => void;
}) {
  return (
    <label className="rm-switch">
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={e => onChange(e.target.checked)} />
      <span><strong>{label}</strong>{hint && <small>{hint}</small>}</span>
    </label>
  );
}

/** A command to run elsewhere, with a copy button. */
export function Command({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const code = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);
  const copy = () => navigator.clipboard.writeText(text).then(() => setCopied(true), () => {
    if (code.current) getSelection()?.selectAllChildren(code.current);
  });
  return (
    <div className="rm-command">
      <code ref={code} translate="no">{text}</code>
      <button type="button" className="rm-btn" onClick={() => void copy()}>
        {copied ? "Copied" : "Copy"}<span className="sr-only" role="status">{copied ? "Command copied" : ""}</span>
      </button>
    </div>
  );
}

/**
 * A modal window. The browser keeps the focus inside, closes it on Escape and gives the focus back.
 * The element with `data-focus` gets the focus first.
 */
export function Dialog({ title, onClose, children, alert = false, wide = false }: {
  title: ReactNode; onClose: () => void; children: ReactNode; alert?: boolean; wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useLayoutEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    dialog?.querySelector<HTMLElement>("[data-focus]")?.focus();
    return () => dialog?.close();
  }, []);
  return (
    <dialog ref={ref} role={alert ? "alertdialog" : undefined} aria-labelledby={id} className="rm-dialog" data-wide={wide || undefined}
      onCancel={e => { e.preventDefault(); onClose(); }}
      onClose={() => { if (!ref.current?.open) onClose(); }}>
      <h2 id={id}>{title}</h2>
      {children}
    </dialog>
  );
}

/** Runs an action of a dialog, and keeps the dialog open with the reason when it fails. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async (action: () => Promise<unknown>, done: () => void) => {
    setBusy(true);
    setError("");
    try {
      await action();
      done();
    } catch (e) {
      setError(toRemoteError(e).message);
      setBusy(false);
    }
  };
  /** For a page that stays open after the action. */
  const reset = () => { setBusy(false); setError(""); };
  return { busy, error, setError, run, reset };
}

/** Asks before something that is hard to undo. */
export function Confirm({ title, action, onConfirm, onClose, onDone, children }: {
  title: string; action: string; onConfirm: () => Promise<unknown>; onClose: () => void; onDone?: () => void; children: ReactNode;
}) {
  const { busy, error, run } = useAction();
  return (
    <Dialog title={title} onClose={onClose} alert>
      <p>{children}</p>
      {error && <p role="alert" className="rm-error">{error}</p>}
      <div className="rm-actions">
        <button type="button" className="rm-btn" data-focus onClick={onClose}>Cancel</button>
        <button type="button" className="rm-btn rm-danger" disabled={busy} onClick={() => void run(onConfirm, onDone ?? onClose)}>{busy ? "Please wait…" : action}</button>
      </div>
    </Dialog>
  );
}

export interface MenuItem { label: string; danger?: boolean; run: () => void }

export function Menu({ label, items }: { label: string; items: MenuItem[] }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const entries = () => [...(root.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? [])];
  useEffect(() => {
    if (!open) return;
    entries()[0]?.focus();
    const outside = (e: PointerEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open]);
  const close = () => { setOpen(false); button.current?.focus(); };
  const keys = (e: KeyboardEvent) => {
    if (!open) return;
    if (e.key === "Escape") return close();
    if (e.key === "Tab") return setOpen(false);
    const all = entries();
    const at = all.indexOf(document.activeElement as HTMLElement);
    const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: all.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    all[(to + all.length) % all.length].focus();
  };
  return (
    <div className="rm-menu" ref={root} onKeyDown={keys}>
      <button ref={button} type="button" className="rm-btn rm-square" aria-label={label} title={label} aria-haspopup="menu" aria-expanded={open}
        onClick={() => setOpen(!open)}><svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="2" /><circle cx="12" cy="12" r="2" /><circle cx="19" cy="12" r="2" /></svg></button>
      {open && (
        <div role="menu" aria-label={label}>
          {items.map(item => (
            <button key={item.label} type="button" role="menuitem" tabIndex={-1} className={item.danger ? "rm-red" : undefined}
              onClick={() => { close(); item.run(); }}>{item.label}</button>
          ))}
        </div>
      )}
    </div>
  );
}
