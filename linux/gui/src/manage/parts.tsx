// SPDX-License-Identifier: GPL-3.0-or-later
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { Polled } from "../api";
import { Notice } from "../ui";
import "./manage.css";

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : typeof error === "string" ? error : "That did not work.";
}

/** Runs one change at a time. `busy` names the change that is running. */
export function useAction() {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const running = useRef(false);
  const run = useCallback(async (name: string, change: () => Promise<unknown>): Promise<boolean> => {
    if (running.current) return false;
    running.current = true;
    setBusy(name);
    setError(null);
    try {
      await change();
      return true;
    } catch (e) {
      setError(messageOf(e));
      return false;
    } finally {
      running.current = false;
      setBusy(null);
    }
  }, []);
  return { busy, error, setError, run };
}

/** Shows the answer of a change at once, until the next poll brings something newer. */
export function useAnswer<T>({ data, refresh }: Polled<T>): [T | null, (answer: T) => void] {
  const [changed, setChanged] = useState<{ before: T | null; answer: T } | null>(null);
  const shown = changed && changed.before === data ? changed.answer : data;
  return [shown, (answer) => { setChanged({ before: data, answer }); refresh(); }];
}

/** Texts can be a list of paths over several lines. */
export function Failure({ error, onClose }: { error: string | null; onClose?: () => void }) {
  if (!error) return null;
  return <Notice kind="error">
    <span className="mg-message">{error}</span>
    {onClose && <button type="button" className="mg-link" onClick={onClose}>Close</button>}
  </Notice>;
}

/** A setting with its explanation. */
export function Check({ on, onChange, disabled, title, text }: {
  on: boolean; onChange: (on: boolean) => void; disabled?: boolean; title: string; text?: ReactNode;
}) {
  return <label className="mg-check">
    <input type="checkbox" checked={on} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
    <span><strong>{title}</strong>{text && <small>{text}</small>}</span>
  </label>;
}

export interface Sort<K extends string> { by: K; down: boolean }

export function SortHeader<K extends string>({ by, sort, onSort, children, first = "up", numeric = false }: {
  by: K; sort: Sort<K>; onSort: (sort: Sort<K>) => void; children: ReactNode; first?: "up" | "down"; /** At the right. */ numeric?: boolean;
}) {
  const current = sort.by === by;
  return <th aria-sort={current ? (sort.down ? "descending" : "ascending") : "none"} className={numeric ? "mg-num" : undefined}>
    <button type="button" onClick={() => onSort({ by, down: current ? !sort.down : first === "down" })}>
      {children}<span aria-hidden="true">{current ? (sort.down ? " ↓" : " ↑") : ""}</span>
    </button>
  </th>;
}

/** Keeps rows in place while the pointer is over them, so that a click hits what was aimed at. */
export function useSteadyOrder<T>(rows: T[], key: (row: T) => string, reset: string) {
  const [held, setHeld] = useState(false);
  const order = useRef<{ reset: string; keys: string[] }>({ reset, keys: [] });
  let shown = rows;
  if (held && order.current.reset === reset) {
    const place = new Map(order.current.keys.map((k, index) => [k, index]));
    shown = [...rows].sort((a, b) => (place.get(key(a)) ?? Infinity) - (place.get(key(b)) ?? Infinity) || 0);
  }
  useEffect(() => { order.current = { reset, keys: shown.map(key) }; });
  return { rows: shown, hold: { onPointerEnter: () => setHeld(true), onPointerLeave: () => setHeld(false) } };
}

/** The clipboard API can be refused inside a desktop web view. */
export async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    return;
  } catch { /* try the old way */ }
  const area = document.createElement("textarea");
  area.value = text;
  area.style.position = "fixed";
  area.style.opacity = "0";
  (document.querySelector("dialog[open]") ?? document.body).append(area);
  area.select();
  const copied = document.execCommand("copy");
  area.remove();
  if (!copied) throw new Error("Could not copy. Select the text and press Ctrl+C.");
}

export function CopyButton({ text, children }: { text: string; children: string }) {
  const [state, setState] = useState<{ text: string; failed: boolean } | null>(null);
  useEffect(() => {
    if (!state) return;
    const timer = setTimeout(() => setState(null), 4000);
    return () => clearTimeout(timer);
  }, [state]);
  const copy = () => copyText(text)
    .then(() => setState({ text: "Copied", failed: false }), (e) => setState({ text: messageOf(e), failed: true }));
  return <span className="mg-copy">
    <button type="button" className="mg-button" onClick={() => void copy()}>{children}</button>
    <span role="status" className={state?.failed ? "mg-bad" : "mg-good"}>{state?.text}</span>
  </span>;
}
