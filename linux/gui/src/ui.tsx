// SPDX-License-Identifier: GPL-3.0-or-later
// Small parts that several views use.

import { useId, useLayoutEffect, useRef, type KeyboardEvent, type ReactNode } from "react";
import { appColor } from "./format";

export function Icon({ path, size = 15 }: { path: string; size?: number }) {
  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round"><path d={path} /></svg>
  );
}

/** A coloured letter for a program. */
export function AppMark({ name }: { name: string }) {
  const color = appColor(name);
  const letter = /[\p{L}\p{N}]/u.exec(name)?.[0] ?? "?";
  return (
    <span className="nt-mark" aria-hidden="true" style={{ backgroundColor: `${color}33`, borderColor: `${color}55`, color }}>
      {letter.toUpperCase()}
    </span>
  );
}

export function Search({ value, onChange, label, placeholder = label }: {
  value: string; onChange: (value: string) => void; label: string; placeholder?: string;
}) {
  return (
    <label className="nt-search" title={label}>
      <Icon path="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM20 20l-4-4" size={13} />
      <input type="search" aria-label={label} placeholder={placeholder} value={value} spellCheck={false} autoComplete="off"
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => { if (e.key === "Escape" && value) { e.stopPropagation(); onChange(""); } }} />
      {value && (
        <button type="button" aria-label="Clear search" onClick={(e) => { e.preventDefault(); onChange(""); }}>
          <Icon path="M6 6l12 12M18 6L6 18" size={11} />
        </button>
      )}
    </label>
  );
}

/** The browser keeps the focus inside, closes it on Escape and gives the focus back. `data-focus` gets the focus first. */
export function Modal({ title, onClose, children }: { title: ReactNode; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useLayoutEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    dialog?.querySelector<HTMLElement>("[data-focus]")?.focus();
    return () => dialog?.close();
  }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} className="nt-dialog"
      onCancel={(e) => { e.preventDefault(); onClose(); }}
      onClose={() => { if (!ref.current?.open) onClose(); }}>
      <h2 id={id}>{title}</h2>
      {children}
    </dialog>
  );
}

const NOTICE_ICONS = {
  error: "M12 8v5M12 16.5v.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z",
  warning: "M12 9v4M12 16.5v.01M12 4L2.8 20h18.4L12 4Z",
  info: "M12 11v5M12 7.5v.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z",
};

export function Notice({ kind, children }: { kind: "error" | "warning" | "info"; children: ReactNode }) {
  return (
    <div className="nt-notice" data-kind={kind} role={kind === "error" ? "alert" : "status"}>
      <Icon path={NOTICE_ICONS[kind]} /><div>{children}</div>
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="nt-empty"><strong>{title}</strong>{children && <div>{children}</div>}</div>;
}

/** Choose one of a few. Arrow keys move, like in any radio group. */
export function Segments<T extends string | number>({ value, options, onChange, label }: {
  value: T; options: ReadonlyArray<{ value: T; label: ReactNode; disabled?: boolean }>; onChange: (value: T) => void; label: string;
}) {
  const at = options.findIndex((o) => o.value === value);
  const move = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    let next = Math.max(at, 0);
    for (let tries = 0; tries < options.length; tries += 1) {
      next = (next + step + options.length) % options.length;
      if (!options[next].disabled) break;
    }
    onChange(options[next].value);
    (e.currentTarget.children[next] as HTMLElement).focus();
  };
  return (
    <div role="radiogroup" aria-label={label} className="nt-segments" onKeyDown={move}>
      {options.map((o, i) => (
        <button key={o.value} type="button" role="radio" aria-checked={i === at} disabled={o.disabled}
          tabIndex={i === Math.max(at, 0) ? 0 : -1} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

const regions = new Intl.DisplayNames(["en"], { type: "region" });

const isCountry = (code: string | null | undefined): code is string => /^[a-z]{2}$/i.test(code ?? "");

export function countryName(code: string | null | undefined): string {
  if (!isCountry(code)) return "Unknown or local";
  try { return regions.of(code.toUpperCase()) ?? code; } catch { return code; }
}

/** Nothing when the country is not known. */
export function Flag({ code }: { code: string | null | undefined }) {
  if (!isCountry(code)) return null;
  return <span className={`fi fi-${code.toLowerCase()} nt-flag`} role="img" aria-label={countryName(code)} title={countryName(code)} />;
}
