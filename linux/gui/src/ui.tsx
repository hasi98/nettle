// SPDX-License-Identifier: GPL-3.0-or-later
// Small parts that several views use.

import { isTauri } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import { useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { useAppIcon } from "./appIcons";
import { appColor } from "./format";

/** Only addresses listed in src-tauri/capabilities/default.json open. */
export async function openLink(url: string): Promise<void> {
  if (isTauri()) await openUrl(url);
  else window.open(url, "_blank", "noopener");
}

export function Icon({ path, size = 15 }: { path: string; size?: number }) {
  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round"><path d={path} /></svg>
  );
}

/** The icon of a program on this computer, or a coloured letter. Without a path it is always the letter. */
export function AppMark({ name, exePath = "", size = 20 }: { name: string; exePath?: string; size?: number }) {
  const icon = useAppIcon(exePath);
  const [broken, setBroken] = useState<string | null>(null);
  const box = { width: size, height: size };
  if (icon && icon !== broken) {
    return <img className="nt-appicon" src={icon} alt="" style={box} draggable={false} onError={() => setBroken(icon)} />;
  }
  const color = appColor(exePath || name);
  const letter = /[\p{L}\p{N}]/u.exec(name)?.[0] ?? "?";
  return (
    <span className="nt-mark" aria-hidden="true" style={{ ...box, fontSize: size * 0.55, backgroundColor: `${color}33`, borderColor: `${color}55`, color }}>
      {letter.toUpperCase()}
    </span>
  );
}

/** A main text with a small second text beside it, which leaves when there is no room for it. */
export function LabelLine({ text, second }: { text: string; second?: string | null }) {
  return (
    <span className="label-line">
      <span className="truncate">{text}</span>
      {second && <span className="quiet truncate" data-short={second.length < 6 || undefined}>{second}</span>}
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
  value: T; options: ReadonlyArray<{ value: T; label: ReactNode; title?: string; disabled?: boolean }>; onChange: (value: T) => void; label: string;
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
        <button key={o.value} type="button" role="radio" aria-checked={i === at} disabled={o.disabled} title={o.title}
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

/** Nothing when the country is not known, or a globe where rows have to line up. */
export function Flag({ code, globe = false }: { code: string | null | undefined; globe?: boolean }) {
  if (!isCountry(code)) {
    return globe ? <span className="nt-globe" title={countryName(code)}><Icon path="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM12 3c-4.6 5-4.6 13 0 18M12 3c4.6 5 4.6 13 0 18M3 12h18" size={13} /></span> : null;
  }
  return <span className={`fi fi-${code.toLowerCase()} nt-flag`} role="img" aria-label={countryName(code)} title={countryName(code)} />;
}
