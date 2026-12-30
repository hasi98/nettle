// SPDX-License-Identifier: GPL-3.0-or-later
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getModes, normalMode, startMode, type ModeId, type Modes } from "./modesApi";
import { effectiveHigh, effectiveLow, modeNames } from "./components/protection/modeLogic";
import { formatBytes } from "./utils/format";
import "./networkMode.css";
import { useGamingSetup } from "./components/protection/GamingSetup";

const names = { normal: "Normal", ...modeNames };
type Choice = keyof typeof names;
const choices = Object.keys(names) as Choice[];
const paths = {
  normal: "M4 12a8 8 0 1 0 16 0a8 8 0 1 0-16 0 M8.5 12l2.4 2.5 4.8-5",
  gaming: "M7 6h10q3 0 4 7l.6 4q-.6 4-4 1l-2-2H8.4l-2 2q-3.4 3-4-1l.6-4q1-7 4-7Z M6 11h4m-2-2v4m7-1h.1M17 10h.1",
  work: "M3 7h18v13H3z M8 7V4h8v3 M3 11q9 5 18 0 M12 12v3",
  hotspot: "M9 8a5 5 0 0 0 0 8m6-8a5 5 0 0 1 0 8 M6 5a9 9 0 0 0 0 14 M18 5a9 9 0 0 1 0 14 M11 12a1 1 0 1 0 2 0a1 1 0 1 0-2 0",
};
function Icon({ id }: { id: Choice }) {
  return <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[id]} /></svg>;
}
type Props = { manage: () => void; effects: "off" | "subtle" | "enhanced" };
type Model = Props & { state: Modes | null; current: Choice; busy: boolean; choose: (id: Choice) => void };
const Context = createContext<Model | null>(null);

export function NetworkModes({ children, manage, effects }: Props & { children: ReactNode }) {
  const [state, setState] = useState<Modes | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const lock = useRef(false);
  const current = state?.active?.id ?? "normal";
  const gaming = useGamingSetup();
  useEffect(() => {
    let version = 0;
    let disposed = false;
    const sync = () => {
      const request = ++version;
      void getModes().catch(() => null).then(value => {
        if (!disposed && request === version) setState(value);
      });
    };
    const subscription = isTauri() ? listen<Modes | null>("nettle:modes-changed", e => {
      version++;
      if (!disposed) setState(e.payload);
    }) : null;
    window.addEventListener("nettle:mode-action", sync);
    window.addEventListener("focus", sync);
    sync();
    return () => {
      disposed = true;
      void subscription?.then(off => off());
      window.removeEventListener("nettle:mode-action", sync);
      window.removeEventListener("focus", sync);
    };
  }, []);
  useEffect(() => {
    if (!error) return;
    const timer = window.setTimeout(() => setError(""), 6500);
    return () => clearTimeout(timer);
  }, [error]);
  async function choose(id: Choice) {
    if (!state || lock.current || id === current) return;
    if (id === "gaming") return gaming();
    lock.current = true;
    setBusy(true);
    setError("");
    try {
      if (id === "normal") await normalMode();
      else await startMode({ id: id as ModeId, minutes: null });
    } catch (e) {
      setError(String(e));
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  return <Context.Provider value={{ state, current, busy, choose, manage, effects }}>
    <div className="network-shell" data-mode={current} data-effects={effects}>
      {children}
      {error && <button type="button" className="nm-error" role="alert" onClick={() => setError("")}>{error} ×</button>}
    </div>
  </Context.Provider>;
}

function detail(state: Modes) {
  const a = state.active;
  if (!a) return "Standard network settings";
  const mode = state.modes.find(m => m.id === a.id);
  if (!mode) return names[a.id];
  const high = effectiveHigh(mode).length;
  const low = effectiveLow(mode).length;
  const parts = [
    a.id === "hotspot" && formatBytes(a.used_bytes) + " used",
    high && high + " high priority",
    low && low + " low priority",
    mode.blocked.length && mode.blocked.length + " blocked apps",
    mode.websites.length && mode.websites.length + " blocked sites",
    mode.quiet && "Notifications muted",
    a.until && "Ends " + new Date(a.until * 1000).toLocaleTimeString([], { hour:"numeric", minute:"2-digit" }),
  ].filter(Boolean);
  return parts.join(" · ") || names[a.id] + " mode active";
}

function Options({ model, done }: { model: Model; done: () => void }) {
  return <div className="nm-options" role="group" aria-label="Network mode">
    {choices.map(id => <button key={id} type="button" disabled={model.busy} aria-pressed={model.current === id}
      onClick={() => { model.choose(id); done(); }}>
      <Icon id={id} />{names[id]}{model.current === id && <span aria-hidden="true">✓</span>}
    </button>)}
  </div>;
}

export function ModeMenu() {
  const model = useContext(Context);
  const [open, setOpen] = useState(false);
  const [now, setNow] = useState(Date.now);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const close = () => { setOpen(false); trigger.current?.focus(); };
  useEffect(() => {
    if (!open) return;
    const outside = (e: PointerEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    const escape = (e: KeyboardEvent) => { if (e.key === "Escape") { e.stopPropagation(); close(); } };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("keydown", escape, true);
    const timer = setInterval(() => setNow(Date.now()), 15000);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("keydown", escape, true);
      clearInterval(timer);
    };
  }, [open]);
  if (!model?.state) return null;
  const { current, state, manage } = model;
  const a = state.active;
  const mins = a && Math.max(0, Math.floor((now / 1000 - a.since) / 60));
  const reason = a && ({ hand: "Started manually", schedule: "Work schedule", program: a.app?.split(/[\\/]/).pop() || "Game detected", network: "Metered network" })[a.by];
  return <div ref={root} className="nm-menu" onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setOpen(false); }}>
    <button type="button" ref={trigger} aria-expanded={open} aria-label={"Network mode: " + names[current]} className="nm-trigger"
      onClick={() => { setNow(Date.now()); setOpen(!open); }}>
      <Icon id={current} /><span>{names[current]}</span><svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="m4 6 4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.6" /></svg>
    </button>
    {open && <div className="nm-panel">
      <strong>Network mode</strong>
      <Options model={model} done={close} />
      {a && <p>{reason} · {mins ? mins + " min active" : "Just started"}</p>}
      <p>{state.error || state.note || detail(state)}</p>
      <button type="button" className="nm-manage" onClick={() => { close(); manage(); }}>Manage modes ›</button>
    </div>}
  </div>;
}
