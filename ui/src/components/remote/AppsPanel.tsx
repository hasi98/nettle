// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { remote } from "../../remoteApi";
import type { RemoteApp, RemoteHello, RemoteLimit, RemoteLive, RemoteRule } from "../../remoteTypes";
import { secondsUntilTomorrow } from "../../utils/firewall";
import { formatBytes, formatRate, getUseBinaryUnits } from "../../utils/format";
import {
  blockedDirections, changeRefusal, keepOrder, limitRequests, mergeApps, parseSpeed, plain, sortApps, speedField,
  timeLeft, unitLabel, untilText, type AppRow, type AppSort, type SpeedUnit,
} from "./logic";
import { pathKey, type AppMark as RuleMark } from "../rules/logic";
import type { AskMark } from "../protection/logic";
import { AppMark, Choice, Dialog, useAction } from "./ui";

export interface AppsData { apps: RemoteApp[]; rules: RemoteRule[]; limits: RemoteLimit[]; limitsError: string | null }

/** More rows than this only make the window slow. Search finds the rest. */
export const MAX_ROWS = 300;

export function loadApps(id: string): Promise<AppsData> {
  return Promise.all([remote.apps(id), remote.rules(id), remote.limits(id)])
    .then(([apps, rules, { limits, error }]) => ({ apps, rules, limits, limitsError: error }));
}

export function AppsPanel({ iconsFrom, data, live, os, canChange, search, busy, marks, onRule, asking, onAsk, onBlock, onUnblock, onLimit }: {
  /** The PC to ask for icons, or null. */
  iconsFrom: string | null;
  data: AppsData | null;
  live: RemoteLive | undefined;
  os: RemoteHello["os"];
  canChange: boolean;
  search: string;
  busy: boolean;
  /** Apps that an automatic rule blocks or slows now. */
  marks: Map<string, RuleMark>;
  onRule: (id: number) => void;
  /** Apps that wait for an answer, or got a no. */
  asking: Map<string, AskMark>;
  onAsk: () => void;
  onBlock: (app: AppRow) => void;
  onUnblock: (app: AppRow) => void;
  onLimit: (app: AppRow) => void;
}) {
  const [sort, setSort] = useState<{ key: AppSort; up: boolean }>({ key: "down", up: false });
  const rows = useMemo(() => {
    const query = search.trim().toLowerCase();
    const all = data ? mergeApps(data.apps, live?.apps ?? [], data.rules, data.limits) : [];
    return sortApps(all.filter(a => `${a.name}\n${a.path}`.toLowerCase().includes(query)), sort.key, sort.up);
  }, [data, live, search, sort]);

  // Rows stay in place while the pointer or keyboard focus is on them, so a button never moves away.
  const [held, setHeld] = useState<string[] | null>(null);
  const over = useRef({ pointer: false, focus: false });
  const hold = (what: "pointer" | "focus", on: boolean) => {
    over.current[what] = on;
    const keep = over.current.pointer || over.current.focus;
    setHeld(before => (keep ? before ?? rows.map(r => r.path) : null));
  };
  // A new sorting or search applies at once, then the rows stay again.
  useEffect(() => {
    setHeld(over.current.pointer || over.current.focus ? rows.map(r => r.path) : null);
  }, [sort, search]);
  const shown = (held ? keepOrder(rows, held) : rows).slice(0, MAX_ROWS);

  const head = (key: AppSort, label: string) => (
    <th aria-sort={sort.key === key ? (sort.up ? "ascending" : "descending") : undefined}>
      <button type="button" onClick={() => setSort({ key, up: sort.key === key ? !sort.up : key === "name" })}>{label}{sort.key === key && <span aria-hidden="true">{sort.up ? " ↑" : " ↓"}</span>}</button>
    </th>
  );
  const now = Date.now() / 1000;

  return (
    <div className="rm-scroll" onPointerEnter={() => hold("pointer", true)} onPointerLeave={() => hold("pointer", false)}
      onFocus={e => hold("focus", e.target.matches(":focus-visible"))} onBlur={() => hold("focus", false)}>
      <table className="rm-table rm-apps">
        <thead><tr>
          {head("name", "App")}{head("down", "Download")}{head("up", "Upload")}{head("today", "Today")}
          {head("block", "Access")}{head("limit", "Speed limit")}
        </tr></thead>
        <tbody>
          {shown.map(app => {
            const refusal = changeRefusal(app.path, os);
            const path = plain(app.path);
            const mark = marks.get(pathKey(app.path, os));
            const ask = asking.get(pathKey(app.path, os));
            return (
              <tr key={app.path}>
                <td>
                  <div className="rm-app"><AppMark name={app.name} path={app.path} from={iconsFrom} />
                    <span className="rm-names"><strong title={app.name}>{app.name}</strong>{path !== app.name && <small title={path}>{path}</small>}
                      {ask ? <button type="button" className="ar-mark" data-blocked title="Show in Protection" onClick={onAsk}>{ask.text}</button>
                        : mark && <button type="button" className="ar-mark" data-blocked={mark.blocked || undefined} title="Show the rule" onClick={() => onRule(mark.rule)}>{mark.text}</button>}</span>
                  </div>
                </td>
                <td>{formatRate(app.down)}</td>
                <td>{formatRate(app.up)}</td>
                <td title={`↓ ${formatBytes(app.todayDown)}   ↑ ${formatBytes(app.todayUp)}`}>{formatBytes(app.todayDown + app.todayUp)}</td>
                <td><Access app={app} byRule={!!mark?.blocked || !!ask} refusal={refusal} canChange={canChange} busy={busy} now={now} onBlock={onBlock} onUnblock={onUnblock} /></td>
                <td>
                  {canChange && (!refusal || app.limit) ? (
                    <button type="button" className="rm-btn rm-limit" disabled={busy} aria-label={`Speed limit for ${app.name}`} onClick={() => onLimit(app)}>
                      <LimitText app={app} none="Set limit" />
                    </button>
                  ) : <LimitText app={app} none="None" />}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {!rows.length && <p className="rm-empty">{!data ? "Loading apps…" : search.trim() ? "No app matches your search." : "Apps appear here after they use the network."}</p>}
      {rows.length > MAX_ROWS && <p className="rm-more">Showing {MAX_ROWS} of {rows.length} apps. Search to find the others.</p>}
    </div>
  );
}

function Access({ app, byRule, refusal, canChange, busy, now, onBlock, onUnblock }: {
  app: AppRow; byRule: boolean; refusal: string | null; canChange: boolean; busy: boolean; now: number;
  onBlock: (app: AppRow) => void; onUnblock: (app: AppRow) => void;
}) {
  const { block } = app;
  if (refusal && !block) return <span className="rm-muted" title={refusal}>{canChange ? "Protected" : "Allowed"}</span>;
  const more = (time: typeof timeLeft) => block && [blockedDirections(block), block.until && time(block.until, now)].filter(Boolean).join(", ");
  return (
    <div className="rm-access">
      {block
        ? <span className="rm-names" title={more(untilText) ? `Blocked: ${more(untilText)}` : undefined}>
          <strong className="rm-red">Blocked</strong>{more(timeLeft) && <small>{more(timeLeft)}</small>}</span>
        : byRule ? <strong className="rm-red">Blocked</strong> : <span className="rm-muted">Allowed</span>}
      {canChange && (
        <button type="button" className="rm-btn" disabled={busy} aria-label={`${block ? "Unblock" : "Block"} ${app.name}`}
          onClick={() => (block ? onUnblock : onBlock)(app)}>{block ? "Unblock" : "Block"}</button>
      )}
    </div>
  );
}

function LimitText({ app: { limit }, none }: { app: AppRow; none: string }) {
  if (!limit) return <span className="rm-muted">{none}</span>;
  return (
    <span className="rm-limits">
      {limit.down != null && <span><span aria-hidden="true">↓ </span><span className="sr-only">Download </span>{formatRate(limit.down)}</span>}
      {limit.up != null && <span><span aria-hidden="true">↑ </span><span className="sr-only">Upload </span>{formatRate(limit.up)}</span>}
    </span>
  );
}

type Time = "forever" | "hour" | "tomorrow";
type Direction = "both" | "out" | "in";

export function BlockDialog({ id, computer, app, onClose, onDone }: {
  id: string; computer: string; app: AppRow; onClose: () => void; onDone: (text: string) => void;
}) {
  const [time, setTime] = useState<Time>("forever");
  const [direction, setDirection] = useState<Direction>("both");
  const { busy, error, run } = useAction();
  const block = () => run(
    () => remote.block(id, app.path, direction === "both" ? ["in", "out"] : [direction],
      time === "forever" ? null : time === "hour" ? 3600 : secondsUntilTomorrow()),
    () => onDone(`${app.name} is blocked on ${computer}.`),
  );
  return (
    <Dialog title={`Block ${app.name} on ${computer}?`} onClose={onClose}>
      <p>Only this program is blocked. Copies of it in other folders are not.</p>
      <p className="rm-path">{plain(app.path)}</p>
      <Field label="How long">
        <Choice<Time> label="How long" value={time} onChange={setTime} options={[
          { id: "forever", label: "Until I unblock" }, { id: "hour", label: "1 hour" }, { id: "tomorrow", label: "Until tomorrow" },
        ]} />
      </Field>
      <Field label="What to block">
        <Choice<Direction> label="What to block" value={direction} onChange={setDirection} options={[
          { id: "both", label: "All traffic" }, { id: "out", label: "Outgoing only" }, { id: "in", label: "Incoming only" },
        ]} />
      </Field>
      {error && <p role="alert" className="rm-error">{error}</p>}
      <div className="rm-actions">
        <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="rm-btn rm-danger" disabled={busy} onClick={() => void block()}>{busy ? "Blocking…" : "Block"}</button>
      </div>
    </Dialog>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <div className="rm-field"><span aria-hidden="true">{label}</span>{children}</div>;
}

export function LimitDialog({ id, computer, app, onClose, onDone }: {
  id: string; computer: string; app: AppRow; onClose: () => void; onDone: (text: string) => void;
}) {
  const binary = getUseBinaryUnits();
  const before = app.limit ?? { down: null, up: null };
  const [saved] = useState({ down: speedField(before.down, binary), up: speedField(before.up, binary) });
  const [form, setForm] = useState(saved);
  const { busy, error, setError, run } = useAction();

  const apply = (after: { down: number | null; up: number | null }) => {
    const requests = limitRequests(before, after);
    if (!requests.length) return onClose();
    const none = after.down == null && after.up == null;
    void run(
      async () => { for (const change of requests) await remote.limit(id, app.path, change); },
      () => onDone(none ? `${app.name} has no speed limit now.` : `The speed limit for ${app.name} is saved.`),
    );
  };
  const save = () => {
    // A field nobody touched keeps its exact value, also when the form shows it rounded.
    const read = (way: "down" | "up") => form[way].text === saved[way].text && form[way].unit === saved[way].unit
      ? before[way] : parseSpeed(form[way].text, form[way].unit, binary);
    try {
      const after = { down: read("down"), up: read("up") };
      if (!app.limit && after.down == null && after.up == null) throw new Error("Type a speed for download, upload or both.");
      apply(after);
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const field = (way: "down" | "up", label: string) => (
    <div className="rm-field">
      <label htmlFor={`rm-limit-${way}`}>{label}</label>
      <div className="rm-speed">
        <input id={`rm-limit-${way}`} data-focus={way === "down" ? "" : undefined} inputMode="decimal" autoComplete="off" placeholder="No limit" maxLength={12}
          aria-invalid={!!error || undefined} value={form[way].text} onChange={e => setForm({ ...form, [way]: { ...form[way], text: e.target.value } })} />
        <select aria-label={`${label} unit`} value={form[way].unit} onChange={e => setForm({ ...form, [way]: { ...form[way], unit: e.target.value as SpeedUnit } })}>
          <option value="K">{unitLabel("K", binary)}</option>
          <option value="M">{unitLabel("M", binary)}</option>
        </select>
      </div>
    </div>
  );
  return (
    <Dialog title={`Speed limit for ${app.name} on ${computer}`} onClose={onClose}>
      <form onSubmit={e => { e.preventDefault(); save(); }}>
        <div className="rm-columns">{field("down", "Download")}{field("up", "Upload")}</div>
        <p>Leave a field empty for no limit. The limit counts for everything this program does.</p>
        {error && <p role="alert" className="rm-error">{error}</p>}
        <div className="rm-actions">
          {app.limit && <button type="button" className="rm-btn rm-red rm-first" disabled={busy} onClick={() => apply({ down: null, up: null })}>Remove limit</button>}
          <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
          <button className="rm-btn rm-primary" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
        </div>
      </form>
    </Dialog>
  );
}
