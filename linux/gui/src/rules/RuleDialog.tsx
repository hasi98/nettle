// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, useRef, useState } from "react";
import { getUseBinaryUnits } from "../format";
import { Choice, Dialog, useAction } from "../remote/ui";
import { Icon } from "../ui";
import { SpeedInputs, TimeField } from "./fields";
import {
  dataLabel, DAY_NAMES, draftOf, endsNextDay, EVERY_DAY, explain, fileName, isAllDay, isOutdated, isScheduled, isSlowed, MAX_APPS, MAX_NAME, outdatedHelp, pathKey, plain, readDraft, WEEKDAYS, WEEKEND,
  type DataUnit, type Draft, type DraftField, type Period, type RuleRow,
} from "./logic";
import type { RulesPlace } from "./RulesView";

export interface PickableApp { path: string; name: string; id?: number }

const OUTDATED = {
  title: "Nettle needs updating",
  text: "The Nettle service is older than this window. Update the package nettle-monitor to use websites in rules.",
};
/** More rows than this only make the window slow. Search finds the rest. */
const MAX_ROWS = 200;
const SHORTCUTS: Array<[label: string, days: number[]]> = [["Every day", EVERY_DAY], ["Weekdays", WEEKDAYS], ["Weekend", WEEKEND]];

export function RuleDialog({ rule, place, onClose, onDone }: { rule: RuleRow | null; place: RulesPlace; onClose: () => void; onDone: () => void }) {
  const binary = getUseBinaryUnits();
  // The list behind the dialog refreshes. The form stays with the rule it was opened for.
  const [before] = useState(rule);
  const [draft, setDraft] = useState<Draft>(() => draftOf(before, binary));
  const [names, setNames] = useState(() => new Map(before?.target.kind === "apps" ? before.target.apps.map((path, i) => [path, before.app_names[i]]) : []));
  const [tried, setTried] = useState<DraftField | null>(null);
  const { busy, error, setError, run } = useAction();
  const form = useRef<HTMLFormElement>(null);

  const set = (change: Partial<Draft>) => { setDraft(old => ({ ...old, ...change })); setTried(null); setError(""); };
  const result = readDraft(draft, before, binary);
  const nameOf = (path: string) => names.get(path) ?? fileName(path);
  const websites = draft.target === "websites";
  const outdated = websites && isOutdated(error) ? place.computer === null ? OUTDATED : outdatedHelp(place.computer, place.os, "Websites in rules") : null;

  const save = () => {
    if ("field" in result) {
      setTried(result.field);
      const field = form.current?.querySelector(`[data-field=${result.field}]`);
      (field?.querySelector<HTMLElement>("input,textarea") ?? field?.querySelector("button"))?.focus();
      return;
    }
    void run(() => place.api.save(result.rule), onDone);
  };

  return (
    <Dialog wide title={`${before ? "Edit rule" : "Add rule"}${place.computer === null ? "" : ` on ${place.computer}`}`} onClose={onClose}>
      <form ref={form} className="ar-form" onSubmit={e => { e.preventDefault(); save(); }}>
        <div className="ar-columns">
          <fieldset className="ar-what" data-field={websites ? "sites" : "apps"}>
            <legend>What</legend>
            <Choice label="What" value={draft.target} onChange={target => set({ target })}
              options={[{ id: "apps", label: "Chosen apps" }, { id: "websites", label: "Websites" }, { id: "computer", label: "Whole computer" }]} />
            {draft.target === "apps"
              ? <AppPicker place={place} chosen={draft.apps} nameOf={nameOf}
                onNames={found => setNames(old => new Map([...old, ...found]))} onChange={change => { setDraft(old => ({ ...old, apps: change(old.apps) })); setTried(null); setError(""); }} />
              : websites ? <>
                <textarea aria-label="Websites" data-focus aria-invalid={tried === "sites" || undefined} autoComplete="off" spellCheck={false}
                  placeholder={"youtube.com\nhttps://www.example.com/games"} value={draft.sites} onChange={e => set({ sites: e.target.value })} />
                <p>Names or whole links, one on each line. A website includes everything in front of its name, such as m.youtube.com.</p>
              </> : <p>All internet traffic of the computer together. Your local network is not slowed. The whole computer can be slowed down, not blocked.</p>}
          </fieldset>
          <div className="ar-side">
            <fieldset>
              <legend>When</legend>
              {websites ? <span className="sr-only">On a schedule</span>
                : <Choice label="When" value={draft.when} onChange={when => set({ when })}
                  options={[{ id: "schedule", label: "On a schedule" }, { id: "allowance", label: "After using data" }]} />}
              {isScheduled(draft) ? <ScheduleFields draft={draft} set={set} /> : <AllowanceFields draft={draft} set={set} binary={binary} invalid={tried === "amount"} />}
            </fieldset>
            <fieldset data-field="speeds">
              <legend>Then</legend>
              {draft.target !== "apps" ? <span className={websites ? undefined : "sr-only"}>{websites ? "Block" : "Slow down"}</span>
                : <Choice label="Then" value={draft.then} onChange={then => set({ then })} options={[{ id: "block", label: "Block" }, { id: "limit", label: "Slow down" }]} />}
              {isSlowed(draft)
                ? <div className="rm-columns"><SpeedInputs id="ar-rule" value={draft.speeds} binary={binary} invalid={tried === "speeds"} onChange={speeds => set({ speeds })} /></div>
                : <p>{websites ? `${place.os === "linux" ? "All programs that use the normal DNS of the computer, not containers or browsers with their own encrypted DNS." : "All programs on the computer."} A page that is open can stay open until the browser restarts.` : "Open connections are closed when the block starts."}</p>}
            </fieldset>
            <div className="rm-field" data-field="name">
              <label htmlFor="ar-name">Name (optional)</label>
              <input id="ar-name" autoComplete="off" maxLength={MAX_NAME} placeholder="For example: Office hours" value={draft.name} onChange={e => set({ name: e.target.value })} />
            </div>
          </div>
        </div>
        <div className="ar-end">
          <p className="ar-explain" role="status" data-bad={tried || error ? "" : undefined}>
            {outdated ? `${outdated.title}. ${outdated.text}` : error ? plain(error) : "rule" in result ? explain(result.rule, draft.apps.map(nameOf), { binary }) : result.error}
          </p>
          <div className="rm-actions">
            <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
            <button className="rm-btn rm-primary" disabled={busy}>{busy ? "Saving…" : before ? "Save" : "Add rule"}</button>
          </div>
        </div>
      </form>
    </Dialog>
  );
}

function ScheduleFields({ draft, set }: { draft: Draft; set: (change: Partial<Draft>) => void }) {
  const when = { kind: "schedule" as const, days: draft.days, from: draft.from, to: draft.to };
  const has = (days: number[]) => days.length === draft.days.length && days.every(d => draft.days.includes(d));
  return <>
    <div className="ar-days" role="group" aria-label="Days" data-field="days">
      {DAY_NAMES.map((name, i) => {
        const on = draft.days.includes(i + 1);
        return (
          <button key={name} type="button" aria-label={name} aria-pressed={on}
            onClick={() => set({ days: on ? draft.days.filter(d => d !== i + 1) : [...draft.days, i + 1] })}>{name.slice(0, 3)}</button>
        );
      })}
    </div>
    <div className="ar-shortcuts">
      {SHORTCUTS.map(([label, days]) => <button key={label} type="button" className="rm-link" aria-pressed={has(days)} onClick={() => set({ days })}>{label}</button>)}
    </div>
    <div className="ar-times">
      <TimeField label="From" value={draft.from} onChange={from => set({ from })} />
      <TimeField label="To" value={draft.to} onChange={to => set({ to })} />
      <small role="status">{isAllDay(when) ? "All day" : endsNextDay(when) ? "Ends the next day" : ""}</small>
    </div>
  </>;
}

const PERIODS: Array<{ id: Period; label: string }> = [{ id: "day", label: "Day" }, { id: "week", label: "Week" }, { id: "month", label: "Month" }];

function AllowanceFields({ draft, set, binary, invalid }: { draft: Draft; set: (change: Partial<Draft>) => void; binary: boolean; invalid: boolean }) {
  return <>
    <div className="ar-amount" data-field="amount">
      <div className="rm-field">
        <label htmlFor="ar-amount">Amount</label>
        <div className="rm-speed">
          <input id="ar-amount" inputMode="decimal" autoComplete="off" maxLength={12} placeholder="5" aria-invalid={invalid || undefined}
            value={draft.amount.text} onChange={e => set({ amount: { ...draft.amount, text: e.target.value } })} />
          <select aria-label="Amount unit" value={draft.amount.unit} onChange={e => set({ amount: { ...draft.amount, unit: e.target.value as DataUnit } })}>
            {(["M", "G", "T"] as const).map(unit => <option key={unit} value={unit}>{dataLabel(unit, binary)}</option>)}
          </select>
        </div>
      </div>
      <div className="rm-field"><span aria-hidden="true">Each</span><Choice label="Each" value={draft.period} onChange={period => set({ period })} options={PERIODS} /></div>
    </div>
    <div className="ar-reset">
      {draft.period === "day" ? <span>Starts again at midnight.</span> : <>
        <label htmlFor="ar-reset">{draft.period === "week" ? "Starts again on" : "Starts again on day"}</label>
        {draft.period === "week"
          ? <select id="ar-reset" value={draft.weekDay} onChange={e => set({ weekDay: Number(e.target.value) })}>
            {DAY_NAMES.map((name, i) => <option key={name} value={i + 1}>{name}</option>)}</select>
          : <select id="ar-reset" value={draft.monthDay} onChange={e => set({ monthDay: Number(e.target.value) })}>
            {Array.from({ length: 31 }, (_, i) => <option key={i} value={i + 1}>{i + 1}</option>)}</select>}
        {draft.period === "month" && <span>of the month</span>}
      </>}
    </div>
    <p>Download and upload count together, without local network traffic.</p>
  </>;
}

/** What the list of apps needs to know about the computer. */
export type PickerPlace = Pick<RulesPlace, "apps" | "os" | "icon"> & { api: Pick<RulesPlace["api"], "related"> };

export function AppPicker({ place, chosen, nameOf, onNames, onChange, isTyped, hint = " Protected system apps are not listed." }: {
  place: PickerPlace; chosen: string[]; nameOf: (path: string) => string;
  onNames: (names: Array<[path: string, name: string]>) => void;
  onChange: (change: (apps: string[]) => string[]) => void;
  /** Whether a search is a program that can be chosen without being in the list. */
  isTyped?: (search: string) => boolean;
  hint?: string;
}) {
  const key = (path: string) => pathKey(path, place.os);
  const [search, setSearch] = useState("");
  // Chosen apps first, but only as they were when the dialog opened, so that no row moves away under the pointer.
  const [first] = useState(chosen);
  const [related, setRelated] = useState(() => new Map<string, PickableApp[]>());
  const picked = new Set(chosen.map(key));

  const rows = useMemo(() => {
    const known = [...place.apps].sort((a, b) => a.name.localeCompare(b.name) || a.path.localeCompare(b.path));
    const used = new Set<string>();
    const all: Array<PickableApp & { of?: string }> = [];
    const add = (app: PickableApp, of?: string) => {
      if (used.has(key(app.path))) return;
      used.add(key(app.path));
      all.push({ ...app, of });
      for (const helper of related.get(key(app.path)) ?? []) add(helper, app.name);
    };
    for (const path of first) add(known.find(a => key(a.path) === key(path)) ?? { path, name: nameOf(path) });
    // Helpers stand below the app they belong to, not at their own place.
    const helpers = new Set([...related].filter(([path]) => picked.has(path)).flatMap(([, apps]) => apps.map(a => key(a.path))));
    for (const app of known) if (!helpers.has(key(app.path))) add(app);
    for (const app of known) add(app);
    return all;
  }, [place.apps, related, chosen]);
  const query = search.trim().toLowerCase();
  const found: typeof rows = rows.filter(a => `${a.name}\n${a.path}`.toLowerCase().includes(query));
  const typed = search.trim();
  if (isTyped?.(typed) && !rows.some(a => key(a.path) === key(typed))) found.unshift({ path: typed, name: fileName(typed) });

  const pick = (app: PickableApp, on: boolean) => {
    if (!on) {
      const own = new Set((related.get(key(app.path)) ?? []).map(a => key(a.path)));
      onChange(apps => apps.filter(path => key(path) !== key(app.path) && !own.has(key(path))));
      return setRelated(old => new Map([...old].filter(([path]) => path !== key(app.path))));
    }
    onNames([[app.path, app.name]]);
    onChange(apps => [...apps, app.path]);
    if (first.some(path => key(path) === key(app.path))) return;
    // Like the speed limit dialog: programs that belong to the app are chosen too, and can be taken out.
    place.api.related(app).then(helpers => {
      if (!helpers.length) return;
      setRelated(old => new Map(old).set(key(app.path), helpers));
      onNames(helpers.map(h => [h.path, h.name]));
      onChange(apps => {
        if (!apps.some(path => key(path) === key(app.path))) return apps;
        const have = new Set(apps.map(key));
        return [...apps, ...helpers.map(h => h.path).filter(path => !have.has(key(path)))].slice(0, Math.max(apps.length, MAX_APPS));
      });
    }, () => {});
  };

  return <>
    <label className="rm-search"><Icon path="M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6" size={13} />
      <input type="search" data-focus aria-label="Search apps" placeholder="Search apps…" autoComplete="off" spellCheck={false}
        value={search} onChange={e => setSearch(e.target.value)} onKeyDown={e => { if (e.key === "Enter") e.preventDefault(); }} /></label>
    <ul className="ar-apps" aria-label="Apps">
      {found.slice(0, MAX_ROWS).map(app => (
        <li key={app.path} data-helper={app.of ? "" : undefined}>
          <label>
            <input type="checkbox" checked={picked.has(key(app.path))} onChange={e => pick(app, e.target.checked)} />
            {place.icon(app.name, app.path)}
            <span><span>{app.name}{app.of && <small> · belongs to {app.of}</small>}</span><small>{plain(app.path)}</small></span>
          </label>
        </li>
      ))}
      {!found.length && <li className="ar-nothing">{query ? "No app matches your search." : "Apps appear here after they use the network."}{hint}</li>}
      {found.length > MAX_ROWS && <li className="ar-nothing">Showing {MAX_ROWS} of {found.length} apps. Search to find the others.</li>}
    </ul>
    <small aria-live="polite">{chosen.length === 0 ? "No app chosen" : `${chosen.length} chosen`}</small>
  </>;
}
