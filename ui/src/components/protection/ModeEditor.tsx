// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import type { Mode } from "../../modesApi";
import { useAction } from "../remote/ui";
import { DAY_NAMES, WEEKDAYS } from "../rules/logic";
import { AppNames, AppsDialog } from "./AppsDialog";
import type { ProtectionPlace } from "./Card";
import { readTyped, refusedText } from "./logic";
import { effectiveLow, executable, gamingSuggestions, gamingWarning, hotspotEffect, modeNames, restricted } from "./modeLogic";
import { LevelFields } from "./PrioritiesCard";

const automatic = {
  gaming: "Start when a chosen game runs",
  work: "Start on a schedule",
  hotspot: "Start when Windows reports a metered connection",
};

export function ModeEditor({ initial, place, disabled, onClose, onSave }: {
  initial: Mode; place: ProtectionPlace; disabled: boolean; onClose: () => void; onSave: (next: Mode) => Promise<void>;
}) {
  const [mode, update] = useState(() => ({ ...initial, low: effectiveLow(initial) }));
  const [sites, setSites] = useState(initial.websites.join("\n"));
  const [picker, pick] = useState<"programs" | "blocked" | null>(null);
  const { busy, run, error, setError } = useAction();
  const set = (patch: Partial<Mode>) => { setError(""); update({ ...mode, ...patch }); };
  const { id, schedule, auto } = mode;
  const suggestions = id === "gaming" ? gamingSuggestions(place.apps.map(a => a.path), mode) : [];
  const save = () => {
    const { names, refused } = readTyped(sites);
    if (refused.length) return setError(refusedText(refused[0]));
    if (names.length > 100) return setError("Choose up to 100 websites.");
    if (auto && id === "gaming" && !mode.programs.length) return setError("Choose at least one game to start Gaming.");
    const invalid = schedule && (!schedule.days.length || !schedule.from || !schedule.to);
    if (auto && invalid) return setError("Choose at least one day and both times.");
    void run(() => onSave({ ...mode, schedule: invalid ? null : schedule, websites: names }), onClose);
  };
  return <fieldset disabled={disabled || busy} className="pt-part">
    <label className="pt-check">
      <input type="checkbox" checked={auto} onChange={e => set({ auto: e.target.checked,
        schedule: id === "work" && !schedule ? { days: WEEKDAYS, from: "09:00", to: "17:00" } : schedule })} />
      {automatic[id]}
    </label>
    {auto && <p>Saving can start this mode immediately if its condition is already met.</p>}
    {id === "gaming" && <>
      <div className="pt-row">
        <div className="ar-text"><strong>Games</strong><AppNames paths={mode.programs} place={place} none="No games selected" /></div>
        <button type="button" className="rm-btn" onClick={() => pick("programs")}>Choose games</button>
      </div>
      <p>{mode.programs.length
        ? "Selected games get High priority while Gaming is on. Separate speed limits and firewall rules still apply."
        : "Choose a game for automatic starts and game priority. Manual starts still apply your other settings."}</p>
      <p className="pt-unknown">{gamingWarning}</p>
    </>}
    {id === "work" && auto && schedule && <>
      <div className="ar-days" role="group" aria-label="Days">
        {DAY_NAMES.map((name, i) => {
          const selected = schedule.days.includes(i + 1);
          return <button key={name} type="button" aria-label={name} aria-pressed={selected}
            onClick={() => set({ schedule: { ...schedule, days: selected ? schedule.days.filter(day => day !== i + 1) : [...schedule.days, i + 1].sort() } })}>
            {name.slice(0, 3)}
          </button>;
        })}
      </div>
      <div className="ar-times">
        {(["from", "to"] as const).map(key => <label key={key} className="rm-field"><span>{key === "from" ? "From" : "To"}</span>
          <input type="time" value={schedule[key]} onChange={e => set({ schedule: { ...schedule, [key]: e.target.value } })} /></label>)}
        <small>{schedule.from === schedule.to ? "All day" : schedule.from > schedule.to ? "Ends the next day" : ""}</small>
      </div>
    </>}
    {id === "hotspot" && <p>{hotspotEffect}</p>}
    <LevelFields groups={mode} games={mode.programs} place={place} disabled={disabled || busy} action="Done" onChange={async groups => set(groups)} />
    {suggestions.length > 0 && <div className="pt-row">
      <p>Suggested for Low · <AppNames paths={suggestions} place={place} none="" /></p>
      <button type="button" className="rm-btn" disabled={mode.low.length + suggestions.length > 64}
        onClick={() => set({ low: [...mode.low, ...suggestions] })}>Add to Low</button>
    </div>}
    <div className="pt-row pt-level">
      <div className="ar-text"><strong>Block internet access</strong><AppNames paths={mode.blocked} place={place} none="No programs blocked" /></div>
      <button type="button" className="rm-btn" onClick={() => pick("blocked")}>Choose programs to block</button>
    </div>
    <label className="rm-field">
      <span>Block websites during {modeNames[id]} · one address per line</span>
      <textarea rows={3} spellCheck={false} placeholder="example.com" value={sites} onChange={e => { setSites(e.target.value); setError(""); }} />
    </label>
    <label className="pt-check"><input type="checkbox" checked={mode.quiet} onChange={e => set({ quiet: e.target.checked })} />
      Hide Nettle notifications except questions that need an answer</label>
    {error && <p role="alert" className="rm-error">{error}</p>}
    <div className="rm-actions">
      <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
      <button type="button" className="rm-btn rm-primary" onClick={save}>Save {modeNames[id]}</button>
    </div>
    {picker && <AppsDialog title={picker === "programs" ? "Choose games" : "Block internet access"} place={place} chosen={mode[picker]}
      about={picker === "programs" ? "Choose games for Gaming mode." : "These programs cannot connect during this mode. Windows and Nettle are protected."}
      allowed={picker === "programs" ? executable : path => !restricted(path)}
      action="Done" onClose={() => pick(null)} onSave={async paths => set(picker === "programs"
        ? { programs: paths, low: effectiveLow({ ...mode, programs: paths }) }
        : { blocked: paths })} />}
  </fieldset>;
}
