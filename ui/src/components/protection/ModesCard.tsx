// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { saveMode, startMode, stopMode, type Mode, type Modes, type Priorities } from "../../modesApi";
import { formatBytes, formatDateTime } from "../../utils/format";
import { Dialog, useAction } from "../remote/ui";
import { daysText } from "../rules/logic";
import { Card, useChange, type ProtectionPlace } from "./Card";
import { fileName } from "./logic";
import { effectiveHigh, effectiveLow, gamingWarning, hasSpeeds, hotspotEffect, modeNames, modesStatus } from "./modeLogic";
import { ModeEditor } from "./ModeEditor";
import { useGamingSetup } from "./GamingSetup";
import type { Part } from "./useProtection";

const reasons = { hand: "Started by hand", program: "Started by a program", network: "Metered network", schedule: "Started on schedule" };

function trigger(m: Mode) {
  if (!m.auto) return "Manual start";
  if (m.id === "gaming") return "When running · " + m.programs.map(fileName).join(", ");
  if (m.id === "work" && m.schedule) return daysText(m.schedule.days) + " · " + m.schedule.from + "–" + m.schedule.to;
  return "On metered networks";
}

export function ModesCard({ part, place, priorities, onSpeeds }: {
  part: Part<Modes>; place: ProtectionPlace; priorities: Part<Priorities>; onSpeeds: () => void;
}) {
  const [editing, edit] = useState<Mode | null>(null);
  const gaming = useGamingSetup();
  const [starting, start] = useState<Mode | null>(null);
  const data = part.data;
  const active = data?.active;
  const reload = () => { part.reload(); priorities.reload(); };
  const { busy, failed, change } = useChange(reload);
  const ready = hasSpeeds(priorities.data);
  const disabled = busy || !place.canChange || !!part.problem || !data?.available;
  return <Card title="Modes" about="One mode at a time. When it ends, your usual settings return."
    part={part} on={!!active} status={data && modesStatus(data)} busy={busy} failed={failed} canChange={place.canChange} hasSwitch={false} onToggle={() => {}}>
    {data && <>
      {data.note && <p className="pt-unknown">{data.note}</p>}
      {!ready && priorities.data && !editing && <div className="pt-row">
        <p>Mode priorities need your connection speeds. Other settings still work.</p>
        <button type="button" className="rm-btn" onClick={onSpeeds}>Set speeds</button>
      </div>}
      {data.modes.map(mode => {
        const id = mode.id;
        const current = active?.id === id ? active : null;
        const name = modeNames[id];
        const high = effectiveHigh(mode).length;
        const low = effectiveLow(mode).length;
        return <section key={id} className="ar-list pt-mode" data-active={!!current || undefined} aria-label={name}>
          <header className="ar-head">
            <div className="ar-text">
              <h3>{name}</h3>
              <p>{trigger(mode)}</p>
            </div>
            {!editing && <div className="ar-actions">
              {id === "gaming" && <button type="button" className="rm-btn" disabled={disabled} onClick={() => gaming({ configureOnly:true })}>Detect games</button>}
              <button type="button" className="rm-btn" disabled={disabled} onClick={() => edit(mode)}>Edit</button>
              {current ? <button type="button" className="rm-btn" disabled={disabled} onClick={() => void change(stopMode)}>Stop {name}</button>
                : <button type="button" className="rm-btn rm-primary" disabled={disabled} onClick={() => id === "gaming" ? gaming({ regular: () => start(mode) }) : start(mode)}>Start {name}</button>}
            </div>}
          </header>
          {current && <div>
            <strong>{reasons[current.by]}{current.app && " · " + fileName(current.app)} · {formatDateTime(current.since)}</strong>
            {current.until && <p>Ends {formatDateTime(current.until)}</p>}
            {id === "hotspot" && <p>{formatBytes(current.used_bytes)} used since Hotspot began, excluding local traffic.</p>}
          </div>}
          {id === "hotspot" && <p>{data.metered == null ? "Windows has no metering information. Start by hand." : data.metered ? "This connection is metered." : "This connection is unmetered."}</p>}
          {editing?.id === id ? <ModeEditor initial={editing} place={place} disabled={disabled} onClose={() => edit(null)}
            onSave={async next => { await saveMode(next); reload(); }} />
            : <p>{[high && high + " High", low && low + " Low",
              mode.blocked.length && "Programs blocked · " + mode.blocked.length, mode.websites.length && "Websites blocked · " + mode.websites.length,
              mode.quiet && "Hide notifications", id === "hotspot" && "Pause updates and list downloads"].filter(Boolean).join(" · ")
              || "Choose priority programs and websites to block."}</p>}
        </section>;
      })}
      <small>Manual starts take precedence. Automatic modes stop when their trigger ends. Stopping one early keeps it off until the next trigger.</small>
      {starting && <StartDialog mode={starting} ready={ready} replacing={active && modeNames[active.id]} onClose={() => start(null)}
        onStart={async minutes => { await startMode({ id: starting.id, minutes }); reload(); }} />}
    </>}
  </Card>;
}

function StartDialog({ mode, ready, replacing, onClose, onStart }: {
  mode: Mode; ready: boolean; replacing: string | null | undefined; onClose: () => void; onStart: (minutes: number | null) => Promise<void>;
}) {
  const [minutes, duration] = useState(0);
  const { busy, error, run } = useAction();
  const high = effectiveHigh(mode);
  const low = effectiveLow(mode);
  const groups: [string, string[]][] = [["High", high], ["Low", low], ["Blocked", mode.blocked], ["Websites", mode.websites]];
  const name = modeNames[mode.id];
  return <Dialog title={"Start " + name + "?"} onClose={onClose}>
    {replacing && <p className="pt-warning">This will stop {replacing}.</p>}
    <ul className="pt-preview">
      {groups.map(([label, items]) => <li key={label}><span>{label}</span><div>{items.length ? items.map(item =>
        <span key={item} title={item}>{fileName(item)}</span>) : "None"}</div></li>)}
    </ul>
    {mode.quiet && <p>Hide notifications. Questions about new programs still appear when an answer is required.</p>}
    {mode.id === "hotspot" && <p>{hotspotEffect}</p>}
    {mode.id === "gaming" && <p className="pt-warning">{gamingWarning}</p>}
    {!ready && (high.length > 0 || low.length > 0) && <p className="pt-warning">Priorities will wait until both connection speeds are saved.</p>}
    <label className="rm-field"><span>Duration</span>
      <select value={minutes} onChange={e => duration(Number(e.target.value))}>
        <option value="0">Until I stop it</option>
        {[15, 30, 60, 120, 240, 480].map(n => <option key={n} value={n}>{n < 60 ? n + " minutes" : n === 60 ? "1 hour" : n / 60 + " hours"}</option>)}
      </select>
    </label>
    {error && <p className="rm-error" role="alert">{error}</p>}
    <div className="rm-actions">
      <button type="button" className="rm-btn" data-focus disabled={busy} onClick={onClose}>Cancel</button>
      <button type="button" className="rm-btn rm-primary" disabled={busy} onClick={() => void run(() => onStart(minutes || null), onClose)}>Start {name}</button>
    </div>
  </Dialog>;
}
