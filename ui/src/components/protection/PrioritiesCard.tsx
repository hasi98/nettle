// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { setPriorities, type Level, type Priorities } from "../../modesApi";
import { formatRate } from "../../utils/format";
import { AppNames, AppsDialog } from "./AppsDialog";
import { Card, useChange, type ProtectionPlace } from "./Card";
import { MAX_APPS } from "./logic";
import { key } from "./gameDetection";
import { appsOf, chooseLevel, executable, groupsOf, hasSpeeds, mbps, priorityStatus, restricted, settingsOf, speed, type Groups } from "./modeLogic";
import type { Part } from "./useProtection";

const levels = {
  high: { title: "High", text: "Leave extra room for calls and games while they use the internet." },
  low: { title: "Low", text: "Share the speed left over after other programs have their turn." },
};

export function LevelFields({ groups, games = [], place, onChange, disabled, action }: {
  games?: string[];
  groups: Groups; place: ProtectionPlace; disabled: boolean; action: string; onChange: (next: Groups) => Promise<unknown>;
}) {
  const [editing, edit] = useState<Level | null>(null);
  const selectedGames = new Set(games.map(key));
  return <>
    {(["high", "low"] as const).map(level => (
      <div key={level} className="pt-row pt-level">
        <div className="ar-text">
          <strong>{levels[level].title}</strong>
          <p>{levels[level].text}</p>
          <AppNames paths={groups[level]} place={place} none="No programs selected" />
        </div>
        <button type="button" className="rm-btn" aria-label={"Choose " + levels[level].title + " programs"} disabled={disabled} onClick={() => edit(level)}>Choose programs</button>
      </div>
    ))}
    {editing && <AppsDialog title={levels[editing].title + " priority"} place={place} chosen={groups[editing]} action={action}
      about={"Choosing a program moves it here. Remove it to return it to Normal." + (editing === "low" ? " Windows and Nettle are protected." : "")}
      allowed={editing === "low" ? path => !restricted(path) && !selectedGames.has(key(path)) : executable}
      onClose={() => edit(null)} onSave={paths => onChange(chooseLevel(groups, editing, paths))} />}
  </>;
}

export function PrioritiesCard({ part, place, reloadModes }: { part: Part<Priorities>; place: ProtectionPlace; reloadModes: () => void }) {
  const p = part.data;
  const [draft, setDraft] = useState<{ download: string; upload: string } | null>(null);
  const reload = () => { part.reload(); reloadModes(); };
  const { change, failed, busy, setFailed } = useChange(reload);
  const values = draft ?? { download: mbps(p?.download_bps ?? null), upload: mbps(p?.upload_bps ?? null) };
  const download_bps = speed(values.download);
  const upload_bps = speed(values.upload);
  const disabled = !place.canChange || busy || !!part.problem;
  const save = async (enabled: boolean) => {
    if (!p) return;
    if (await change(() => setPriorities({ ...settingsOf(p), enabled, ...(draft && { download_bps, upload_bps }) }))) setDraft(null);
  };
  return <Card title="Speed priorities" about="Low programs give way when other programs need the connection. All other programs start at Normal."
    part={part} on={!!p?.enabled} status={p && priorityStatus(p)} failed={failed} canChange={place.canChange}
    busy={disabled || !!draft || (!p?.enabled && !hasSpeeds(p))} onToggle={() => void save(!p?.enabled)}>
    {p && <>
      <div className="pt-part">
        <h3>Connection speed</h3>
        <p>Enter both speeds from your internet plan. Nettle needs them to keep room for other programs. Modes use these speeds even when this switch is off.</p>
        <form className="ar-speeds" onSubmit={e => { e.preventDefault(); if (draft && download_bps && upload_bps) void save(p.enabled); }}>
          {(["download", "upload"] as const).map(key => <label key={key} className="rm-field">
            <span>{key === "download" ? "Download" : "Upload"} (Mbps)</span>
            <input inputMode="decimal" disabled={disabled} value={values[key]} placeholder={key === "download" ? "e.g. 100" : "e.g. 20"}
              onChange={e => { setFailed(""); setDraft({ ...values, [key]: e.target.value }); }} />
          </label>)}
          <button className="rm-btn rm-primary" disabled={disabled || !draft || !download_bps || !upload_bps}>Save speeds</button>
          {draft && <button type="button" className="rm-btn" disabled={busy} onClick={() => setDraft(null)}>Cancel</button>}
        </form>
        {draft && (!download_bps || !upload_bps) && <small role="status">Enter 0.524288 to 8589.934592 Mbps in each field.</small>}
        {!hasSpeeds(p) && <p className="pt-unknown">Save both speeds before turning on priorities.</p>}
      </div>
      <LevelFields groups={groupsOf(p.apps)} place={place} disabled={disabled} action="Save" onChange={async groups => {
        const apps = appsOf(groups);
        if (apps.length > MAX_APPS) throw new Error("Choose up to 64 programs across High and Low.");
        await setPriorities({ ...settingsOf(p), apps });
        reload();
      }} />
      {(p.low_download_bps != null || p.low_upload_bps != null) && <div className="pt-ads">
        <strong>Shared limit for Low programs</strong>
        <p>{p.low_download_bps != null && "Download " + formatRate(p.low_download_bps)} {p.low_upload_bps != null && " · Upload " + formatRate(p.low_upload_bps)}</p>
        {p.high_active && <small>A High program is using the connection.</small>}
      </div>}
      <small>Nettle sees traffic on this PC only. Download limits are less precise because traffic reaches your router first.</small>
    </>}
  </Card>;
}
