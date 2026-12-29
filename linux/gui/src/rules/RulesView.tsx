// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState, type ReactNode } from "react";
import type { RulesApi } from "../remoteApi";
import { getUseBinaryUnits } from "../format";
import { toRemoteError } from "../remote/logic";
import { Confirm } from "../remote/ui";
import { Icon } from "../ui";
import "../remote/remote.css";
import {
  computerText, MAX_RULES, outdatedHelp, plain, readSpeeds, ruleStatus, ruleTitle, sentence, speedFields, speedText, toSave,
  type ComputerLimit, type RuleRow, type SpeedFields, type Style,
} from "./logic";
import { SpeedInputs } from "./fields";
import { RuleDialog, type PickableApp } from "./RuleDialog";
import "./rules.css";
import type { Rules } from "./useRules";

export interface RulesPlace {
  api: RulesApi;
  /** The name of the other computer, or null for this PC. */
  computer: string | null;
  os: "linux" | "windows";
  canChange: boolean;
  /** Programs that a rule can be for. */
  apps: PickableApp[];
  icon: (name: string, path: string) => ReactNode;
}

const OUTDATED = {
  title: "Nettle needs updating",
  text: "The Nettle service is older than this window. Update the package nettle-monitor to use limits and schedules.",
};
const COMPUTER_ICON = "M4 5h16v11H4zM9 20h6M12 16v4";
const WEBSITE_ICON = "M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18M3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18";
const messageOf = (e: unknown) => plain(toRemoteError(e).message);

export function RulesView({ rules, place, show }: {
  rules: Rules; place: RulesPlace;
  /** The rule to point out, and a number that changes each time. */
  show?: { id: number; turn: number } | null;
}) {
  const { data, problem, outdated, reload } = rules;
  const { api, computer, canChange, os } = place;
  const [open, setOpen] = useState<{ kind: "edit"; rule: RuleRow | null } | { kind: "delete"; rule: RuleRow } | null>(null);
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState(0);
  const style: Style = { binary: getUseBinaryUnits() };

  const loaded = data !== null;
  useEffect(() => {
    if (!show || !loaded) return;
    document.getElementById(`rule-${show.id}`)?.scrollIntoView({ block: "center" });
  }, [show, loaded]);

  if (outdated) {
    const help = computer === null ? OUTDATED : outdatedHelp(computer, os);
    return <div className="ar"><div className="ar-empty"><strong>{help.title}</strong><p>{help.text}</p></div></div>;
  }
  if (!data) {
    return <div className="ar">{problem
      ? <div className="ar-empty" role="alert"><strong>Could not load limits and schedules</strong><p>{problem}</p>
        <button type="button" className="rm-btn" onClick={reload}>Try again</button></div>
      : <p className="ar-empty" role="status">Loading limits and schedules…</p>}</div>;
  }

  const toggle = async (rule: RuleRow) => {
    setBusy(rule.id);
    setFailed("");
    try {
      await api.save({ ...toSave(rule), enabled: !rule.enabled });
    } catch (e) {
      setFailed(messageOf(e));
    }
    reload();
    setBusy(0);
  };
  const full = data.rules.length + data.hidden >= MAX_RULES;
  const now = Date.now() / 1000;

  return (
    <div className="ar">
      {problem && <p className="ar-note" data-bad role="status">Could not refresh. {problem}</p>}
      {data.error && <p className="ar-note" data-bad role="alert">{data.error}</p>}
      <ComputerCard limit={data.limit} rules={data.rules} place={place} style={style} onChanged={reload} />
      <section className="ar-rules" aria-label="Automatic rules">
        <header className="ar-head">
          <div>
            <h2>Automatic rules</h2>
            <p>Block or slow apps on a schedule, or after they used an amount of data. Block websites on a schedule.
              {computer !== null && <> Times are those of {computer}.</>}</p>
          </div>
          {canChange && <button type="button" className="rm-btn rm-primary" disabled={full}
            title={full ? `There can be at most ${MAX_RULES} rules.` : undefined} onClick={() => setOpen({ kind: "edit", rule: null })}>Add rule</button>}
        </header>
        {failed && <p className="ar-note" data-bad role="alert">{failed}</p>}
        {data.rules.length > 0 ? (
          <ul className="ar-list">
            {data.rules.map(rule => (
              <Row key={rule.id} rule={rule} place={place} style={style} now={now} busy={busy === rule.id} shown={show?.id === rule.id ? show.turn : 0}
                onToggle={() => void toggle(rule)} onEdit={() => setOpen({ kind: "edit", rule })} onDelete={() => setOpen({ kind: "delete", rule })} />
            ))}
          </ul>
        ) : (
          <div className="ar-empty ar-none">
            <strong>No automatic rules</strong>
            <p>{canChange ? "For example: block a game from 22:00 to 07:00, or slow a backup app after 5 GB a month." : "Nothing is blocked or slowed automatically."}</p>
          </div>
        )}
        {data.hidden > 0 && <p className="ar-note">{data.hidden === 1 ? "One rule was" : `${data.hidden} rules were`} made with a newer Nettle and can’t be shown here.</p>}
      </section>
      {open?.kind === "edit" && <RuleDialog rule={open.rule} place={place} onClose={() => setOpen(null)} onDone={() => { setOpen(null); setFailed(""); reload(); }} />}
      {open?.kind === "delete" && (
        <Confirm title="Delete this rule?" action="Delete" onClose={() => setOpen(null)}
          onConfirm={() => api.remove(open.rule.id)} onDone={() => { setOpen(null); setFailed(""); reload(); }}>
          {ruleTitle(open.rule, style)}{open.rule.active ? ". It is active now and ends at once." : "."}
        </Confirm>
      )}
    </div>
  );
}

function Row({ rule, place, style, now, busy, shown, onToggle, onEdit, onDelete }: {
  rule: RuleRow; place: RulesPlace; style: Style; now: number; busy: boolean; shown: number;
  onToggle: () => void; onEdit: () => void; onDelete: () => void;
}) {
  const status = ruleStatus(rule, now, style);
  const title = ruleTitle(rule, style);
  const { target } = rule;
  return (
    <li id={`rule-${rule.id}`} className="ar-row" data-off={!rule.enabled || undefined} data-shown={shown || undefined}>
      <span className="ar-marks" aria-hidden="true">
        {target.kind !== "apps" ? <i className="rm-os"><Icon path={target.kind === "websites" ? WEBSITE_ICON : COMPUTER_ICON} /></i>
          : target.apps.slice(0, 2).map((path, i) => <span key={path}>{place.icon(rule.app_names[i], path)}</span>)}
      </span>
      <div className="ar-text" title={target.kind === "apps" ? target.apps.map(plain).join("\n") : target.kind === "websites" ? target.sites.join("\n") : undefined}>
        <strong>{title}</strong>
        {rule.name && <small>{sentence(rule, rule.app_names, style)}</small>}
        {rule.error && <small className="rm-error">{rule.error}</small>}
      </div>
      <div className="ar-state">
        <span data-tone={status.tone}>{status.text}</span>
        {status.share !== null && <span className="ar-bar" data-full={rule.active || undefined}><i style={{ width: `${status.share * 100}%` }} /></span>}
      </div>
      {place.canChange && (
        <div className="ar-actions">
          <Toggle label={`Use the rule: ${title}`} on={rule.enabled} busy={busy} onChange={onToggle} />
          <button type="button" className="rm-btn" aria-label={`Edit ${title}`} onClick={onEdit}>Edit</button>
          <button type="button" className="rm-btn rm-red" aria-label={`Delete ${title}`} onClick={onDelete}>Delete</button>
        </div>
      )}
    </li>
  );
}

export function Toggle({ label, on, busy = false, onChange }: { label: string; on: boolean; busy?: boolean; onChange: () => void }) {
  return <label className="rm-switch"><input type="checkbox" role="switch" aria-label={label} checked={on} disabled={busy} onChange={onChange} /></label>;
}

/** The speeds of a limit that was turned off, so that it can be turned on again. */
const memory = {
  key: (computer: string | null) => `nettle:computer-limit${computer === null ? "" : `:${computer}`}`,
  load(computer: string | null): { down: number | null; up: number | null } {
    try {
      const { down, up } = JSON.parse(localStorage.getItem(memory.key(computer)) ?? "{}");
      const speed = (v: unknown) => (typeof v === "number" && v > 0 ? v : null);
      return { down: speed(down), up: speed(up) };
    } catch {
      return { down: null, up: null };
    }
  },
  save(computer: string | null, speeds: { down: number | null; up: number | null }) {
    try { localStorage.setItem(memory.key(computer), JSON.stringify(speeds)); } catch { /* Storage unavailable */ }
  },
};

function ComputerCard({ limit, rules, place, style, onChanged }: {
  limit: ComputerLimit; rules: RuleRow[]; place: RulesPlace; style: Style; onChanged: () => void;
}) {
  const { api, computer, canChange } = place;
  const isSet = limit.download_bps !== null || limit.upload_bps !== null;
  /** Turned on here, without a speed yet. */
  const [turnedOn, setTurnedOn] = useState(false);
  /** What was typed. Null shows the saved speeds, also when they change elsewhere. */
  const [form, setForm] = useState<SpeedFields | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const first = useRef<HTMLFormElement>(null);
  const on = isSet || turnedOn;
  const speeds = isSet ? { down: limit.download_bps, up: limit.upload_bps } : memory.load(computer);
  const shown = form ?? speedFields(speeds.down, speeds.up, style.binary);

  useEffect(() => { if (turnedOn) first.current?.querySelector("input")?.focus(); }, [turnedOn]);

  const send = async (down: number | null, up: number | null) => {
    setBusy(true);
    setError("");
    try {
      await api.setLimit(down, up);
      if (down !== null || up !== null) memory.save(computer, { down, up });
      setForm(null);
      setTurnedOn(false);
    } catch (e) {
      setError(messageOf(e));
    }
    onChanged();
    setBusy(false);
  };
  const save = () => {
    try {
      const { down, up } = readSpeeds(shown, speeds, style.binary);
      void send(down, up);
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const toggle = () => {
    setError("");
    if (isSet) {
      memory.save(computer, speeds);
      void send(null, null);
    } else if (turnedOn) {
      setTurnedOn(false);
      setForm(null);
    } else if (speeds.down !== null || speeds.up !== null) {
      void send(speeds.down, speeds.up);
    } else setTurnedOn(true);
  };

  return (
    <section className="ar-card" aria-label="Whole computer">
      <header className="ar-head">
        <div>
          <h2>Whole computer</h2>
          <p>Applies to internet traffic. Your local network is not slowed.</p>
        </div>
        {canChange ? <Toggle label="Limit the whole computer" on={on} busy={busy || (!limit.available && !isSet)} onChange={toggle} />
          : <span className="ar-fixed">{isSet ? `Limit: ${speedText(limit.download_bps, limit.upload_bps, style.binary)}` : "Off"}</span>}
      </header>
      {canChange && (
        <form ref={first} className="ar-speeds" onSubmit={e => { e.preventDefault(); save(); }}>
          <SpeedInputs id="ar-computer" value={shown} disabled={!on || busy} invalid={!!error} binary={style.binary} onChange={next => { setForm(next); setError(""); }} />
          <button className="rm-btn rm-primary" disabled={busy || !on || (!form && !turnedOn)}>{busy ? "Saving…" : "Save"}</button>
        </form>
      )}
      {error && <p role="alert" className="rm-error">{error}</p>}
      <p className="ar-now" role="status" data-on={(limit.available && (limit.active_download_bps ?? limit.active_upload_bps) !== null) || undefined}
        data-bad={!limit.available || undefined}>{computerText(limit, rules, style)}</p>
      {limit.error && <p className="rm-error">{limit.error}</p>}
    </section>
  );
}
