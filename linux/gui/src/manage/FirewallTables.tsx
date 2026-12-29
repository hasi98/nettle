// SPDX-License-Identifier: GPL-3.0-or-later
import { Fragment, useState, type ReactNode } from "react";
import { usePolled } from "../api";
import { formatBytes, formatDateTime, formatRate } from "../format";
import { nameHints } from "../names";
import type { Limit, LogEntry, Rule } from "../types";
import { AppMark, LabelLine, Notice } from "../ui";
import { describeChange, groupApps, isUnidentified, timeLeft, type Direction, type FirewallApp } from "./logic";
import { Failure, SortHeader, useSteadyOrder, type Sort } from "./parts";

export type Target = { name: string; exe_path: string };
export interface Actions {
  busy: string | null;
  onBlock: (app: Target, way: Direction) => void;
  /** Lets one direction through again. */
  onAllow: (app: Target, way: Direction) => void;
  /** Edits the blocks of an app. */
  onChange: (app: Target) => void;
  onLimit: (app: Target) => void;
  onUnlimit: (app: Target) => void;
  /** Shows an automatic rule. */
  onRule: (id: number) => void;
  /** Shows the questions and answers about new programs. */
  onAsk: () => void;
}

export function AppCell({ name, path, hint, children }: { name: string; path: string | null; hint?: string; children?: ReactNode }) {
  return <div className="mg-app"><AppMark name={name} exePath={path ?? undefined} size={18} />
    <div title={path ?? name}><LabelLine text={name} second={hint} />{children}</div>
  </div>;
}

export function limitText(limit: Limit): string {
  return [limit.download_bps && `↓ ${formatRate(limit.download_bps)}`, limit.upload_bps && `↑ ${formatRate(limit.upload_bps)}`].filter(Boolean).join(" · ");
}

export type AppSort = Sort<"name" | "down" | "up" | "today">;

export function sortApps(apps: FirewallApp[], sort: AppSort): FirewallApp[] {
  const value = (app: FirewallApp) => sort.by === "down" ? app.down_bps : sort.by === "up" ? app.up_bps : app.today;
  const turn = sort.down ? -1 : 1;
  return [...apps].sort((a, b) =>
    (sort.by === "name" ? 0 : turn * (value(a) - value(b)))
    || (sort.by === "name" ? turn : 1) * a.name.localeCompare(b.name) || a.exe_path.localeCompare(b.exe_path));
}

function Pill({ app, way, actions }: { app: FirewallApp; way: Direction; actions: Actions }) {
  const side = way === "in" ? "inbound" : "outbound";
  if (isUnidentified(app.exe_path)) return <span className="mg-pill" title="Nettle does not know the program file, so it cannot be blocked.">Unknown</span>;
  const blocked = app.blocked.includes(way);
  const { mark, ask } = app;
  if (!blocked && ask && way === "out") return <button type="button" className="mg-pill" data-blocked="true" title={`${ask.text}. Click to see it.`}
    aria-label={`${app.name} ${side}: ${ask.text}. Show in Protection`} onClick={(e) => { e.stopPropagation(); actions.onAsk(); }}>Blocked</button>;
  if (!blocked && mark?.blocked) return <button type="button" className="mg-pill" data-blocked="true" title={`${mark.text}. Click to see the rule.`}
    aria-label={`${app.name} ${side}: ${mark.text}. Show the rule`} onClick={(e) => { e.stopPropagation(); actions.onRule(mark.rule); }}>Blocked</button>;
  return <button type="button" className="mg-pill" data-blocked={blocked} disabled={blocked && actions.busy !== null}
    title={blocked ? `Blocked ${side}. Click to allow` : `Allowed ${side}. Click to block`} aria-label={`${app.name} ${side}: ${blocked ? "blocked. Allow" : "allowed. Block"}`}
    onClick={(e) => { e.stopPropagation(); if (blocked) actions.onAllow(app, way); else actions.onBlock(app, way); }}>
    {blocked ? "Blocked" : "Allowed"}<span aria-hidden="true">{blocked ? "✕" : "✓"}</span>
  </button>;
}

const COLUMNS = 6;

export function AppsTable({ apps, sort, onSort, orderKey, actions, selected, onOpen }: {
  apps: FirewallApp[]; sort: AppSort; onSort: (sort: AppSort) => void; orderKey: string; actions: Actions;
  selected: string | null; onOpen: (app: Target) => void;
}) {
  const { rows, hold } = useSteadyOrder(apps, (app) => app.exe_path, orderKey);
  const [closed, setClosed] = useState<ReadonlySet<string>>(new Set());
  const hints = nameHints(apps);
  const toggle = (id: string) => setClosed((old) => { const next = new Set(old); if (!next.delete(id)) next.add(id); return next; });
  const row = (app: FirewallApp) => <tr key={app.exe_path} data-open data-selected={selected === app.exe_path || undefined} onClick={() => onOpen(app)}>
    <td><div className="mg-appline">
      <div className="mg-names">
        <button type="button" className="mg-open" aria-label={`Details of ${app.name}`}><AppCell name={app.name} path={app.exe_path} hint={hints.get(app.exe_path)}>
          {app.limit && <small>{limitText(app.limit)}</small>}</AppCell></button>
        {app.ask ? <button type="button" className="ar-mark" data-blocked title="Show in Protection"
          onClick={(e) => { e.stopPropagation(); actions.onAsk(); }}>{app.ask.text}</button> : app.mark && <button type="button" className="ar-mark" data-blocked={app.mark.blocked || undefined} title="Show the rule"
          onClick={(e) => { e.stopPropagation(); actions.onRule(app.mark!.rule); }}>{app.mark.text}</button>}
      </div>
      {!isUnidentified(app.exe_path) && <button type="button" className="mg-button mg-small" title="Limit the speed of this app" aria-label={`${app.limit ? "Edit" : "Set"} limit of ${app.name}`}
        onClick={(e) => { e.stopPropagation(); actions.onLimit(app); }}>{app.limit ? "Edit limit" : "Set limit"}</button>}
    </div></td>
    <td><Pill app={app} way="in" actions={actions} /></td>
    <td><Pill app={app} way="out" actions={actions} /></td>
    <td>{formatRate(app.down_bps)}</td>
    <td>{formatRate(app.up_bps)}</td>
    <td className="mg-num">{formatBytes(app.today)}</td>
  </tr>;
  return <table className="mg-table mg-apps">
    <thead><tr>
      <SortHeader by="name" sort={sort} onSort={onSort}>Apps</SortHeader>
      <th>Inbound</th>
      <th>Outbound</th>
      <SortHeader by="down" sort={sort} onSort={onSort} first="down">Download</SortHeader>
      <SortHeader by="up" sort={sort} onSort={onSort} first="down">Upload</SortHeader>
      <SortHeader by="today" sort={sort} onSort={onSort} first="down" numeric>Today</SortHeader>
    </tr></thead>
    <tbody {...hold}>{groupApps(rows).map(({ id, title, apps: group }) => <Fragment key={id}>
      <tr className="mg-group" data-kind={id}><td colSpan={COLUMNS}>
        {id === "managed" ? <span>{title} ({group.length})</span>
          : <button type="button" aria-expanded={!closed.has(id)} onClick={() => toggle(id)}><span aria-hidden="true">{closed.has(id) ? "▸" : "▾"}</span> {title} ({group.length})</button>}
      </td></tr>
      {!closed.has(id) && group.map(row)}
    </Fragment>)}</tbody>
  </table>;
}

function Expires({ at }: { at: number | null }) {
  if (at === null) return <>Forever</>;
  return <span title={timeLeft(at, Date.now() / 1000)}>{formatDateTime(at)}</span>;
}

export function RulesView({ rules, limits, limitError, actions }: { rules: Rule[]; limits: Limit[]; limitError: string | null; actions: Actions }) {
  const hints = nameHints([...rules.map((r) => ({ name: r.app_name, exe_path: r.exe_path })), ...limits.map((l) => ({ name: l.app, exe_path: l.exe_path }))]);
  return <>
    <table className="mg-table mg-rules">
      <thead><tr><th>Application</th><th>Dir</th><th>Action</th><th>Expires</th><th className="mg-num">Remove</th></tr></thead>
      <tbody>
        {rules.length === 0 && <tr><td colSpan={5} className="mg-blank">No firewall rules configured. Click Allowed in the Apps view to block an app.</td></tr>}
        {rules.map((rule) => {
          const app = { name: rule.app_name, exe_path: rule.exe_path };
          const side = rule.direction === "in" ? "inbound" : "outbound";
          return <tr key={`${rule.exe_path} ${rule.direction}`}>
            <td><AppCell name={rule.app_name} path={rule.exe_path} hint={hints.get(rule.exe_path)} /></td>
            <td>{rule.direction.toUpperCase()}</td>
            <td><span className="mg-pill" data-blocked={rule.action === "block"}>{rule.enabled ? rule.action : `${rule.action}, off`}</span></td>
            <td className="mg-quiet"><Expires at={rule.expires_at} /></td>
            <td><div className="mg-rowactions">
              <button type="button" className="mg-button mg-small" aria-label={`Change the ${side} rule of ${app.name}`} onClick={() => actions.onChange(app)}>Change</button>
              <button type="button" className="mg-button mg-small" aria-label={`Delete the ${side} rule of ${app.name}`} disabled={actions.busy !== null}
                onClick={() => actions.onAllow(app, rule.direction)}>Delete</button>
            </div></td>
          </tr>;
        })}
      </tbody>
    </table>
    <h2 className="mg-heading">Speed limits ({limits.length})</h2>
    {limitError && <Notice kind="warning"><span className="mg-message">Limits may not work: {limitError}</span></Notice>}
    {limits.length === 0 ? <p className="mg-none">No app is limited. Click Set limit in the Apps view to slow an app down.</p>
      : <table className="mg-table mg-rules mg-limits">
        <thead><tr><th>Application</th><th>Download</th><th>Upload</th><th className="mg-num">Remove</th></tr></thead>
        <tbody>{limits.map((limit) => {
          const app = { name: limit.app, exe_path: limit.exe_path };
          return <tr key={limit.exe_path}>
            <td><AppCell name={limit.app} path={limit.exe_path} hint={hints.get(limit.exe_path)} /></td>
            <td>{limit.download_bps ? formatRate(limit.download_bps) : <span className="mg-quiet">Unlimited</span>}</td>
            <td>{limit.upload_bps ? formatRate(limit.upload_bps) : <span className="mg-quiet">Unlimited</span>}</td>
            <td><div className="mg-rowactions">
              <button type="button" className="mg-button mg-small" aria-label={`Edit the limit of ${limit.app}`} onClick={() => actions.onLimit(app)}>Edit</button>
              <button type="button" className="mg-button mg-small" aria-label={`Delete the limit of ${limit.app}`} disabled={actions.busy !== null} onClick={() => actions.onUnlimit(app)}>Delete</button>
            </div></td>
          </tr>;
        })}</tbody>
      </table>}
    <ChangeLog />
  </>;
}

const LOG_STEP = 50;

function ChangeLog() {
  const { data, error } = usePolled<{ log: LogEntry[] }>("log", { limit: 500 }, 5000);
  const [most, setMost] = useState(LOG_STEP);
  return <>
    <h2 className="mg-heading">Firewall Change Log{data && ` (${data.log.length})`}</h2>
    <Failure error={error} />
    {data?.log.length === 0 && <p className="mg-none">No firewall changes recorded yet.</p>}
    <ul className="mg-log">{data?.log.slice(0, most).map((entry, index) => {
      const change = describeChange(entry, formatDateTime);
      return <li key={`${entry.ts} ${index}`}>
        <span title={change.path ?? undefined}><b>{change.app ?? "Nettle"}</b> {change.text}</span>
        <small>{entry.actor === "service" ? "Automatic" : "A user"} · {formatDateTime(entry.ts)}</small>
      </li>;
    })}</ul>
    {data && data.log.length > most && <div className="mg-more"><button type="button" className="mg-button" onClick={() => setMost(most + LOG_STEP * 3)}>Show older changes</button></div>}
  </>;
}
