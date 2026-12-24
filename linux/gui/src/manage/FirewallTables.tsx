// SPDX-License-Identifier: GPL-3.0-or-later
import { usePolled } from "../api";
import { formatBytes, formatDate, formatRate, formatTime } from "../format";
import type { Limit, LogEntry, Rule } from "../types";
import { AppMark, Empty, Notice } from "../ui";
import { describeChange, directionText, groupBlocks, timeLeft, type Block, type Direction, type FirewallApp } from "./logic";
import { Failure, SortHeader, useSteadyOrder, type Sort } from "./parts";

export type Target = { name: string; exe_path: string };
export interface Actions {
  busy: string | null;
  onBlock: (app: Target) => void;
  onLimit: (app: Target) => void;
  onUnblock: (app: Target) => void;
  onUnlimit: (app: Target) => void;
}

export function AppCell({ name, path }: { name: string; path: string | null }) {
  return <div className="mg-app"><AppMark name={name} />
    <div><strong title={name}>{name}</strong>{path && <small title={path}>{path}</small>}</div>
  </div>;
}

export function limitText(limit: Limit): string {
  return [limit.download_bps && `↓ ${formatRate(limit.download_bps)}`, limit.upload_bps && `↑ ${formatRate(limit.upload_bps)}`].filter(Boolean).join("  ");
}

export type AppSort = Sort<"name" | "down" | "up" | "today">;

export function sortApps(apps: FirewallApp[], sort: AppSort): FirewallApp[] {
  const value = (app: FirewallApp) => sort.by === "down" ? app.down_bps : sort.by === "up" ? app.up_bps : app.today;
  const turn = sort.down ? -1 : 1;
  return [...apps].sort((a, b) =>
    (sort.by === "name" ? 0 : turn * (value(a) - value(b)))
    || (sort.by === "name" ? turn : 1) * a.name.localeCompare(b.name) || a.exe_path.localeCompare(b.exe_path));
}

export function AppsTable({ apps, sort, onSort, orderKey, actions }: {
  apps: FirewallApp[]; sort: AppSort; onSort: (sort: AppSort) => void; orderKey: string; actions: Actions;
}) {
  const { rows, hold } = useSteadyOrder(apps, (app) => app.exe_path, orderKey);
  return <table className="mg-table mg-apps">
    <thead><tr>
      <SortHeader by="name" sort={sort} onSort={onSort}>App</SortHeader>
      <th>State</th>
      <SortHeader by="down" sort={sort} onSort={onSort} numeric>Download</SortHeader>
      <SortHeader by="up" sort={sort} onSort={onSort} numeric>Upload</SortHeader>
      <SortHeader by="today" sort={sort} onSort={onSort} numeric>Today</SortHeader>
      <th><span className="mg-hidden">Actions</span></th>
    </tr></thead>
    <tbody {...hold}>{rows.map((app) => <tr key={app.exe_path}>
      <td><AppCell name={app.name} path={app.exe_path} /></td>
      <td><div className="mg-states">
        <span className={app.blocked.length ? "mg-badge mg-badge-bad" : "mg-quiet"}>{directionText(app.blocked)}</span>
        {app.limit && <span className="mg-badge mg-badge-warn" title={limitText(app.limit)}>Limited</span>}
      </div></td>
      <td className={app.down_bps ? "mg-num" : "mg-num mg-quiet"}>{formatRate(app.down_bps)}</td>
      <td className={app.up_bps ? "mg-num" : "mg-num mg-quiet"}>{formatRate(app.up_bps)}</td>
      <td className="mg-num">{formatBytes(app.today)}</td>
      <td><div className="mg-rowactions">
        {app.blocked.length
          ? <button type="button" className="mg-button" aria-label={`Unblock ${app.name}`} disabled={actions.busy !== null} onClick={() => actions.onUnblock(app)}>
            {actions.busy === `unblock ${app.exe_path}` ? "Unblocking..." : "Unblock"}</button>
          : <button type="button" className="mg-button" aria-label={`Block ${app.name}`} onClick={() => actions.onBlock(app)}>Block</button>}
        <button type="button" className="mg-button" aria-label={`Limit ${app.name}`} onClick={() => actions.onLimit(app)}>Limit</button>
      </div></td>
    </tr>)}</tbody>
  </table>;
}

function BlockTime({ block, now }: { block: Block; now: number }) {
  const { incoming, outgoing } = block;
  if (incoming !== undefined && outgoing !== undefined && incoming !== outgoing) {
    return <>Incoming: {timeLeft(incoming, now)}<br />Outgoing: {timeLeft(outgoing, now)}</>;
  }
  const end = (incoming !== undefined ? incoming : outgoing) ?? null;
  return <span title={end === null ? undefined : `Ends ${formatDate(end)} ${formatTime(end)}`}>{timeLeft(end, now)}</span>;
}

export function RulesView({ rules, limits, limitError, actions }: { rules: Rule[]; limits: Limit[]; limitError: string | null; actions: Actions }) {
  const now = Date.now() / 1000;
  const blocks = groupBlocks(rules);
  return <>
    <h2 className="mg-heading">Blocked apps <span>{blocks.length}</span></h2>
    {blocks.length === 0 ? <p className="mg-none">Nothing is blocked. Choose Block next to an app to stop its traffic.</p>
      : <table className="mg-table mg-rules">
        <thead><tr><th>App</th><th>What</th><th>Time left</th><th><span className="mg-hidden">Actions</span></th></tr></thead>
        <tbody>{blocks.map((block) => {
          const directions = [block.incoming !== undefined && "in", block.outgoing !== undefined && "out"].filter(Boolean) as Direction[];
          return <tr key={block.exe_path}>
            <td><AppCell name={block.name} path={block.exe_path} /></td>
            <td>{directions.length === 2 ? "Incoming and outgoing" : directions[0] === "in" ? "Incoming" : "Outgoing"}</td>
            <td><BlockTime block={block} now={now} /></td>
            <td><div className="mg-rowactions">
              <button type="button" className="mg-button" aria-label={`Change the block of ${block.name}`} onClick={() => actions.onBlock(block)}>Change</button>
              <button type="button" className="mg-button" aria-label={`Unblock ${block.name}`} disabled={actions.busy !== null} onClick={() => actions.onUnblock(block)}>
                {actions.busy === `unblock ${block.exe_path}` ? "Unblocking..." : "Unblock"}</button>
            </div></td>
          </tr>;
        })}</tbody>
      </table>}
    <h2 className="mg-heading">Speed limits <span>{limits.length}</span></h2>
    {limitError && <Notice kind="warning"><span className="mg-message">Limits may not work: {limitError}</span></Notice>}
    {limits.length === 0 ? <p className="mg-none">No app is limited. Choose Limit next to an app to slow it down.</p>
      : <table className="mg-table mg-rules">
        <thead><tr><th>App</th><th>Download</th><th>Upload</th><th><span className="mg-hidden">Actions</span></th></tr></thead>
        <tbody>{limits.map((limit) => {
          const app = { name: limit.app, exe_path: limit.exe_path };
          return <tr key={limit.exe_path}>
            <td><AppCell name={limit.app} path={limit.exe_path} /></td>
            <td>{limit.download_bps ? formatRate(limit.download_bps) : <span className="mg-quiet">No limit</span>}</td>
            <td>{limit.upload_bps ? formatRate(limit.upload_bps) : <span className="mg-quiet">No limit</span>}</td>
            <td><div className="mg-rowactions">
              <button type="button" className="mg-button" aria-label={`Change the limit of ${limit.app}`} onClick={() => actions.onLimit(app)}>Change</button>
              <button type="button" className="mg-button" aria-label={`Remove the limit of ${limit.app}`} disabled={actions.busy !== null} onClick={() => actions.onUnlimit(app)}>
                {actions.busy === `unlimit ${limit.exe_path}` ? "Removing..." : "Remove"}</button>
            </div></td>
          </tr>;
        })}</tbody>
      </table>}
  </>;
}

export function HistoryView({ search }: { search: string }) {
  const { data, error } = usePolled<{ log: LogEntry[] }>("log", { limit: 500 }, 5000);
  if (!data) return error ? <Failure error={error} /> : <p className="mg-none" role="status">Loading the history...</p>;
  const wanted = search.trim().toLowerCase();
  const rows = data.log.map((entry) => ({ entry, change: describeChange(entry, (s) => `${formatDate(s)} ${formatTime(s)}`) }))
    .filter(({ change }) => `${change.app ?? ""} ${change.path ?? ""} ${change.text}`.toLowerCase().includes(wanted));
  return <>
    <Failure error={error} />
    {rows.length === 0 ? <Empty title={data.log.length ? "No changes match" : "No changes yet"}>
      {data.log.length ? "Try another search." : "Changes to blocks and speed limits are listed here."}</Empty>
      : <table className="mg-table mg-history">
        <thead><tr><th>Time</th><th>App</th><th>Change</th><th>By</th></tr></thead>
        <tbody>{rows.map(({ entry, change }, index) => <tr key={`${entry.ts} ${index}`}>
          <td className="mg-quiet">{formatDate(entry.ts)} {formatTime(entry.ts)}</td>
          <td>{change.app ? <AppCell name={change.app} path={change.path} /> : "All apps"}</td>
          <td>{change.text}</td>
          <td className="mg-quiet">{entry.actor === "service" ? "Automatic" : "A user"}</td>
        </tr>)}</tbody>
      </table>}
  </>;
}
