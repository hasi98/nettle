// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react";
import { request, usePolled } from "../api";
import { formatAgo, formatDateTime } from "../format";
import { Failure, Switch, useAction, useAnswer } from "../manage/parts";
import { openView } from "../nav";
import type { Alert, AlertKind, Alerts as AlertList } from "../types";
import { AppMark, Empty, Search, Segments } from "../ui";

const KINDS: { kind: AlertKind; label: string; text: string }[] = [
  { kind: "new-app", label: "New app", text: "A program uses the network for the first time." },
  { kind: "new-hosts", label: "New addresses", text: "A program contacts many addresses it did not use before." },
  { kind: "spike", label: "Unusual traffic", text: "A program moves much more data than it usually does." },
  { kind: "data-plan", label: "Data plan", text: "The data plan is nearly used up, or used up." },
  { kind: "new-device", label: "New device", text: "A scan finds a device that was not on the network before." },
];
const SEVERITY = { info: "Info", warning: "Warning", high: "High" } as const;
const PAGE = 100;
/** The service never returns more. */
const MOST = 500;

function Row({ alert, muted, busy, onMute }: { alert: Alert; muted: boolean; busy: string | null; onMute: (path: string) => void }) {
  const path = alert.exe_path;
  return <li className="mg-alert" data-unread={!alert.read || undefined}>
    <span className="mg-dot" title={alert.read ? undefined : "Unread"} />
    <div className="mg-alerttext">
      <div className="mg-alerttitle">
        <span className={`mg-badge ${{ info: "", warning: "mg-badge-warn", high: "mg-badge-bad" }[alert.severity]}`}>{SEVERITY[alert.severity] ?? alert.severity}</span>
        <strong>{!alert.read && <span className="mg-hidden">Unread: </span>}{alert.title}</strong>
      </div>
      <p>{alert.body}</p>
      <small>
        {KINDS.find((k) => k.kind === alert.kind)?.label ?? alert.kind}
        {alert.app && <> · <span title={path ?? undefined}>{alert.app}</span></>}
      </small>
    </div>
    <div className="mg-alertside">
      <time dateTime={new Date(alert.created_at * 1000).toISOString()} title={formatDateTime(alert.created_at)}>{formatAgo(alert.created_at)}</time>
      {path && <div className="mg-rowactions">
        <button type="button" className="mg-button" aria-label={`Show ${alert.app ?? path} in the firewall`} onClick={() => openView("firewall", { app: path })}>Firewall</button>
        {muted ? <span className="mg-quiet">Muted</span>
          : <button type="button" className="mg-button" disabled={busy !== null} aria-label={`Mute alerts about ${alert.app ?? path}`} onClick={() => onMute(path)}>
            {busy === `mute ${path}` ? "Muting..." : "Mute app"}</button>}
      </div>}
    </div>
  </li>;
}

export default function Alerts() {
  const [tab, setTab] = useState<"list" | "choose">("list");
  const [show, setShow] = useState<"all" | "unread">("all");
  const [kind, setKind] = useState<AlertKind | "">("");
  const [search, setSearch] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const polled = usePolled<AlertList>("alerts", { after: null, unread: show === "unread", limit }, 3000);
  const [fresh, setAnswer] = useAnswer(polled);
  // While another list is loading the old one stays, so nothing jumps.
  const [kept, setKept] = useState<AlertList | null>(null);
  if (fresh && fresh !== kept) setKept(fresh);
  const data = fresh ?? kept;
  const { busy, error, setError, run } = useAction();

  if (!data) return <div className="mg">{polled.error ? <Failure error={polled.error} /> : <p className="mg-none" role="status">Loading alerts...</p>}</div>;

  const readAll = () => run("read", async () => {
    // Not the ones that arrived after this list.
    await request("alerts_read", { up_to: Math.max(...data.alerts.map((alert) => alert.id)) });
    setAnswer({ ...data, unread: 0, alerts: data.alerts.map((alert) => ({ ...alert, read: true })) });
  });
  const mute = (path: string, muted: boolean) => run(`mute ${path}`, async () => {
    const app = await request<{ app: string; exe_path: string }>("alerts_mute", { app: path, muted });
    const others = data.muted.filter((m) => m.exe_path !== app.exe_path);
    setAnswer({ ...data, muted: muted ? [...others, { name: app.app, exe_path: app.exe_path }] : others });
  });
  const setOn = (name: AlertKind, on: boolean) => run(`kind ${name}`, async () => {
    await request("alerts_kind", { kind: name, on });
    setAnswer({ ...data, kinds: { ...data.kinds, [name]: on } });
  });

  const muted = new Set(data.muted.map((m) => m.exe_path));
  const wanted = search.trim().toLowerCase();
  const rows = data.alerts.filter((a) => (!kind || a.kind === kind) && (show === "all" || !a.read)
    && `${a.title} ${a.body} ${a.app ?? ""} ${a.exe_path ?? ""}`.toLowerCase().includes(wanted));
  const off = KINDS.filter((k) => !data.kinds[k.kind]).length;

  return <div className="mg">
    <div className="mg-tools">
      <Segments value={tab} onChange={setTab} label="Alerts"
        options={[{ value: "list", label: "Alerts" }, { value: "choose", label: off + data.muted.length ? `What to report (${off + data.muted.length} off)` : "What to report" }]} />
      <div className="mg-right">
        <span className="mg-quiet" role="status">{data.unread === 0 ? "No unread alerts" : `${data.unread} unread`}</span>
        <button type="button" className="mg-button" disabled={data.unread === 0 || data.alerts.length === 0 || busy !== null} onClick={() => void readAll()}>
          {busy === "read" ? "Marking..." : "Mark all as read"}</button>
      </div>
    </div>
    {tab === "list" && <div className="mg-tools mg-filters">
      <Segments value={show} onChange={setShow} label="Show" options={[{ value: "all", label: "All" }, { value: "unread", label: "Unread" }]} />
      <select className="mg-input" aria-label="Kind of alert" value={kind} onChange={(e) => setKind(e.target.value as AlertKind | "")}>
        <option value="">Every kind</option>
        {KINDS.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
      </select>
      <div className="mg-right"><Search value={search} onChange={setSearch} label="Search alerts" /></div>
    </div>}
    <Failure error={error} onClose={() => setError(null)} />
    <Failure error={polled.error} />
    <div className="mg-scroll">
      {tab === "list" ? <>
        {rows.length ? <ul className="mg-alerts">{rows.map((alert) =>
          <Row key={alert.id} alert={alert} muted={alert.exe_path !== null && muted.has(alert.exe_path)} busy={busy} onMute={(path) => void mute(path, true)} />)}</ul>
          : data.alerts.length || wanted || kind ? <Empty title="No alerts match">
            <button type="button" className="mg-link" onClick={() => { setSearch(""); setKind(""); setShow("all"); }}>Show all alerts</button></Empty>
            : <Empty title={show === "unread" ? "No unread alerts" : "No alerts yet"}>
              {show === "unread" ? "You have seen everything." : "Nettle tells you here when something unusual happens on your network."}</Empty>}
        {data.alerts.length >= limit && limit < MOST && <div className="mg-more">
          <button type="button" className="mg-button" onClick={() => setLimit(limit + PAGE)}>Show older alerts</button></div>}
      </> : <div className="mg-choose">
        <section><h2>Kinds of alerts</h2>
          {KINDS.map((k) => <Switch key={k.kind} on={data.kinds[k.kind]} disabled={busy !== null} onChange={(on) => void setOn(k.kind, on)}>
            <strong>{k.label}</strong><small>{k.text}</small></Switch>)}
        </section>
        <section><h2>Muted apps</h2>
          {data.muted.length === 0 && <p className="mg-hint">No app is muted. Choose Mute app next to an alert to get no more alerts about that app.</p>}
          {data.muted.map((app) => <div key={app.exe_path} className="mg-mutedapp">
            <div className="mg-app"><AppMark name={app.name} /><div><strong>{app.name}</strong><small title={app.exe_path}>{app.exe_path}</small></div></div>
            <button type="button" className="mg-button" aria-label={`Unmute ${app.name}`} disabled={busy !== null} onClick={() => void mute(app.exe_path, false)}>
              {busy === `mute ${app.exe_path}` ? "Unmuting..." : "Unmute"}</button>
          </div>)}
        </section>
      </div>}
    </div>
  </div>;
}
