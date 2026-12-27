// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import { request, usePolled } from "../api";
import { formatDateTime } from "../format";
import { ALERT_KINDS, alertLabel, groupByDay, isAllowance } from "../manage/alertKinds";
import { BlockDialog } from "../manage/BlockDialog";
import type { Direction } from "../manage/logic";
import { Failure, useAction, useAnswer } from "../manage/parts";
import { openedWith, openView } from "../nav";
import { AppPanel } from "../traffic/AppPanel";
import { SpikeChart } from "../traffic/SpikeChart";
import type { Alert, AlertKind, Alerts as AlertList, Rule } from "../types";
import { AppMark, Empty, Notice, Search, Segments } from "../ui";

type Show = "all" | "unread" | AlertKind;
type App = { name: string; exe_path: string };
const PAGE = 100;
/** The service never returns more. */
const MOST = 500;
const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

function Details({ alert, muted, busy, blocked, onMute, onInspect, onBlock }: {
  alert: Alert; muted: boolean; busy: boolean; blocked: Direction[];
  onMute: (app: App) => void; onInspect: (app: App) => void; onBlock: (app: App, way?: Direction) => void;
}) {
  const app = alert.exe_path ? { name: alert.app ?? alert.exe_path, exe_path: alert.exe_path } : null;
  return <div className="al-details">
    <p>{alert.body}</p>
    {app && <code>{app.exe_path}</code>}
    {alert.kind === "spike" && <SpikeChart path={alert.exe_path} at={alert.created_at} />}
    <div className="al-actions">
      {app && <>
        {muted ? <button type="button" className="mg-button mg-small" onClick={() => openView("settings", { section: "alerts" })}>Muted. Change in Settings</button>
          : <button type="button" className="mg-button mg-small" disabled={busy} onClick={() => onMute(app)}>Mute app alerts</button>}
        <button type="button" className="mg-button mg-small mg-primary" onClick={() => onInspect(app)}>Inspect app</button>
        {blocked.length > 0 ? <span className="mg-pill" data-blocked="true">Blocked ({blocked.join("/")})</span>
          : alert.kind === "new-app" && app.exe_path.startsWith("/") && <>
            <button type="button" className="mg-button mg-small mg-danger" onClick={() => onBlock(app, "out")}>Block outbound</button>
            <button type="button" className="mg-button mg-small mg-dangertext" onClick={() => onBlock(app)}>Block both</button>
          </>}
      </>}
      {isAllowance(alert) ? <button type="button" className="mg-button mg-small" onClick={() => openView("firewall", { tab: "limits" })}>Open limits &amp; schedules</button>
        : alert.kind === "data-plan" && <button type="button" className="mg-button mg-small" onClick={() => openView("settings", { section: "plan" })}>Open data plan</button>}
      {alert.kind === "new-device" && <button type="button" className="mg-button mg-small" onClick={() => openView("devices")}>Open devices</button>}
      <time dateTime={new Date(alert.created_at * 1000).toISOString()}>{formatDateTime(alert.created_at)}</time>
    </div>
  </div>;
}

export default function Alerts() {
  const [wantedAlert] = useState(() => openedWith("alerts").alert ?? null);
  const [show, setShow] = useState<Show>("all");
  const [search, setSearch] = useState("");
  const [limit, setLimit] = useState(wantedAlert ? MOST : PAGE);
  const [opened, setOpened] = useState<number | null>(wantedAlert);
  const [inspected, setInspected] = useState<App | null>(null);
  const [blocking, setBlocking] = useState<{ app: App; way?: Direction } | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const polled = usePolled<AlertList>("alerts", { after: null, unread: show === "unread", limit }, 3000);
  const rules = usePolled<{ rules: Rule[] }>(opened === null ? null : "rules", {}, 5000);
  const [fresh, setAnswer] = useAnswer(polled);
  // While another list is loading the old one stays, so nothing jumps.
  const [kept, setKept] = useState<AlertList | null>(null);
  if (fresh && fresh !== kept) setKept(fresh);
  const data = fresh ?? kept;
  const { busy, error, setError, run } = useAction();

  const target = useRef<HTMLLIElement>(null);
  const loaded = data !== null;
  useEffect(() => { if (loaded) target.current?.scrollIntoView({ block: "center" }); }, [loaded]);
  useEffect(() => {
    if (!message) return;
    const timer = setTimeout(() => setMessage(null), 6000);
    return () => clearTimeout(timer);
  }, [message]);

  if (!data) return <div className="mg">{polled.error ? <Failure error={polled.error} /> : <p className="mg-none" role="status">Loading alerts...</p>}</div>;

  const markRead = (upTo: number) => run("read", async () => {
    await request("alerts_read", { up_to: upTo });
    const alerts = data.alerts.map((alert) => ({ ...alert, read: alert.read || alert.id <= upTo }));
    setAnswer({ ...data, unread: Math.max(0, data.unread - data.alerts.filter((a) => !a.read && a.id <= upTo).length), alerts });
  });
  const toggle = (alert: Alert) => {
    setOpened(opened === alert.id ? null : alert.id);
    // The service can only mark everything up to an alert, so older unread ones must not be lost this way.
    const unread = data.alerts.filter((a) => !a.read);
    if (!alert.read && show !== "unread" && unread.length === data.unread && unread.every((a) => a.id >= alert.id)) void markRead(alert.id);
  };
  const mute = (app: App) => run("mute", async () => {
    const answer = await request<{ app: string; exe_path: string }>("alerts_mute", { app: app.exe_path, muted: true });
    setAnswer({ ...data, muted: [...data.muted.filter((m) => m.exe_path !== answer.exe_path), { name: answer.app, exe_path: answer.exe_path }] });
    setMessage(`No more alerts about ${answer.app}.`);
  });

  const muted = new Set(data.muted.map((m) => m.exe_path));
  const wanted = search.trim().toLowerCase();
  const rows = data.alerts.filter((a) => (show === "all" || (show === "unread" ? !a.read || a.id === opened : a.kind === show))
    && `${a.title} ${a.body} ${a.app ?? ""} ${a.exe_path ?? ""}`.toLowerCase().includes(wanted));
  const blockedOf = (path: string | null) => rules.data?.rules.filter((r) => r.exe_path === path && r.enabled && r.action === "block").map((r) => r.direction) ?? [];

  return <div className="mg">
    <div className="mg-tools">
      <div className="al-chips"><Segments<Show> value={show} onChange={setShow} label="Show"
        options={[{ value: "all", label: "All" }, { value: "unread", label: "Unread" }, ...ALERT_KINDS.map((k) => ({ value: k.kind, label: k.chip }))]} /></div>
      <div className="mg-right">
        <button type="button" className="mg-button" disabled={data.unread === 0 || data.alerts.length === 0 || busy !== null}
          onClick={() => void markRead(Math.max(...data.alerts.map((alert) => alert.id)))}>{busy === "read" ? "Marking..." : "Mark all as read"}</button>
        <Search value={search} onChange={setSearch} label="Search alerts" placeholder="Search..." />
      </div>
    </div>
    <div className="mg-toast" role="status">{message && <Notice kind="info">{message}</Notice>}</div>
    <Failure error={error} onClose={() => setError(null)} />
    <Failure error={polled.error} />
    <div className="nt-split mg-split">
      <div className="mg-scroll al-list">
        {groupByDay(rows).map((group) => <section key={group.label}>
          <h2>{group.label}</h2>
          <ul>{group.items.map((alert) => {
            const kind = ALERT_KINDS.find((k) => k.kind === alert.kind);
            const open = opened === alert.id;
            return <li key={alert.id} ref={alert.id === wantedAlert ? target : undefined}>
              <button type="button" className="al-row" aria-expanded={open} data-unread={!alert.read || undefined} onClick={() => toggle(alert)}>
                <i className="al-dot" />
                <span className="al-badge" data-kind={alert.kind} data-severity={alert.severity} aria-hidden="true">{kind?.badge ?? "!"}</span>
                {alert.exe_path && <AppMark name={alert.app ?? "?"} exePath={alert.exe_path} size={18} />}
                <span className="al-title">{!alert.read && <span className="mg-hidden">Unread: </span>}{alert.title}</span>
                <small>{alertLabel(alert)}<br />{clock(alert.created_at)}</small>
              </button>
              {open && <Details alert={alert} muted={alert.exe_path !== null && muted.has(alert.exe_path)} busy={busy !== null} blocked={blockedOf(alert.exe_path)}
                onMute={(app) => void mute(app)} onInspect={setInspected} onBlock={(app, way) => setBlocking({ app, way })} />}
            </li>;
          })}</ul>
        </section>)}
        {rows.length === 0 && (data.alerts.length && (wanted || show !== "unread") ? <Empty title="No alerts match">
          <button type="button" className="mg-link" onClick={() => { setSearch(""); setShow("all"); }}>Show all alerts</button></Empty>
          : <Empty title={show === "unread" ? "No unread alerts" : "No alerts"}>
            {show !== "unread" && "Nettle stays quiet unless a new app connects, a known app hits new hosts, or a traffic spike occurs."}</Empty>)}
        {data.alerts.length >= limit && limit < MOST && <div className="mg-more">
          <button type="button" className="mg-button" onClick={() => setLimit(limit + PAGE)}>Show older alerts</button></div>}
      </div>
      {inspected && <AppPanel key={inspected.exe_path} path={inspected.exe_path} name={inspected.name} days={1} onClose={() => setInspected(null)} />}
    </div>
    {blocking && <BlockDialog app={blocking.app} blocked={[]} way={blocking.way} onClose={() => setBlocking(null)}
      onDone={(text) => { setBlocking(null); setMessage(text); rules.refresh(); }} />}
  </div>;
}
