// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo } from "react";
import { usePolled } from "../api";
import { hostOf, portLabel, term } from "../flows";
import { formatBytes, formatRate } from "../format";
import { useLive } from "../live";
import { openView } from "../nav";
import type { Breakdown, Flows, Usage } from "../types";
import { AppMark, Flag, Icon, Notice } from "../ui";
import { AmountChart, Legend, SpeedChart } from "./Charts";
import { dayBars, DOWN, hourBars, sumBars, totalBands, UP } from "./series";

const KEYS = [{ name: "Download", color: DOWN }, { name: "Upload", color: UP }];
const HOSTS = 8;
const CONNECTIONS = 6;

function History({ path, days }: { path: string; days: number }) {
  const hourly = days === 1;
  const { data, error } = usePolled<Breakdown>("breakdown", { by: hourly ? "hour" : "day", app: path, days: hourly ? 2 : days }, 30_000);
  const bars = useMemo(() => {
    const now = Date.now() / 1000;
    return data ? (hourly ? hourBars(data, now) : dayBars(data, days, now)) : null;
  }, [data, hourly, days]);
  const sum = sumBars(bars ?? []);
  return (
    <section>
      <h3>Last {hourly ? "24 hours" : `${days} days`}<small>{bars && `${formatBytes(sum.down)} down, ${formatBytes(sum.up)} up`}</small></h3>
      {error && !data ? <Notice kind="warning">{error}</Notice>
        : <div className="nt-mini">{bars && <AmountChart bars={bars} small label={`${formatBytes(sum.down)} downloaded and ${formatBytes(sum.up)} uploaded`} />}</div>}
    </section>
  );
}

function Hosts({ path, days }: { path: string; days: number }) {
  const { data, error } = usePolled<Breakdown>("breakdown", { by: "host", app: path, days }, 15_000);
  return (
    <section>
      <h3>Hosts<small>{days === 1 ? "today" : `last ${days} days`}</small></h3>
      {error && !data && <Notice kind="warning">{error}</Notice>}
      {data?.rows.length === 0 && <p>No hosts in this period.</p>}
      <ul>
        {data?.rows.slice(0, HOSTS).map((r) => (
          <li key={r.key} title={`${r.label}\n${formatBytes(r.bytes_down)} down, ${formatBytes(r.bytes_up)} up`}>
            <span>{r.label}</span><b>{formatBytes(r.bytes_down + r.bytes_up)}</b>
          </li>
        ))}
      </ul>
      {data && data.rows.length > HOSTS && <p>And {data.rows.length - HOSTS} more.</p>}
    </section>
  );
}

function Connections({ path }: { path: string }) {
  const { data } = usePolled<Flows>("flows", {}, 2000);
  const flows = data?.flows.filter((f) => f.exe_path === path) ?? [];
  return (
    <section>
      <h3>Connections now<small>{data && flows.length}</small></h3>
      {data && flows.length === 0 && <p>Nothing is moving right now.</p>}
      <ul>
        {flows.slice(0, CONNECTIONS).map((f, i) => (
          <li key={i} title={`${f.incoming ? "From" : "To"} ${hostOf(f)} (${f.remote_addr})`}>
            <span><i className="nt-way" data-way={f.incoming ? "in" : "out"}>{f.incoming ? "In" : "Out"}</i><Flag code={f.country} /> {hostOf(f)}</span>
            <small>{portLabel(f.port, f.service_name)}</small><b>{formatRate(f.down_bps + f.up_bps)}</b>
          </li>
        ))}
      </ul>
      <p className="nt-links">
        <button type="button" onClick={() => openView("connections", { list: "live", search: term("app", path) })}>All live connections</button>
        <button type="button" onClick={() => openView("connections", { list: "today", search: term("app", path) })}>Connections of today</button>
      </p>
    </section>
  );
}

/** Everything about one program, next to the table. */
export function AppPanel({ path, name, days, onClose, onBlock = () => openView("firewall", { app: path, action: "block" }), onLimit = () => openView("firewall", { app: path, action: "limit" }) }: {
  path: string; name: string; days: number; onClose: () => void; onBlock?: () => void; onLimit?: () => void;
}) {
  const live = useLive();
  const now = live.now?.apps.find((a) => a.exe_path === path);
  const today = usePolled<Usage>("usage", { app: path, days: 1 }, 10_000).data?.apps[0];
  const bands = useMemo(() => totalBands(live.trail, 300, path), [live.trail, path]);
  return (
    <aside className="nt-side" aria-label={`Details of ${name}`} onKeyDown={(e) => { if (e.key === "Escape") onClose(); }}>
      <header>
        <AppMark name={name} exePath={path} size={24} />
        <div><h2 title={name}>{name}</h2><small title={path}>{path}</small></div>
        <button type="button" className="nt-close" aria-label="Close details" onClick={onClose}><Icon path="M6 6l12 12M18 6L6 18" /></button>
      </header>
      <div className="nt-side-body">
        {path.startsWith("/") && <div className="nt-actions">
          <button type="button" className="nt-btn" onClick={onBlock}>Block</button>
          <button type="button" className="nt-btn" onClick={onLimit}>Limit speed</button>
        </div>}
        <dl>
          <div><dt>Down</dt><dd>{formatRate(now?.down_bps ?? 0)}</dd></div>
          <div><dt>Up</dt><dd>{formatRate(now?.up_bps ?? 0)}</dd></div>
          <div><dt>Today</dt><dd>{today ? formatBytes(today.bytes_down + today.bytes_up) : "-"}</dd></div>
        </dl>
        <section>
          <h3>Last 5 minutes</h3>
          <div className="nt-mini"><SpeedChart bands={bands} secs={300} end={live.now?.ts ?? 0} stacked={false} small label={`Speed of ${name} in the last 5 minutes`} /></div>
          <Legend items={KEYS} />
        </section>
        <Connections path={path} />
        <History path={path} days={days} />
        <Hosts path={path} days={days} />
      </div>
    </aside>
  );
}
