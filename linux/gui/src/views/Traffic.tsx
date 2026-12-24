// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, useRef, useState } from "react";
import { usePolled } from "../api";
import { flowKey, groupFlows, settle, term, type Group, type LiveBy } from "../flows";
import { formatBytes, formatRate, formatTime } from "../format";
import { useLive } from "../live";
import { openView, type Opening } from "../nav";
import { AppPanel } from "../traffic/AppPanel";
import { AmountChart, Legend, SpeedChart } from "../traffic/Charts";
import { GroupTable, type GroupRow } from "../traffic/GroupTable";
import { appBands, dayBars, DOWN, hourBars, sumBars, totalBands, UP } from "../traffic/series";
import type { AppRow, Breakdown, BreakdownBy, Flows, LiveApp, LiveFlow, Status, Usage } from "../types";
import { countryName, Empty, Notice, Search, Segments } from "../ui";

type By = "app" | "network" | LiveBy;

const BY: Record<By, string> = {
  app: "App", service: "Service", user: "User", process: "Process", host: "Host", country: "Country", network: "Network", port: "Port",
};
const options = (list: readonly By[]) => list.map((value) => ({ value, label: BY[value] }));
const LIVE_BY = options(["app", "service", "user", "process", "host", "country", "port"]);
const HISTORY_BY = options(["app", "service", "user", "host", "country", "network", "port"]);

/** Seconds for the ranges that come from the speeds in memory, days for the others. */
const RANGES = [
  { value: "5m", label: "5 min", secs: 300 },
  { value: "1h", label: "1 hour", secs: 3600 },
  { value: "24h", label: "24 hours", days: 1 },
  { value: "7d", label: "7 days", days: 7 },
  { value: "30d", label: "30 days", days: 30 },
] as const;
type RangeId = (typeof RANGES)[number]["value"];

const LINES = [{ value: "total", label: "Total" }, { value: "down", label: "Apps down" }, { value: "up", label: "Apps up" }] as const;
type Lines = (typeof LINES)[number]["value"];

const KEYS = [{ name: "Download", color: DOWN }, { name: "Upload", color: UP }];

function Readings() {
  const { now } = useLive();
  const { data: status } = usePolled<Status>("status", {}, 3000);
  const active = now?.apps.filter((a) => a.down_bps + a.up_bps > 0).length;
  return (
    <div className="readings">
      <div className="rate"><span aria-hidden="true">↓</span><div><small>Download</small><strong>{now ? formatRate(now.total_down_bps) : "-"}</strong></div></div>
      <div className="rate"><span aria-hidden="true">↑</span><div><small>Upload</small><strong>{now ? formatRate(now.total_up_bps) : "-"}</strong></div></div>
      <div><small>Active apps</small><strong>{active ?? "-"}</strong></div>
      <div>
        <small>Today{status && `: ${formatBytes(status.today_bytes_down)} down, ${formatBytes(status.today_bytes_up)} up`}</small>
        <strong>{status ? formatBytes(status.today_bytes_down + status.today_bytes_up) : "-"}</strong>
      </div>
    </div>
  );
}

function LiveGraph({ secs, lines }: { secs: number; lines: Lines }) {
  const { trail, now } = useLive();
  const bands = useMemo(() => (lines === "total" ? totalBands(trail, secs) : appBands(trail, secs, lines)), [trail, secs, lines]);
  const started = trail[0]?.ts;
  const partly = now && started !== undefined && started > now.ts - secs + 5;
  const what = lines === "total" ? "Download and upload speed" : `${lines === "down" ? "Download" : "Upload"} speed per app`;
  return (
    <div className="nt-graph">
      <SpeedChart bands={bands} secs={secs} end={now?.ts ?? Date.now() / 1000} stacked={lines !== "total"} label={what} />
      <Legend items={bands}>{partly && `Recorded since ${formatTime(started)}, while this app is open`}</Legend>
    </div>
  );
}

function HistoryGraph({ days }: { days: number }) {
  const hourly = days === 1;
  const { data, error } = usePolled<Breakdown>("breakdown", { by: hourly ? "hour" : "day", app: null, days: hourly ? 2 : days }, 30_000);
  const bars = useMemo(() => {
    const now = Date.now() / 1000;
    return data ? (hourly ? hourBars(data, now) : dayBars(data, days, now)) : null;
  }, [data, hourly, days]);
  const sum = sumBars(bars ?? []);
  return (
    <div className="nt-graph">
      {error && !data ? <Notice kind="warning">{error}</Notice> : !bars ? <p className="nt-loading">Loading</p>
        : <AmountChart bars={bars} label={`Traffic per ${hourly ? "hour" : "day"}`} />}
      <Legend items={KEYS}>
        {bars && `${hourly ? "Last 24 hours" : `Last ${days} days`}: ${formatBytes(sum.down)} down, ${formatBytes(sum.up)} up`}
      </Legend>
    </div>
  );
}

const appKey = (a: LiveApp) => a.exe_path;

interface TableProps { by: By; search: string; selected: string | null; onApp: (path: string, name: string) => void }

function LiveTable({ by, search, selected, onApp }: TableProps) {
  const live = useLive();
  const flows = usePolled<Flows>("flows", {}, 1000);
  const apps = usePolled<{ apps: AppRow[] }>("apps", {}, 5000);
  const seenApps = useRef(new Map<string, { row: LiveApp; ts: number }>());
  const seenFlows = useRef(new Map<string, { row: LiveFlow; ts: number }>());

  const appRows = useMemo((): GroupRow[] => {
    const rows = new Map((apps.data?.apps ?? []).filter((a) => a.today_bytes_down + a.today_bytes_up > 0).map((a): [string, GroupRow] => (
      [a.exe_path, { key: a.exe_path, label: a.name, detail: a.exe_path, app: true, down: 0, up: 0, today: a.today_bytes_down + a.today_bytes_up }])));
    if (live.now) for (const a of settle(seenApps.current, live.now.apps, live.now.ts, appKey)) {
      const today = rows.get(a.exe_path)?.today ?? 0;
      rows.set(a.exe_path, { key: a.exe_path, label: a.name, detail: a.exe_path, app: true, down: a.down_bps, up: a.up_bps, today });
    }
    return [...rows.values()].sort((a, b) => (b.today ?? 0) - (a.today ?? 0));
  }, [live.now, apps.data]);
  const settled = useMemo(() => (flows.data ? settle(seenFlows.current, flows.data.flows, flows.data.ts, flowKey) : []), [flows.data]);
  const groups = useMemo((): Group[] => (by === "app" || by === "network" ? [] : groupFlows(settled, by)), [settled, by]);

  const open = (row: GroupRow) => {
    if (by === "app") return onApp(row.key, row.label);
    const group = groups.find((g) => g.key === row.key);
    if (group) openView("connections", { list: "live", search: group.search, way: group.way });
  };
  const waiting = by === "app" ? !live.now : !flows.data;
  const lost = live.now?.dropped_events ?? 0;
  return (
    <GroupTable title={BY[by]} name={by} live rows={by === "app" ? appRows : groups} selected={by === "app" ? selected : null} onOpen={open} search={search}
      empty={flows.error && by !== "app" ? <Notice kind="error">{flows.error}</Notice>
        : <Empty title={waiting ? "Loading" : "Nothing is moving right now"}>{!waiting && "Rows appear as soon as a program sends or receives data."}</Empty>}
      note={lost > 0 ? `${lost} packets were not counted because too many connections were active.`
        : flows.data?.truncated && by !== "app" ? "Only the 2000 busiest connections are counted here." : "Speeds of the last second"} />
  );
}

function target(by: BreakdownBy, key: string, label: string): Opening {
  if (by === "port") {
    const incoming = key.startsWith("in:");
    return { search: term("port", incoming ? key.slice(3) : key), way: incoming ? "in" : "out" };
  }
  if (by === "country") return { search: term("country", key === "unknown" ? countryName(null) : key) };
  return { search: by === "host" ? term("host", label) : `"${label.replace(/"/g, "")}"` };
}

function HistoryTable({ by, days, search, selected, onApp }: TableProps & { by: Exclude<By, "process">; days: number }) {
  const isApp = by === "app";
  const { data, error } = usePolled<Usage | Breakdown>(isApp ? "usage" : "breakdown", isApp ? { app: null, days } : { by, app: null, days }, 15_000);
  const rows = useMemo((): GroupRow[] | null => {
    if (!data) return null;
    if ("apps" in data) return data.apps.map((a) => (
      { key: a.exe_path, label: a.name, detail: a.exe_path, app: true, down: a.bytes_down, up: a.bytes_up }));
    const country = data.by === "country";
    return data.rows.map((r) => ({
      key: String(r.key), label: country ? countryName(r.label) : r.label === "unknown" ? "Unknown or local" : r.label,
      country: country ? r.label : undefined, down: r.bytes_down, up: r.bytes_up,
    }));
  }, [data]);
  // The connections of today do not know the user or the unit, the live ones do.
  const open = (row: GroupRow) => {
    if (isApp) onApp(row.key, row.label);
    else if (by === "service" || by === "user") openView("connections", { list: "live", search: term(by, row.label) });
    else openView("connections", { list: "today", ...target(by, row.key, row.label) });
  };
  return (
    <GroupTable title={BY[by]} name={`${by}-${days}d`} live={false} rows={rows ?? []} selected={isApp ? selected : null} onOpen={open} search={search}
      empty={error ? <Notice kind="error">{error}</Notice> : <Empty title={rows ? "No traffic in this period" : "Loading"} />}
      note={`${days === 1 ? "Today, since midnight" : `Last ${days} days, today included`}${(rows?.length ?? 0) === 200 && !isApp ? ". The 200 largest are shown" : ""}`} />
  );
}

export default function Traffic() {
  const [rangeId, setRange] = useState<RangeId>("5m");
  const [lines, setLines] = useState<Lines>("total");
  const [by, setBy] = useState<By>("app");
  const [search, setSearch] = useState("");
  const [app, setApp] = useState<{ path: string; name: string } | null>(null);
  const range = RANGES.find((r) => r.value === rangeId) ?? RANGES[0];
  const days = "days" in range ? range.days : null;
  // Only one of the two knows processes and networks.
  const liveBy = by === "network" ? "app" : by;
  const historyBy = by === "process" ? "app" : by;
  const table = { search, selected: app?.path ?? null, onApp: (path: string, name: string) => setApp((old) => (old?.path === path ? null : { path, name })) };

  return (
    <div className="traffic nt-traffic">
      <Readings />
      <div className="nt-split nt-card">
        <div className="nt-column">
          <div className="nt-tools">
            <Segments label="Period" value={rangeId} options={RANGES} onChange={setRange} />
            {days === null && <Segments label="Lines in the graph" value={lines} options={LINES} onChange={setLines} />}
          </div>
          {"secs" in range ? <LiveGraph secs={range.secs} lines={lines} /> : <HistoryGraph days={range.days} />}
          <div className="nt-tools nt-line">
            <Segments label="Group by" value={days === null ? liveBy : historyBy} options={days === null ? LIVE_BY : HISTORY_BY} onChange={setBy} />
            <Search label="Search in the table" placeholder="Search" value={search} onChange={setSearch} />
          </div>
          {days === null ? <LiveTable key={liveBy} by={liveBy} {...table} /> : <HistoryTable key={historyBy} by={historyBy} days={days} {...table} />}
        </div>
        {app && <AppPanel key={app.path} {...app} days={days ?? 1} onClose={() => setApp(null)} />}
      </div>
    </div>
  );
}
