// SPDX-License-Identifier: GPL-3.0-or-later
// The table behind the button Live: what moves right now, or the sums of some days, grouped in many ways.

import { useMemo, useRef, useState } from "react";
import { usePolled } from "../api";
import { flowKey, groupFlows, settle, term, type Group, type LiveBy } from "../flows";
import { useLive } from "../live";
import { openView, type Opening } from "../nav";
import type { AppRow, Breakdown, BreakdownBy, Flows, LiveApp, LiveFlow, Usage } from "../types";
import { countryName, Empty, Notice, Search, Segments } from "../ui";
import { GroupTable, type GroupRow } from "./GroupTable";

type By = "app" | "network" | LiveBy;

const BY: Record<By, string> = {
  app: "App", service: "Service", user: "User", process: "Process", host: "Host", country: "Country", network: "Network", port: "Port",
};
const options = (list: readonly By[]) => list.map((value) => ({ value, label: BY[value] }));
const LIVE_BY = options(["app", "service", "user", "process", "host", "country", "port"]);
const HISTORY_BY = options(["app", "service", "user", "host", "country", "network", "port"]);

/** 0 is now. */
export const TABLE_DAYS = [{ value: 0, label: "Now" }, { value: 1, label: "Today" }, { value: 7, label: "7 Days" }, { value: 30, label: "30 Days" }] as const;

const appKey = (a: LiveApp) => a.exe_path;

interface TableProps { by: By; search: string; app: string | null; selected: string | null; onApp: (path: string, name: string) => void }

function LiveTable({ by, search, app, selected, onApp }: TableProps) {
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
    return [...rows.values()].filter((r) => !app || r.key === app).sort((a, b) => (b.today ?? 0) - (a.today ?? 0));
  }, [live.now, apps.data, app]);
  const settled = useMemo(() => (flows.data
    ? settle(seenFlows.current, flows.data.flows.filter((f) => !app || f.exe_path === app), flows.data.ts, flowKey) : []), [flows.data, app]);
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

function HistoryTable({ by, days, search, app, selected, onApp }: TableProps & { by: Exclude<By, "process">; days: number }) {
  const isApp = by === "app";
  const { data, error } = usePolled<Usage | Breakdown>(isApp ? "usage" : "breakdown", isApp ? { app, days } : { by, app, days }, 15_000);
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

/** `app` is the program of the filter. */
export function DetailTable({ days, app, selected, onApp }: { days: number; app: string | null; selected: string | null; onApp: (path: string, name: string) => void }) {
  const [by, setBy] = useState<By>("app");
  const [search, setSearch] = useState("");
  const live = days === 0;
  // The history per service and user is not kept per program. Only the table of now knows processes, only the other one networks.
  const choices = live ? LIVE_BY : HISTORY_BY.filter((o) => !app || (o.value !== "service" && o.value !== "user"));
  const used = choices.some((o) => o.value === by) ? by : "app";
  const table = { search, app, selected, onApp };
  return (
    <>
      <div className="nt-tools">
        <Segments label="Group by" value={used} options={choices} onChange={setBy} />
        <Search label="Search in the table" placeholder="Search" value={search} onChange={setSearch} />
      </div>
      {live ? <LiveTable key={used} by={used} {...table} /> : used !== "process" && <HistoryTable key={used} by={used} days={days} {...table} />}
    </>
  );
}
