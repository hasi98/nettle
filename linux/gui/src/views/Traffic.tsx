// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from "react";
import { usePolled } from "../api";
import { ExportButton, type Cell } from "../csv";
import { formatBytes, formatDate, formatDateTime, formatRate } from "../format";
import { useLive } from "../live";
import { fullName, nameHints } from "../names";
import { openView } from "../nav";
import { AppPanel } from "../traffic/AppPanel";
import { Breakdown } from "../traffic/Breakdown";
import { LayerChart } from "../traffic/Charts";
import { DetailTable, TABLE_DAYS } from "../traffic/DetailTable";
import { alertMarks } from "../traffic/marks";
import { appSums, layers, OTHER_PATH, type AppSum, type Track } from "../traffic/track";
import { UsageView } from "../traffic/UsageView";
import { RANGES, useTrack, type RangeId } from "../traffic/useTrack";
import { WorldMap } from "../traffic/WorldMap";
import type { Alerts, AppRow, Plan, Status, Usage } from "../types";
import { Icon, LabelLine, Notice, Segments } from "../ui";

const MODES = [
  { value: "graph", label: "Graph", title: "Speed of each program", icon: "M2 16l5-7 4 4 5-8 6 11" },
  { value: "breakdown", label: "Breakdown", title: "Apps, hosts, traffic types and countries", icon: "M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2ZM9 4v16M15 4v16" },
  { value: "map", label: "Map", title: "Traffic by country", icon: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM12 3c-5.3 5-5.3 13 0 18M12 3c5.3 5 5.3 13 0 18M3 12h18" },
  { value: "usage", label: "Usage", title: "Traffic per day", icon: "M6 20v-8M12 20V6M18 20V9" },
  { value: "live", label: "Live", title: "Everything that moves now, by app, service, user, process, host, country or port", icon: "M3 6h18M3 12h12M3 18h7M19 13v6M16 16h6" },
] as const;
type Mode = (typeof MODES)[number]["value"];

const USAGE_DAYS = [{ value: 7, label: "7d" }, { value: 30, label: "30d" }, { value: 90, label: "90d" }] as const;
const WAYS = [{ value: "down", label: "↓ Down" }, { value: "up", label: "↑ Up" }] as const;

interface App { path: string; name: string }

function Filter({ apps, app, onApp }: { apps: readonly AppRow[]; app: App | null; onApp: (app: App | null) => void }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const hints = useMemo(() => nameHints(apps), [apps]);
  const listed = useMemo(() => [...apps].sort((a, b) => a.name.localeCompare(b.name)), [apps]);
  useEffect(() => {
    if (!open) return;
    const away = (e: PointerEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  }, [open]);
  const choose = (path: string) => {
    const found = apps.find((a) => a.exe_path === path);
    onApp(found ? { path, name: fullName(found, hints) } : null);
    setOpen(false);
  };
  return (
    <div ref={box} className="tr-filter" onKeyDown={(e) => {
      if (e.key !== "Escape" || !open) return;
      setOpen(false);
      box.current?.querySelector("button")?.focus();
    }}>
      <button type="button" className="nt-btn" aria-expanded={open} data-on={app ? "" : undefined} onClick={() => setOpen(!open)}>
        <Icon path="M3 6h18M3 12h12M9 18h6" size={12} /><span>{app?.name ?? "Filter"}</span>
      </button>
      {open && (
        <div className="nt-popover">
          <label>Application filter
            <select autoFocus aria-label="Filter traffic by application" value={app?.path ?? ""} onChange={(e) => choose(e.target.value)}>
              <option value="">All applications</option>
              {app && !apps.some((a) => a.exe_path === app.path) && <option value={app.path}>{app.name}</option>}
              {listed.map((a) => <option key={a.exe_path} value={a.exe_path}>{fullName(a, hints)}</option>)}
            </select>
          </label>
          {app && <button type="button" className="tr-more" onClick={() => choose("")}>Clear filter</button>}
        </div>
      )}
    </div>
  );
}

function Readings({ sum, period }: { sum: { down: number; up: number } | null; period: string }) {
  const { now, error } = useLive();
  const live = error ? null : now;
  const active = live?.apps.filter((a) => a.down_bps + a.up_bps > 0).length;
  return (
    <div className="readings">
      <div className="rate"><span aria-hidden="true">↓</span><div><small>Download</small><strong>{live ? formatRate(live.total_down_bps) : "-"}</strong></div></div>
      <div className="rate"><span aria-hidden="true">↑</span><div><small>Upload</small><strong>{live ? formatRate(live.total_up_bps) : "-"}</strong></div></div>
      <div><small>Active apps</small><strong>{active ?? "-"}</strong></div>
      <div><small>Total traffic · {period}</small><strong>{sum ? formatBytes(sum.down + sum.up) : "-"}</strong></div>
    </div>
  );
}

function PlanLine() {
  const { data } = usePolled<Plan>("plan", {}, 10_000);
  if (!data?.enabled) return null;
  const level = data.used_pct >= 100 ? "over" : data.used_pct >= 80 ? "near" : undefined;
  return (
    <button type="button" className="tr-plan" title="Open the data plan in the settings" onClick={() => openView("settings", { section: "plan" })}>
      <span className="plan-used">Plan: {formatBytes(data.used_bytes)} / {formatBytes(data.limit_bytes)}</span>
      <b data-level={level}>{data.overage_bytes > 0 ? `Over ${formatBytes(data.overage_bytes)}` : `${formatBytes(data.remaining_bytes)} left`}</b>
    </button>
  );
}

function trackRows(track: Track): Cell[][] {
  const time = track.step >= 86_400 ? formatDate : formatDateTime;
  return [
    [track.step >= 86_400 ? "Day" : "Start (local time)", "Application", "Program file", "Downloaded (bytes)", "Uploaded (bytes)"],
    ...track.apps.flatMap((a) => track.starts.map((ts, i): Cell[] => [time(ts), a.name, a.path, Math.round(a.down[i]), Math.round(a.up[i])])
      .filter((row) => row[3] || row[4])),
  ];
}

const addUp = (apps: readonly { down: number; up: number }[]) => apps.reduce((all, a) => ({ down: all.down + a.down, up: all.up + a.up }), { down: 0, up: 0 });
const bytesOf = (a: { bytes_down: number; bytes_up: number }) => ({ down: a.bytes_down, up: a.bytes_up });

export default function Traffic() {
  const [mode, setMode] = useState<Mode>("graph");
  const [rangeId, setRange] = useState<RangeId>("1h");
  const [way, setWay] = useState<"down" | "up">("down");
  const [usageDays, setUsageDays] = useState<number>(30);
  const [tableDays, setTableDays] = useState<number>(0);
  const [filter, setFilter] = useState<App | null>(null);
  const [app, setApp] = useState<App | null>(null);
  const range = RANGES.find((r) => r.value === rangeId) ?? RANGES[1];
  const path = filter?.path ?? null;

  const apps = usePolled<{ apps: AppRow[] }>("apps", {}, 5000).data?.apps ?? [];
  const status = usePolled<Status>("status", {}, 3000).data;
  const { track, old, note, error } = useTrack(rangeId, filter);
  const inTable = mode === "live";
  const days = mode === "usage" ? usageDays : inTable ? Math.max(1, tableDays) : range.days;
  // An older service has no programs in its history, but it knows the sums of whole days.
  const usage = usePolled<Usage>(mode === "usage" || inTable || old ? "usage" : null, { app: path, days }, 10_000);
  const alerts = usePolled<Alerts>(mode === "graph" ? "alerts" : null, { after: null, unread: false, limit: 100 }, 10_000).data;

  const stack = useMemo(() => (track && mode === "graph" ? layers(track, way) : []), [track, way, mode]);
  const marks = useMemo(() => (track && alerts
    ? alertMarks(alerts.alerts.filter((a) => !path || a.exe_path === path), track.from, track.to) : []), [alerts, track, path]);
  const sums = useMemo((): AppSum[] | null => (track && appSums(track)), [track]);
  const daySums = usage.data && usage.data.apps.map((a) => ({ name: a.name, path: a.exe_path, ...bytesOf(a) }));
  const byDay = mode === "usage" || inTable;
  const sum = byDay ? usage.data && addUp(usage.data.by_day.map(bytesOf)) : sums && addUp(sums);
  const total = sum ? sum.down + sum.up : 0;
  const share = total > 0 && sum ? Math.round((sum.down / total) * 100) : 0;
  const period = mode === "usage" ? `${usageDays}d` : inTable ? (tableDays <= 1 ? "today" : `${tableDays}d`) : rangeId;
  const hints = nameHints([...apps, ...stack.map((l) => ({ name: l.name, exe_path: l.path }))]);
  const open = (next: string, name: string) => setApp((before) => (before?.path === next ? null : { path: next, name }));

  const exported = (): Cell[][] => (byDay
    ? [["Application", "Program file", "Downloaded (bytes)", "Uploaded (bytes)"], ...(daySums ?? []).map((a) => [a.name, a.path, a.down, a.up])]
    : track ? trackRows(track) : []);

  return (
    <div className="traffic nt-traffic">
      <h1 className="sr-only">Traffic</h1>
      <Readings sum={sum} period={period} />
      <div className="view-tools">
        <div>
          <Filter apps={apps} app={filter} onApp={setFilter} />
          {mode === "graph" && <Segments label="Direction" value={way} options={WAYS} onChange={setWay} />}
        </div>
        <Segments label="Traffic view" value={mode} onChange={setMode} options={MODES.map((m) => (
          { value: m.value, title: m.title, label: <><Icon path={m.icon} size={14} />{m.label}</> }))} />
        <div>
          {mode === "usage" ? <Segments label="Days" value={usageDays} options={USAGE_DAYS} onChange={setUsageDays} />
            : inTable ? <select aria-label="Period of the table" value={tableDays} onChange={(e) => setTableDays(Number(e.target.value))}>
              {TABLE_DAYS.map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}
            </select>
              : <select aria-label="Time window" value={rangeId} onChange={(e) => setRange(e.target.value as RangeId)}>
                {RANGES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
              </select>}
          {!inTable && <ExportButton name={`usage-${period}`} disabled={total === 0} rows={exported} />}
        </div>
      </div>
      <div className="traffic-canvas nt-split">
        <div className="nt-column">
          {!byDay && note && <p className="tr-note">{note}</p>}
          {mode === "graph" && (
            <div className="tr-graph">
              {error ? <Notice kind="warning">{error}</Notice> : track && total === 0 && (
                <div className="empty-graph"><strong>No traffic in this window</strong><span>Try a longer time range or another application.</span></div>
              )}
              {track ? <LayerChart key={`${rangeId} ${path}`} layers={stack} from={track.from} to={track.to} step={track.step} marks={marks}
                onMark={(id) => openView("alerts", { alert: id })} label={`${way === "down" ? "Download" : "Upload"} speed of each program, ${range.label}`} />
                : !error && <p className="nt-loading">Loading</p>}
            </div>
          )}
          {mode === "breakdown" && <Breakdown apps={old ? daySums : sums} app={path} days={range.days} onApp={open} />}
          {mode === "map" && <WorldMap app={path} days={range.days} period={range.days === 1 ? "today" : range.label} />}
          {mode === "usage" && <UsageView usage={usage.data} error={usage.error} days={usageDays} app={path} onApp={open} />}
          {inTable && <DetailTable days={tableDays} app={path} selected={app?.path ?? null} onApp={open} />}
        </div>
        {app && <AppPanel key={app.path} {...app} days={days} onClose={() => setApp(null)} />}
      </div>
      <footer className="traffic-key">
        <div className="legend">
          {mode === "graph" ? stack.map((layer) => {
            const text = <><i style={{ background: layer.color }} /><LabelLine text={layer.name} second={hints.get(layer.path)} /></>;
            return layer.path === OTHER_PATH || !layer.path ? <span key={layer.path}>{text}</span>
              : <button key={layer.path} type="button" title={`${layer.name}\n${layer.path}`} onClick={() => open(layer.path, layer.name)}>{text}</button>;
          }) : <span>{apps.length} apps today{status && status.uncounted_packets > 0 ? `, ${status.uncounted_packets} packets not counted` : ""}</span>}
        </div>
        {total > 0 && sum && (
          <div className="distribution">
            <span>↓ {formatBytes(sum.down)} · {share}%</span><span>↑ {formatBytes(sum.up)} · {100 - share}%</span>
            <div><div style={{ width: `${share}%` }} /></div>
          </div>
        )}
        <PlanLine />
      </footer>
    </div>
  );
}
