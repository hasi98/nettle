// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, useRef, useState, type ReactNode } from "react";
import { usePolled } from "../api";
import { csvTime, CsvButtons, type Cell } from "../csv";
import { connectionFields, flowFields, flowKey, hostOf, matches, missing, parseSearch, portLabel, sentence, settle, term, type FeedRow, type Searchable, type Term } from "../flows";
import { formatBytes, formatDate, formatDateTime, formatRate, formatTime } from "../format";
import { openedWith, openView } from "../nav";
import { Table, type Column, type Sort } from "../table";
import type { Connection, Flow, Flows, LiveFlow } from "../types";
import { AppMark, countryName, Empty, Flag, Icon, Notice, Search, Segments } from "../ui";
import { useFeed } from "../useFeed";

const LISTS = [{ value: "live", label: "Live" }, { value: "new", label: "New" }, { value: "today", label: "Today" }] as const;
type List = (typeof LISTS)[number]["value"];
const WAYS = [{ value: "all", label: "All" }, { value: "in", label: "Incoming" }, { value: "out", label: "Outgoing" }] as const;
type Way = (typeof WAYS)[number]["value"];

const TODAY_LIMIT = 5000;

const HELP = "Search every column, or one: app:node host:example.com port:443 user:root pid:912 service:nginx country:DE proto:udp. Use = for an exact match and - to leave out, as in -user:root";

interface Endpoint { incoming: boolean; remote_addr: string; domain: string | null; country: string | null }

const Way = ({ incoming }: { incoming: boolean }) => <i className="nt-way" data-way={incoming ? "in" : "out"}>{incoming ? "In" : "Out"}</i>;

function appColumn<T extends { app: string }>(path: (row: T) => string): Column<T> {
  return {
    id: "app", label: "App", width: "150px", narrow: "106px", sort: (r) => r.app, title: (r) => path(r) || r.app,
    cell: (r) => <span className="nt-name"><AppMark name={r.app} /><span>{r.app}</span></span>,
  };
}

function hostColumn<T extends Endpoint>(): Column<T> {
  return {
    id: "host", label: "Other computer", sort: hostOf, title: (r) => `${r.incoming ? "Opened by" : "Opened to"} ${hostOf(r)}\n${r.remote_addr}\n${countryName(r.country)}`,
    cell: (r) => <span className="nt-name"><Way incoming={r.incoming} /><Flag code={r.country} /><span>{hostOf(r)}</span></span>,
  };
}

function portColumn<T extends { proto: string; incoming: boolean }>(port: (row: T) => number, usual: (row: T) => string | null): Column<T> {
  return {
    id: "port", label: "Port", width: "118px", narrow: "88px", sort: port,
    title: (r) => `${r.proto.toUpperCase()} port ${port(r)} on ${r.incoming ? "this computer" : "the other computer"}`,
    cell: (r) => <>{port(r)} <small>{[usual(r), (r.proto !== "tcp" || !usual(r)) && r.proto].filter(Boolean).join(" ")}</small></>,
  };
}

const ownerColumns: Column<Flow>[] = [
  { id: "pid", label: "PID", width: "64px", right: true, from: 900, sort: (r) => r.pid, cell: (r) => r.pid },
  { id: "user", label: "User", width: "10%", from: 660, sort: (r) => r.user, title: (r) => r.user, cell: (r) => r.user },
  { id: "service", label: "Service", width: "13%", from: 740, sort: (r) => r.service, title: (r) => r.service, cell: (r) => r.service },
];

const LIVE_COLUMNS: Column<LiveFlow>[] = [
  appColumn((r) => r.exe_path), hostColumn(), portColumn((r) => r.port, (r) => r.service_name), ...ownerColumns,
  { id: "down", label: "Down", width: "86px", right: true, sort: (r) => r.down_bps, cell: (r) => formatRate(r.down_bps) },
  { id: "up", label: "Up", width: "86px", right: true, sort: (r) => r.up_bps, cell: (r) => formatRate(r.up_bps) },
];

const NEW_COLUMNS: Column<FeedRow>[] = [
  { id: "ts", label: "Time", width: "76px", sort: (r) => r.ts, title: (r) => formatDateTime(r.ts), cell: (r) => formatTime(r.ts) },
  appColumn((r) => r.exe_path), hostColumn(), portColumn((r) => r.port, (r) => r.service_name), ...ownerColumns,
];

const TODAY_COLUMNS: Column<Connection>[] = [
  appColumn((r) => r.app), hostColumn(), portColumn((r) => r.remote_port, (r) => r.service),
  { id: "org", label: "Network", width: "16%", from: 700, sort: (r) => r.organization ?? "", title: (r) => r.organization ?? "", cell: (r) => r.organization },
  { id: "first", label: "First seen", width: "90px", from: 780, sort: (r) => r.first_seen, title: (r) => formatDateTime(r.first_seen), cell: (r) => formatTime(r.first_seen) },
  { id: "last", label: "Last seen", width: "90px", from: 560, sort: (r) => r.last_seen, title: (r) => formatDateTime(r.last_seen), cell: (r) => formatTime(r.last_seen) },
  { id: "down", label: "Down", width: "92px", right: true, sort: (r) => r.bytes_down, cell: (r) => formatBytes(r.bytes_down) },
  { id: "up", label: "Up", width: "92px", right: true, sort: (r) => r.bytes_up, cell: (r) => formatBytes(r.bytes_up) },
];

const DOWN_FIRST: Sort = { id: "down", desc: true };
const NEWEST: Sort = { id: "ts", desc: true };
const LAST_SEEN: Sort = { id: "last", desc: true };

const feedKey = (r: FeedRow) => String(r.id);
const connectionKey = (c: Connection) => `${c.app}|${c.proto}|${c.incoming}|${c.remote_addr}|${c.remote_port}|${c.first_seen}`;
const isQuiet = (r: LiveFlow) => r.down_bps + r.up_bps === 0;

const FLOW_HEAD = ["Application", "Program file", "PID", "User", "Service", "Protocol", "Direction", "Host", "Address", "Country", "Port", "Usual use"];
const flowCells = (f: Flow): Cell[] => [
  f.app, f.exe_path, f.pid, f.user, f.service, f.proto, f.incoming ? "incoming" : "outgoing", f.domain, f.remote_addr, f.country, f.port, f.service_name];

function filter<T extends { incoming: boolean }>(rows: readonly T[], terms: readonly Term[], way: Way, fields: (row: T) => Searchable): readonly T[] {
  return terms.length === 0 && way === "all" ? rows
    : rows.filter((r) => (way === "all" || r.incoming === (way === "in")) && matches(fields(r), terms));
}

interface Fact { label: string; value: ReactNode; search?: string }

function Details({ title, text, facts, address, path, onSearch, onClose }: {
  title: string; text: string; facts: Fact[]; address: string; path?: string; onSearch: (text: string) => void; onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <aside className="nt-side" aria-label="Details of the connection" onKeyDown={(e) => { if (e.key === "Escape") onClose(); }}>
      <header>
        <AppMark name={title} />
        <div><h2 title={title}>{title}</h2>{path && <small title={path}>{path}</small>}</div>
        <button type="button" className="nt-close" aria-label="Close details" onClick={onClose}><Icon path="M6 6l12 12M18 6L6 18" /></button>
      </header>
      <div className="nt-side-body">
        <p className="nt-sentence">{text}</p>
        <div className="nt-actions">
          {path && <button type="button" className="nt-btn" onClick={() => openView("firewall", { app: path, action: "block" })}>Block app</button>}
          <button type="button" className="nt-btn" onClick={() => void navigator.clipboard.writeText(address).then(() => setCopied(true), () => setCopied(false))}>
            {copied ? "Address copied" : "Copy address"}
          </button>
        </div>
        <dl className="nt-facts">
          {facts.map((f) => (
            <div key={f.label}>
              <dt>{f.label}</dt>
              <dd>{f.value || "Unknown"}{f.search && f.value && (
                <button type="button" onClick={() => onSearch(f.search ?? "")} aria-label={`Show only this ${f.label.toLowerCase()}`} title="Show only these">
                  <Icon path="M3 5h18l-7 8v6l-4-2v-4L3 5Z" size={12} />
                </button>)}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </aside>
  );
}

const placeFacts = (r: Endpoint): Fact[] => [
  { label: "Host", value: r.domain, search: term("host", r.domain ?? "") },
  { label: "Address", value: r.remote_addr, search: term("host", r.remote_addr) },
  { label: "Country", value: r.country && <><Flag code={r.country} /> {countryName(r.country)}</>, search: term("country", r.country ?? "") },
];

function flowDetails(f: Flow, extra: Fact[]) {
  const port = portLabel(f.port, f.service_name);
  return {
    title: f.app, path: f.exe_path, address: f.remote_addr, text: sentence({ ...f, host: hostOf(f), port }),
    facts: [...placeFacts(f),
      { label: "Port", value: `${port}, ${f.proto.toUpperCase()}`, search: term("port", f.port) },
      { label: "Process", value: f.pid, search: term("pid", f.pid) },
      { label: "User", value: f.user, search: term("user", f.user) },
      { label: "Service", value: f.service, search: term("service", f.service) }, ...extra],
  };
}

interface ListProps { terms: readonly Term[]; way: Way; onSearch: (text: string) => void }

function NoRows({ loading, error, filtered, title, children }: { loading: boolean; error: string | null; filtered: boolean; title: string; children: ReactNode }) {
  if (error) return <Notice kind="error">{error}</Notice>;
  if (loading) return <Empty title="Loading" />;
  return filtered ? <Empty title="No connection matches">Change the search or show all directions.</Empty> : <Empty title={title}>{children}</Empty>;
}

function PauseButton({ paused, onChange }: { paused: boolean; onChange: (paused: boolean) => void }) {
  return (
    <button type="button" className="nt-btn" aria-pressed={paused} onClick={() => onChange(!paused)}>
      <Icon path={paused ? "M7 5l12 7-12 7V5Z" : "M8 5v14M16 5v14"} size={12} />{paused ? "Continue" : "Pause"}
    </button>
  );
}

function LiveList({ terms, way, onSearch }: ListProps) {
  const { data, error } = usePolled<Flows>("flows", {}, 1000);
  const [frozen, setFrozen] = useState<Flows | null>(null);
  const [open, setOpen] = useState<LiveFlow | null>(null);
  const memory = useRef(new Map<string, { row: LiveFlow; ts: number }>());
  const answer = frozen ?? data;
  const all = useMemo(() => (answer ? settle(memory.current, answer.flows, answer.ts, flowKey) : []), [answer]);
  const rows = useMemo(() => filter(all, terms, way, flowFields), [all, terms, way]);
  const sum = useMemo(() => rows.reduce((t, r) => ({ n: t.n + (isQuiet(r) ? 0 : 1), down: t.down + r.down_bps, up: t.up + r.up_bps }), { n: 0, down: 0, up: 0 }), [rows]);
  const openKey = open && flowKey(open);
  const now = open && (all.find((r) => flowKey(r) === openKey) ?? { ...open, down_bps: 0, up_bps: 0 });
  return (
    <div className="nt-split">
      <div className="nt-column">
        <Table label="Live connections" columns={LIVE_COLUMNS} rows={rows} rowKey={flowKey} firstSort={DOWN_FIRST} live={!frozen} dim={isQuiet}
          selected={openKey} onOpen={(r) => setOpen(flowKey(r) === openKey ? null : r)}>
          <NoRows loading={!answer} error={error} filtered={all.length > 0} title="Nothing is moving right now">
            Connections appear here as soon as they send or receive data.
          </NoRows>
        </Table>
        <footer className="nt-foot">
          <PauseButton paused={frozen !== null} onChange={(paused) => setFrozen(paused ? data : null)} />
          <span role={frozen ? "status" : undefined}>
            {frozen ? `Paused at ${formatTime(frozen.ts)}. ` : ""}{sum.n} active, {formatRate(sum.down)} down, {formatRate(sum.up)} up
            {answer?.truncated && ". Only the 2000 busiest are shown"}
          </span>
          <CsvButtons name="connections-live" disabled={rows.length === 0} rows={() => [
            [...FLOW_HEAD, "Download (bytes per second)", "Upload (bytes per second)"], ...rows.map((r) => [...flowCells(r), r.down_bps, r.up_bps])]} />
        </footer>
      </div>
      {now && <Details key={openKey} {...flowDetails(now, [{ label: "Download", value: formatRate(now.down_bps) }, { label: "Upload", value: formatRate(now.up_bps) }])}
        onSearch={onSearch} onClose={() => setOpen(null)} />}
    </div>
  );
}

function NewList({ terms, way, onSearch }: ListProps) {
  const { rows: all, error } = useFeed();
  const [frozen, setFrozen] = useState<readonly FeedRow[] | null>(null);
  const [open, setOpen] = useState<FeedRow | null>(null);
  const list = frozen ?? all;
  const rows = useMemo(() => filter(list ?? [], terms, way, flowFields), [list, terms, way]);
  const top = frozen?.[0];
  const waiting = frozen && all ? (top ? all.indexOf(top) : all.length) : 0;
  return (
    <div className="nt-split">
      <div className="nt-column">
        <Table label="New connections" columns={NEW_COLUMNS} rows={rows} rowKey={feedKey} firstSort={NEWEST}
          selected={open && feedKey(open)} onOpen={(r) => setOpen(open && feedKey(open) === feedKey(r) ? null : r)}>
          <NoRows loading={!list} error={error} filtered={(list?.length ?? 0) > 0} title="No new connections yet">
            Every connection that opens from now on appears here.
          </NoRows>
        </Table>
        <footer className="nt-foot">
          <PauseButton paused={frozen !== null} onChange={(paused) => setFrozen(paused ? all : null)} />
          <span>{frozen ? `Paused. ${waiting < 0 ? "Many" : waiting} new ${waiting === 1 ? "connection is" : "connections are"} waiting` : `${rows.length} connections, newest first`}</span>
          <CsvButtons name="connections-new" disabled={rows.length === 0} rows={() => [["Time", ...FLOW_HEAD], ...rows.map((r) => [csvTime(r.ts), ...flowCells(r)])]} />
        </footer>
      </div>
      {open && <Details key={feedKey(open)} {...flowDetails(open, [{ label: "Opened", value: formatDateTime(open.ts) }])} onSearch={onSearch} onClose={() => setOpen(null)} />}
    </div>
  );
}

function TodayList({ terms, way, onSearch }: ListProps) {
  // The rows have no path, but the service can pick the program by its path.
  const path = terms.find((t) => t.field === "app" && t.exact && !t.not && t.value.startsWith("/"));
  const { data, error } = usePolled<{ connections: Connection[] }>("connections", { app: path?.raw ?? null, limit: TODAY_LIMIT }, 5000);
  const [open, setOpen] = useState<Connection | null>(null);
  const all = data?.connections;
  const absent = missing(terms, ["user", "pid", "service"]);
  const rows = useMemo(() => filter(all ?? [], terms.filter((t) => t !== path), way, connectionFields), [all, terms, way, path]);
  const sum = useMemo(() => rows.reduce((t, r) => ({ down: t.down + r.bytes_down, up: t.up + r.bytes_up }), { down: 0, up: 0 }), [rows]);
  const key = open && connectionKey(open);
  const now = open && (all?.find((r) => connectionKey(r) === key) ?? open);
  return (
    <div className="nt-split">
      <div className="nt-column">
        {absent.length > 0 && <Notice kind="info">The list of today does not know the {absent.join(" and the ")}. Use Live or New for that.</Notice>}
        <Table label="Connections of today" columns={TODAY_COLUMNS} rows={rows} rowKey={connectionKey} firstSort={LAST_SEEN}
          selected={key} onOpen={(r) => setOpen(connectionKey(r) === key ? null : r)}>
          <NoRows loading={!data} error={error} filtered={(all?.length ?? 0) > 0} title="No connections today">Connections since midnight appear here.</NoRows>
        </Table>
        <footer className="nt-foot">
          <span>{rows.length} since midnight, {formatBytes(sum.down)} down, {formatBytes(sum.up)} up{all?.length === TODAY_LIMIT && `. Only the latest ${TODAY_LIMIT} are searched`}</span>
          <CsvButtons name={`connections-${formatDate(Date.now() / 1000)}`} disabled={rows.length === 0} rows={() => [
            ["Application", "Protocol", "Direction", "Host", "Host known from", "Address", "Country", "Network", "Port", "Usual use", "First seen", "Last seen", "Downloaded (bytes)", "Uploaded (bytes)"],
            ...rows.map((r): Cell[] => [r.app, r.proto, r.incoming ? "incoming" : "outgoing", r.domain, r.domain_source, r.remote_addr, r.country, r.organization,
              r.remote_port, r.service, csvTime(r.first_seen), csvTime(r.last_seen), r.bytes_down, r.bytes_up])]} />
        </footer>
      </div>
      {now && <Details key={key} title={now.app} address={now.remote_addr} onSearch={onSearch} onClose={() => setOpen(null)}
        text={sentence({ ...now, host: hostOf(now), port: portLabel(now.remote_port, now.service) })}
        facts={[...placeFacts(now),
          { label: "Network", value: now.organization, search: `"${(now.organization ?? "").replace(/"/g, "")}"` },
          { label: "Port", value: `${portLabel(now.remote_port, now.service)}, ${now.proto.toUpperCase()}`, search: term("port", now.remote_port) },
          { label: "First seen", value: formatDateTime(now.first_seen) }, { label: "Last seen", value: formatDateTime(now.last_seen) },
          { label: "Downloaded", value: formatBytes(now.bytes_down) }, { label: "Uploaded", value: formatBytes(now.bytes_up) }]} />}
    </div>
  );
}

const PAGES: Record<List, (props: ListProps) => ReactNode> = { live: LiveList, new: NewList, today: TodayList };

export default function Connections() {
  const [opening] = useState(() => openedWith("connections"));
  const [list, setList] = useState<List>(opening.list ?? "live");
  const [way, setWay] = useState<Way>(opening.way ?? "all");
  const [search, setSearch] = useState(opening.search ?? "");
  const terms = useMemo(() => parseSearch(search), [search]);
  const Page = PAGES[list];
  return (
    <div className="nt-view">
      <div className="nt-tools">
        <Segments label="List" value={list} options={LISTS} onChange={setList} />
        <Segments label="Direction" value={way} options={WAYS} onChange={setWay} />
        <Search label={HELP} placeholder="Search, or port:443 user:root" value={search} onChange={setSearch} />
      </div>
      <Page terms={terms} way={way} onSearch={setSearch} />
    </div>
  );
}
