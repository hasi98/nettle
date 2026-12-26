// SPDX-License-Identifier: GPL-3.0-or-later
// Connections that move data now, and connections at the moment they open. Only Linux has these.

import { useCallback, useMemo, useRef, useState } from "react";
import { usePolled } from "../api";
import { csvTime, CsvButtons, type Cell } from "../csv";
import { flowFields, flowKey, settle, term, type FeedRow } from "../flows";
import { formatDateTime, formatRate, formatTime } from "../format";
import { hostLabel, type HostLabel } from "../hostLabel";
import { useHostFacts, useLan } from "../hosts";
import { Table, type Column, type Sort } from "../table";
import type { Flow, Flows, LiveFlow } from "../types";
import { Icon } from "../ui";
import { useFeed } from "../useFeed";
import { appColumn, countryColumn, Details, filterRows, hostColumn, InTools, NoRows, usedForColumn, type Fact, type ListProps } from "./parts";

const DOWN_FIRST: Sort = { id: "down", desc: true };
const NEWEST: Sort = { id: "ts", desc: true };
const feedKey = (r: FeedRow) => String(r.id);
const isQuiet = (r: LiveFlow) => r.down_bps + r.up_bps === 0;

const FLOW_HEAD = ["Application", "Program file", "PID", "User", "Service", "Protocol", "Direction", "Host", "Address", "Country", "Port", "Usual use"];
const flowCells = (f: Flow): Cell[] => [
  f.app, f.exe_path, f.pid, f.user, f.service, f.proto, f.incoming ? "incoming" : "outgoing", f.domain, f.remote_addr, f.country, f.port, f.service_name];

/** Flows have no owner of the address. The connections of today often know it. */
function useLabels(): (flow: Flow) => HostLabel {
  const lan = useLan();
  const facts = useHostFacts(null);
  return useCallback((flow) => {
    const known = facts.get(flow.domain ?? flow.remote_addr);
    return hostLabel({ remote_addr: flow.remote_addr, domain: flow.domain, domain_source: known?.likely ? "reverse-dns" : null, asn_org: known?.organization }, lan);
  }, [lan, facts]);
}

function flowColumns<T extends Flow>(labelOf: (flow: Flow) => HostLabel, hints: ReadonlyMap<string, string>): Column<T>[] {
  return [
    appColumn((r) => r.exe_path, hints), hostColumn(labelOf), countryColumn(labelOf), usedForColumn((r) => r.port, (r) => r.service_name, "17%"),
    { id: "pid", label: "PID", width: "60px", right: true, from: 1000, sort: (r) => r.pid, cell: (r) => r.pid },
    { id: "user", label: "User", width: "8%", from: 660, sort: (r) => r.user, title: (r) => r.user, cell: (r) => r.user },
    { id: "service", label: "Service", width: "11%", from: 740, sort: (r) => r.service, title: (r) => r.service, cell: (r) => r.service },
  ];
}

const LIVE_ENDS: Column<LiveFlow>[] = [
  { id: "down", label: "Download", width: "88px", right: true, sort: (r) => r.down_bps, cell: (r) => formatRate(r.down_bps) },
  { id: "up", label: "Upload", width: "88px", right: true, sort: (r) => r.up_bps, cell: (r) => formatRate(r.up_bps) },
];
const NEW_ENDS: Column<FeedRow>[] = [
  { id: "ts", label: "Time", width: "78px", right: true, sort: (r) => r.ts, title: (r) => formatDateTime(r.ts), cell: (r) => <span className="quiet">{formatTime(r.ts)}</span> },
];

function FlowDetails({ flow, label, facts, onSearch }: { flow: Flow; label: HostLabel; facts: Fact[]; onSearch: (text: string) => void }) {
  return <Details row={flow} port={flow.port} usual={flow.service_name} path={flow.exe_path} label={label} onSearch={onSearch} facts={[
    { label: "Process", value: flow.pid, search: term("pid", flow.pid) }, { label: "User", value: flow.user, search: term("user", flow.user) },
    { label: "Service", value: flow.service || "Not known", search: flow.service ? term("service", flow.service) : undefined }, ...facts]} />;
}

function PauseButton({ paused, onChange }: { paused: boolean; onChange: (paused: boolean) => void }) {
  return (
    <button type="button" className="nt-btn" aria-pressed={paused} onClick={() => onChange(!paused)}>
      <Icon path={paused ? "M7 5l12 7-12 7V5Z" : "M8 5v14M16 5v14"} size={12} />{paused ? "Continue" : "Pause"}
    </button>
  );
}

export function LiveList(props: ListProps) {
  const { terms, way, app, hints, onSearch } = props;
  const { data, error } = usePolled<Flows>("flows", {}, 1000);
  const [frozen, setFrozen] = useState<Flows | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const memory = useRef(new Map<string, { row: LiveFlow; ts: number }>());
  const labelOf = useLabels();
  const columns = useMemo(() => [...flowColumns<LiveFlow>(labelOf, hints), ...LIVE_ENDS], [labelOf, hints]);
  const answer = frozen ?? data;
  const all = useMemo(() => (answer ? settle(memory.current, answer.flows, answer.ts, flowKey) : []), [answer]);
  const rows = useMemo(() => filterRows(app ? all.filter((f) => f.exe_path === app) : all, terms, way, flowFields), [all, terms, way, app]);
  const sum = useMemo(() => rows.reduce((t, r) => ({ n: t.n + (isQuiet(r) ? 0 : 1), down: t.down + r.down_bps, up: t.up + r.up_bps }), { n: 0, down: 0, up: 0 }), [rows]);
  const table = () => [[...FLOW_HEAD, "Download (bytes per second)", "Upload (bytes per second)"], ...rows.map((r) => [...flowCells(r), r.down_bps, r.up_bps])];
  return <>
    <InTools list={props} text={`${sum.n} active`} name="connections-live" rows={table} disabled={rows.length === 0} />
    <Table label="Live connections" columns={columns} rows={rows} rowKey={flowKey} firstSort={DOWN_FIRST} live={!frozen} dim={isQuiet}
      selected={open} onOpen={(r) => setOpen(flowKey(r) === open ? null : flowKey(r))}
      detail={(r) => <FlowDetails flow={r} label={labelOf(r)} onSearch={onSearch} facts={[]} />}>
      <NoRows loading={!answer} error={error} filtered={all.length > 0} title="Nothing is moving right now">Connections appear here as soon as they send or receive data.</NoRows>
    </Table>
    <footer className="nt-foot">
      <PauseButton paused={frozen !== null} onChange={(paused) => setFrozen(paused ? data : null)} />
      <span role={frozen ? "status" : undefined}>
        {frozen ? `Paused at ${formatTime(frozen.ts)}. ` : ""}↓ {formatRate(sum.down)} ↑ {formatRate(sum.up)}{answer?.truncated && ". Only the 2000 busiest are shown"}
      </span>
      <CsvButtons copyOnly name="connections-live" disabled={rows.length === 0} rows={table} />
    </footer>
  </>;
}

export function NewList(props: ListProps) {
  const { terms, way, app, hints, onSearch } = props;
  const { rows: all, error } = useFeed();
  const [frozen, setFrozen] = useState<readonly FeedRow[] | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const labelOf = useLabels();
  const columns = useMemo(() => [...flowColumns<FeedRow>(labelOf, hints), ...NEW_ENDS], [labelOf, hints]);
  const list = frozen ?? all;
  const rows = useMemo(() => filterRows(app ? (list ?? []).filter((f) => f.exe_path === app) : list ?? [], terms, way, flowFields), [list, terms, way, app]);
  const top = frozen?.[0];
  const waiting = frozen && all ? (top ? all.indexOf(top) : all.length) : 0;
  const table = () => [["Time", ...FLOW_HEAD], ...rows.map((r) => [csvTime(r.ts), ...flowCells(r)])];
  return <>
    <InTools list={props} text={`${rows.length} new`} name="connections-new" rows={table} disabled={rows.length === 0} />
    <Table label="New connections" columns={columns} rows={rows} rowKey={feedKey} firstSort={NEWEST}
      selected={open} onOpen={(r) => setOpen(feedKey(r) === open ? null : feedKey(r))}
      detail={(r) => <FlowDetails flow={r} label={labelOf(r)} onSearch={onSearch} facts={[{ label: "Opened", value: formatDateTime(r.ts) }]} />}>
      <NoRows loading={!list} error={error} filtered={(list?.length ?? 0) > 0} title="No new connections yet">Every connection that opens from now on appears here.</NoRows>
    </Table>
    <footer className="nt-foot">
      <PauseButton paused={frozen !== null} onChange={(paused) => setFrozen(paused ? all : null)} />
      <span>{frozen ? `Paused. ${waiting < 0 ? "Many" : waiting} new ${waiting === 1 ? "connection is" : "connections are"} waiting` : "Newest first, since the app was opened"}</span>
      <CsvButtons copyOnly name="connections-new" disabled={rows.length === 0} rows={table} />
    </footer>
  </>;
}
