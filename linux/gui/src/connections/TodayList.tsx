// SPDX-License-Identifier: GPL-3.0-or-later

import { Fragment, useCallback, useMemo, useState, type ReactNode } from "react";
import { usePolled } from "../api";
import { csvTime, CsvButtons, type Cell } from "../csv";
import { connectionFields, groupConnections, missing, type ConnectionGroup, type GroupOfConnections } from "../flows";
import { formatBytes, formatDate, formatDateTime, formatTime } from "../format";
import { hostGroupLabel, hostLabel, ownerName, type HostLabel, type Lan } from "../hostLabel";
import { useLan } from "../hosts";
import { portLabel } from "../remote/portLabel";
import { Table, type Column, type Sort } from "../table";
import type { Connection } from "../types";
import { countryName, LabelLine, Notice } from "../ui";
import { appColumn, Country, countryColumn, Details, filterRows, hostColumn, HostText, InTools, NoRows, usedForColumn, type ListProps } from "./parts";

const LIMIT = 5000;
const LAST_SEEN: Sort = { id: "last", desc: true };
const keyOf = (c: Connection) => `${c.app}|${c.proto}|${c.incoming}|${c.remote_addr}|${c.remote_port}|${c.first_seen}`;

const HEAD = ["Application", "Protocol", "Direction", "Host", "Host known from", "Address", "Country", "Network", "Port", "Usual use", "First seen", "Last seen", "Downloaded (bytes)", "Uploaded (bytes)"];
const cells = (r: Connection): Cell[] => [r.app, r.proto, r.incoming ? "incoming" : "outgoing", r.domain, r.domain_source, r.remote_addr, r.country, r.organization,
  r.remote_port, r.service, csvTime(r.first_seen), csvTime(r.last_seen), r.bytes_down, r.bytes_up];

function groupLabel(by: ConnectionGroup, { key, rows: [first] }: GroupOfConnections, lan: Lan | null): { content: ReactNode; text: string; title: string } {
  if (by === "host") {
    const label = first.domain ? hostLabel({ ...first, asn_org: first.organization }, lan) : hostGroupLabel(key, first.organization, lan);
    return { content: <HostText label={label} />, text: label.text, title: `${key}\n${label.note}` };
  }
  const line = (text: string, second?: string | null, title = text) => ({ content: <LabelLine text={text} second={second} />, text, title });
  if (by === "country") return line(countryName(key));
  if (by === "port") {
    const port = portLabel(Number(key), null, first.service);
    return line(port.text, port.port, port.note);
  }
  if (by === "protocol") return line(key.toUpperCase());
  const owner = ownerName(key);
  return line(owner ?? "Local network or unknown owner", owner && owner !== key ? key : null, key || "Not known");
}

const PAGE = 200;
const CHILDREN = 50;

function Groups({ by, groups, lan, labelOf, details, onAll }: {
  by: ConnectionGroup; groups: GroupOfConnections[]; lan: Lan | null; labelOf: (c: Connection) => HostLabel; details: (c: Connection) => ReactNode; onAll: (search: string) => void;
}) {
  const [most, setMost] = useState(PAGE);
  const [open, setOpen] = useState<string | null>(null);
  const [row, setRow] = useState<string | null>(null);
  return <div className="nt-scroll" tabIndex={0} role="region" aria-label={`Connections of today by ${by}`}>
    <table className="nt-table">
      <colgroup><col /><col style={{ width: "22%" }} /><col style={{ width: "14%" }} /><col style={{ width: "16%" }} /></colgroup>
      <thead><tr><th scope="col">Group</th><th scope="col">Country</th><th scope="col">Connections</th><th scope="col" data-right>Total bytes</th></tr></thead>
      <tbody>{groups.slice(0, most).map((group) => {
        const label = groupLabel(by, group, lan);
        const opened = open === group.key;
        return <Fragment key={group.key}>
          <tr data-open="" onClick={() => setOpen(opened ? null : group.key)}>
            <td title={label.title}><button type="button" className="conn-toggle" aria-expanded={opened}><span className="nt-turn" aria-hidden="true">{opened ? "▾" : "▸"}</span>{label.content}</button></td>
            <td>{by === "host" || by === "country" ? <Country code={group.rows[0].country} none={by === "host" && labelOf(group.rows[0]).kind === "local" ? "local" : "-"} /> : <span className="quiet">-</span>}</td>
            <td>{group.rows.length}</td>
            <td data-right>{formatBytes(group.bytes)}</td>
          </tr>
          {opened && group.rows.slice(0, CHILDREN).map((c) => {
            const key = keyOf(c);
            const port = portLabel(c.remote_port, c.proto, c.service);
            return <Fragment key={key}>
              <tr className="cn-child" data-open="" onClick={() => setRow(row === key ? null : key)}>
                <td><button type="button" className="conn-toggle" aria-expanded={row === key}><span className="nt-turn" aria-hidden="true">{row === key ? "▾" : "▸"}</span>
                  <span className="cn-app">{c.app}</span><span aria-hidden="true">{c.incoming ? "←" : "→"}</span><HostText label={labelOf(c)} /></button></td>
                <td title={port.note}><LabelLine text={port.text} second={port.port} /></td>
                <td className="quiet">{formatTime(c.last_seen)}</td>
                <td data-right>{formatBytes(c.bytes_down + c.bytes_up)}</td>
              </tr>
              {row === key && <tr className="nt-detail"><td colSpan={4} className="conn-details">{details(c)}</td></tr>}
            </Fragment>;
          })}
          {opened && group.rows.length > CHILDREN && <tr className="cn-child"><td colSpan={4}>
            {group.search ? <button type="button" className="tr-more" onClick={() => onAll(group.search ?? "")}>Show all {group.rows.length}</button> : `And ${group.rows.length - CHILDREN} more.`}</td></tr>}
        </Fragment>;
      })}</tbody>
    </table>
    {groups.length > most && <button type="button" className="tr-more" onClick={() => setMost(most + PAGE)}>Show more groups</button>}
  </div>;
}

export function TodayList(props: ListProps & { by: ConnectionGroup | null; onAll: (search: string) => void }) {
  const { terms, way, app, apps, hints, by, onSearch, onAll } = props;
  // The rows have no path, but the service can pick the program by its path.
  const path = app ?? terms.find((t) => t.field === "app" && t.exact && !t.not && t.value.startsWith("/"))?.raw ?? null;
  const { data, error } = usePolled<{ connections: Connection[] }>("connections", { app: path, limit: LIMIT }, 5000);
  const lan = useLan();
  const [open, setOpen] = useState<string | null>(null);
  const all = data?.connections;
  const absent = missing(terms, ["user", "pid", "service"]);
  const rows = useMemo(() => filterRows(all ?? [], terms.filter((t) => t.raw !== path), way, connectionFields), [all, terms, way, path]);
  const groups = useMemo(() => (by ? groupConnections(rows, by) : []), [rows, by]);
  const sum = useMemo(() => rows.reduce((t, r) => ({ down: t.down + r.bytes_down, up: t.up + r.bytes_up }), { down: 0, up: 0 }), [rows]);

  const labelOf = useCallback((c: Connection) => hostLabel({ ...c, asn_org: c.organization }, lan), [lan]);
  /** Only when it is certain: two programs can have the same name. */
  const pathOf = useMemo(() => {
    const byName = new Map<string, string | null>();
    for (const a of apps) byName.set(a.name, byName.has(a.name) ? null : a.exe_path);
    return (c: Connection) => path ?? byName.get(c.app) ?? null;
  }, [apps, path]);
  const columns = useMemo((): Column<Connection>[] => {
    const network = (c: Connection) => ownerName(c.organization) ?? (labelOf(c).kind === "local" ? "Local network" : "Unknown");
    return [
      appColumn(pathOf, hints), hostColumn(labelOf), countryColumn(labelOf),
      { id: "org", label: "Network", width: "12%", from: 860, sort: network, title: (r) => r.organization ?? network(r), cell: (r) => <span className="quiet">{network(r)}</span> },
      usedForColumn((r) => r.remote_port, (r) => r.service, "19%"),
      { id: "last", label: "Time", width: "72px", sort: (r) => r.last_seen, title: (r) => formatDateTime(r.last_seen), cell: (r) => <span className="quiet">{formatTime(r.last_seen)}</span> },
      { id: "down", label: "Download", width: "88px", right: true, sort: (r) => r.bytes_down, cell: (r) => formatBytes(r.bytes_down) },
      { id: "up", label: "Upload", width: "88px", right: true, sort: (r) => r.bytes_up, cell: (r) => formatBytes(r.bytes_up) },
    ];
  }, [labelOf, pathOf, hints]);

  const details = (c: Connection) => {
    const label = labelOf(c);
    const owner = ownerName(c.organization);
    return <Details row={c} port={c.remote_port} usual={c.service} path={pathOf(c)} label={label} onSearch={(text) => (by ? onAll(text) : onSearch(text))} facts={[
      { label: "Owner of the address", value: owner ?? (label.kind === "local" ? "None, it is a local address" : "Not known"), quiet: owner !== c.organization ? c.organization : null,
        search: c.organization ? `"${c.organization.replace(/"/g, "")}"` : undefined },
      { label: "Received and sent", value: `${formatBytes(c.bytes_down)}, ${formatBytes(c.bytes_up)}` },
      { label: "First and last seen today", value: `${formatDateTime(c.first_seen)} to ${formatDateTime(c.last_seen)}`, wide: true },
    ]} />;
  };
  const table = () => (by ? [["Group", "Connections", "Total (bytes)"], ...groups.map((g): Cell[] => [groupLabel(by, g, lan).text, g.rows.length, g.bytes])] : [HEAD, ...rows.map(cells)]);
  const file = `connections-${by ? `${by}-` : ""}${formatDate(Date.now() / 1000)}`;
  const none = <NoRows loading={!data} error={error} filtered={(all?.length ?? 0) > 0} title="No connections today">Connections since midnight appear here.</NoRows>;

  return <>
    <InTools list={props} text={data ? `${rows.length} today` : "Loading..."} name={file} rows={table} disabled={rows.length === 0} />
    {error && data && <Notice kind="warning">{error}</Notice>}
    {absent.length > 0 && <Notice kind="info">The connections of today do not know the {absent.join(" and the ")}. Use Live or New for that.</Notice>}
    {by ? (groups.length ? <Groups key={by} by={by} groups={groups} lan={lan} labelOf={labelOf} details={details} onAll={onAll} /> : <div className="nt-scroll">{none}</div>)
      : <Table label="Connections of today" columns={columns} rows={rows} rowKey={keyOf} firstSort={LAST_SEEN}
        selected={open} onOpen={(r) => setOpen(keyOf(r) === open ? null : keyOf(r))} detail={details}>{none}</Table>}
    <footer className="nt-foot">
      <span>Since midnight ↓ {formatBytes(sum.down)} ↑ {formatBytes(sum.up)}{all?.length === LIMIT && `. Only the latest ${LIMIT} are searched`}</span>
      <CsvButtons copyOnly name={file} disabled={rows.length === 0} rows={table} />
    </footer>
  </>;
}
