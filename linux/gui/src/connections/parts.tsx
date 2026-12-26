// SPDX-License-Identifier: GPL-3.0-or-later
// What the lists of connections share.

import { useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { ExportButton, type Cell } from "../csv";
import { hostOf, matches, sentence, term, type Searchable, type Term } from "../flows";
import type { HostLabel } from "../hostLabel";
import { copyText } from "../manage/parts";
import { openView } from "../nav";
import { portLabel } from "../remote/portLabel";
import type { Column } from "../table";
import type { AppRow } from "../types";
import { AppMark, countryName, Empty, Flag, Icon, LabelLine, Notice } from "../ui";

export const WAYS = [
  { value: "all", label: "ALL", title: "All connections" },
  { value: "in", label: "IN", title: "Opened by other computers" },
  { value: "out", label: "OUT", title: "Opened by this computer" },
] as const;
export type Way = (typeof WAYS)[number]["value"];

export interface ListProps {
  terms: readonly Term[]; way: Way;
  /** Path of the only program to show. */
  app: string | null;
  apps: readonly AppRow[]; hints: ReadonlyMap<string, string>;
  onSearch: (text: string) => void;
  /** Places in the row of buttons for the number of rows and the export. */
  count: HTMLElement | null; tools: HTMLElement | null;
}

export function filterRows<T extends { incoming: boolean }>(rows: readonly T[], terms: readonly Term[], way: Way, fields: (row: T) => Searchable): readonly T[] {
  return terms.length === 0 && way === "all" ? rows
    : rows.filter((r) => (way === "all" || r.incoming === (way === "in")) && matches(fields(r), terms));
}

export function InTools({ list, text, name, rows, disabled }: { list: ListProps; text: string; name: string; rows: () => Cell[][]; disabled: boolean }) {
  return <>
    {list.count && createPortal(text, list.count)}
    {list.tools && createPortal(<ExportButton name={name} rows={rows} disabled={disabled} />, list.tools)}
  </>;
}

/** A connection of any list. */
export interface Endpoint {
  app: string; proto: string; incoming: boolean; remote_addr: string; domain: string | null; country: string | null;
}

export function HostText({ label }: { label: HostLabel }) {
  return <><LabelLine text={label.text} second={label.address} />{label.likely && <span className="cn-likely" title={label.note}>likely</span>}</>;
}

export function appColumn<T extends { app: string }>(path: (row: T) => string | null, hints: ReadonlyMap<string, string>): Column<T> {
  return {
    id: "app", label: "Application", width: "16%", sort: (r) => r.app, title: (r) => path(r) ?? r.app,
    cell: (r) => <span className="nt-name"><AppMark name={r.app} exePath={path(r) ?? undefined} size={16} /><LabelLine text={r.app} second={hints.get(path(r) ?? "")} /></span>,
  };
}

function CopyAddress({ address }: { address: string }) {
  const [copied, setCopied] = useState(false);
  return <button type="button" className="cn-copy" title={copied ? "Copied" : `Copy IP ${address}`} aria-label={copied ? "Copied" : `Copy IP ${address}`}
    onClick={(e) => { e.stopPropagation(); void copyText(address).then(() => setCopied(true), () => setCopied(false)); }} onPointerLeave={() => setCopied(false)}>{copied ? "✓" : "⧉"}</button>;
}

export function hostColumn<T extends Endpoint>(labelOf: (row: T) => HostLabel): Column<T> {
  return {
    id: "host", label: "Connected to", sort: (r) => labelOf(r).text, title: (r) => `${r.remote_addr}\n${r.incoming ? "The other computer opened this connection.\n" : ""}${labelOf(r).note}`,
    cell: (r) => <span className="nt-name">{r.incoming && <i className="nt-way" data-way="in">In</i>}<HostText label={labelOf(r)} /><CopyAddress address={r.remote_addr} /></span>,
  };
}

export function Country({ code, none }: { code: string | null; none: string }) {
  return code ? <span className="cn-country"><Flag code={code} />{code.toUpperCase()}</span> : <span className="quiet">{none}</span>;
}

export function countryColumn<T extends Endpoint>(labelOf: (row: T) => HostLabel): Column<T> {
  return {
    id: "country", label: "Country", width: "8.5%", from: 560, sort: (r) => r.country ?? "", title: (r) => (r.country ? countryName(r.country) : "Unknown or local"),
    cell: (r) => <Country code={r.country} none={labelOf(r).kind === "local" ? "local" : "-"} />,
  };
}

export function usedForColumn<T extends Endpoint>(port: (row: T) => number, usual: (row: T) => string | null, width = "20%"): Column<T> {
  const text = (r: T) => portLabel(port(r), r.proto, usual(r));
  return {
    id: "port", label: "Used for", width, narrow: "24%", sort: port,
    title: (r) => `${text(r).note}\nOn ${r.incoming ? "this computer" : "the other computer"}`,
    cell: (r) => <LabelLine text={text(r).text} second={text(r).port} />,
  };
}

export interface Fact { label: string; value: ReactNode; quiet?: string | null; search?: string; wide?: boolean }

/** Everything known about one connection, in the row below it. */
export function Details({ row, port, usual, path, label, facts, onSearch }: {
  row: Endpoint; port: number; usual: string | null; path: string | null; label: HostLabel; facts: Fact[]; onSearch: (text: string) => void;
}) {
  const local = label.kind === "local";
  const use = portLabel(port, row.proto, usual);
  const all: Fact[] = [
    { label: "Full name", value: row.domain ?? "Not known", search: row.domain ? term("host", row.domain) : undefined, wide: true },
    { label: "IP address", value: row.remote_addr, search: term("host", row.remote_addr) },
    { label: "Country", value: row.country ? countryName(row.country) : local ? "None, it is a local address" : "Not known", search: row.country ? term("country", row.country) : undefined },
    { label: "Used for", value: use.text, quiet: `${use.port ? `port ${use.port}, ` : ""}${row.proto.toUpperCase()}`, search: term("port", port) },
    ...facts,
    { label: "App file", value: path ?? "Not known", wide: true },
  ];
  return <>
    <p>{label.address && <strong>{label.text}. </strong>}{label.note} {sentence({ ...row, host: hostOf(row), port: String(port) })}</p>
    <dl>
      {all.map((f) => (
        <div key={f.label} data-wide={f.wide || undefined}>
          <dt>{f.label}</dt>
          <dd>{f.value}{f.quiet && <span className="quiet"> {f.quiet}</span>}{f.search && (
            <button type="button" className="cn-only" aria-label={`Show only this: ${f.label}`} title="Show only these" onClick={() => onSearch(f.search ?? "")}>
              <Icon path="M3 5h18l-7 8v6l-4-2v-4L3 5Z" size={11} /></button>)}</dd>
        </div>
      ))}
    </dl>
    {path?.startsWith("/") && <div className="cn-actions">
      <button type="button" className="nt-btn" onClick={() => openView("firewall", { app: path, action: "block" })}>Block app</button>
      <button type="button" className="nt-btn" onClick={() => openView("firewall", { app: path, action: "limit" })}>Limit speed</button>
    </div>}
  </>;
}

export function NoRows({ loading, error, filtered, title, children }: { loading: boolean; error: string | null; filtered: boolean; title: string; children: ReactNode }) {
  if (error) return <Notice kind="error">{error}</Notice>;
  if (loading) return <Empty title="Loading connections..." />;
  return filtered ? <Empty title="No connection matches">Change the search, the application or the direction.</Empty> : <Empty title={title}>{children}</Empty>;
}
