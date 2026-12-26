// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, type ReactNode } from "react";
import { CsvButtons } from "../csv";
import { formatBytes, formatRate } from "../format";
import { nameHints } from "../names";
import { Table, type Column } from "../table";
import { AppMark, Empty, Flag, LabelLine } from "../ui";

export interface GroupRow {
  key: string; label: string; detail?: string; country?: string | null; app?: boolean;
  down: number; up: number; count?: number; today?: number;
}

const total = (r: GroupRow) => r.down + r.up;
const rowKey = (r: GroupRow) => r.key;
const isQuiet = (r: GroupRow) => total(r) === 0;
const BUSIEST = { id: "total", desc: true };

/** Speeds (live) or amounts (history) per app, host and so on. */
export function GroupTable({ title, name, rows, live, selected, onOpen, search, empty, note }: {
  title: string; name: string; rows: readonly GroupRow[]; live: boolean; selected?: string | null; onOpen: (row: GroupRow) => void;
  search: string; empty: ReactNode; note: ReactNode;
}) {
  const wanted = search.trim().toLowerCase();
  const shown = useMemo(() => (wanted
    ? rows.filter((r) => `${r.label}\n${r.detail ?? ""}\n${r.key}`.toLowerCase().includes(wanted)) : rows), [rows, wanted]);
  const most = useMemo(() => rows.reduce((max, r) => Math.max(max, total(r)), 1), [rows]);
  const hints = useMemo(() => nameHints(rows.filter((r) => r.app).map((r) => ({ name: r.label, exe_path: r.key }))), [rows]);
  const hasCount = rows.some((r) => r.count !== undefined);
  const hasToday = rows.some((r) => r.today !== undefined);

  const columns = useMemo((): Column<GroupRow>[] => {
    const show = live ? formatRate : formatBytes;
    const all: Array<Column<GroupRow> | false> = [
      { id: "label", label: title, sort: (r) => r.label, title: (r) => (r.detail ? `${r.label}\n${r.detail}` : r.label), cell: (r) => (
        <span className="nt-name">
          {r.app && <AppMark name={r.label} exePath={r.key} />}<Flag code={r.country} /><LabelLine text={r.label} second={r.app ? hints.get(r.key) : r.detail} />
        </span>) },
      hasCount && { id: "count", label: "Connections", width: "104px", right: true, from: 560, sort: (r) => r.count ?? 0, cell: (r) => r.count ?? "" },
      { id: "down", label: "Down", width: "92px", right: true, sort: (r) => r.down, cell: (r) => show(r.down) },
      { id: "up", label: "Up", width: "92px", right: true, sort: (r) => r.up, cell: (r) => show(r.up) },
      { id: "total", label: "Total", width: "26%", from: 500, sort: total, cell: (r) => (
        <span className="nt-bar">
          <span aria-hidden="true"><i style={{ width: `${(r.down / most) * 100}%` }} /><i style={{ width: `${(r.up / most) * 100}%` }} /></span>
          <span>{show(total(r))}</span>
        </span>) },
      hasToday && { id: "today", label: "Today", width: "92px", right: true, from: 640, sort: (r) => r.today ?? 0, cell: (r) => formatBytes(r.today ?? 0) },
    ];
    return all.filter((c) => c !== false);
  }, [title, live, most, hints, hasCount, hasToday]);

  const unit = live ? "bytes per second" : "bytes";
  return (
    <>
      <Table label={`Traffic by ${title.toLowerCase()}`} columns={columns} rows={shown} rowKey={rowKey} firstSort={BUSIEST} onOpen={onOpen}
        selected={selected} live={live} dim={live ? isQuiet : undefined}>
        {wanted && rows.length > 0 ? <Empty title="Nothing matches your search">Clear the search field to see everything.</Empty> : empty}
      </Table>
      <footer className="nt-foot">
        <span>{note}</span>
        <CsvButtons name={`traffic-${name}`} disabled={shown.length === 0} rows={() => [
          [title, "Detail", "Country", `Download (${unit})`, `Upload (${unit})`],
          ...shown.map((r) => [r.label, r.detail, r.country, r.down, r.up]),
        ]} />
      </footer>
    </>
  );
}
