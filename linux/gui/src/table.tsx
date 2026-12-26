// SPDX-License-Identifier: GPL-3.0-or-later
// A sortable table that only draws the rows in sight, so that thousands stay smooth.

import { Fragment, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";

export interface Column<T> {
  id: string;
  label: string;
  /** Any CSS width. Without one the column gets the space that is left. */
  width?: string;
  /** The width while the table is narrower than 620 pixels. */
  narrow?: string;
  right?: boolean;
  /** Hidden while the table is narrower than this. */
  from?: number;
  cell: (row: T) => ReactNode;
  title?: (row: T) => string;
  /** Numbers start with the largest, texts with A. */
  sort?: (row: T) => string | number;
}

export interface Sort { id: string; desc: boolean }

const byText = new Intl.Collator("en", { numeric: true, sensitivity: "base" });

/** Rows that are equal keep the order they came in. */
export function sortRows<T>(rows: readonly T[], columns: readonly Column<T>[], sort: Sort): T[] {
  const value = columns.find((c) => c.id === sort.id)?.sort;
  if (!value) return [...rows];
  const sign = sort.desc ? -1 : 1;
  return rows.map((row) => ({ row, at: value(row) }))
    .sort((a, b) => sign * (typeof a.at === "number" && typeof b.at === "number" ? a.at - b.at : byText.compare(String(a.at), String(b.at))))
    .map((r) => r.row);
}

/** Known rows stay where they were, new ones come last. */
export function keepOrder<T>(rows: readonly T[], places: ReadonlyMap<string, number>, key: (row: T) => string): T[] {
  return rows.map((row) => ({ row, at: places.get(key(row)) ?? Number.MAX_SAFE_INTEGER })).sort((a, b) => a.at - b.at).map((r) => r.row);
}

const ROW = 30;
const HEAD = 30;
const NARROW = 620;
const SPARE = 16;
/** Rows do not move away under a pointer that is about to click. */
const HOLD_MS = 2500;

export function Table<T>({ label, columns, rows, rowKey, firstSort, onOpen, selected, detail, dim, live = false, children }: {
  label: string;
  columns: readonly Column<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  firstSort: Sort;
  onOpen?: (row: T) => void;
  selected?: string | null;
  /** What stands below the selected row. */
  detail?: (row: T) => ReactNode;
  dim?: (row: T) => boolean;
  /** The values change all the time. */
  live?: boolean;
  /** Shown when there are no rows. */
  children: ReactNode;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [first, setFirst] = useState(0);
  const [size, setSize] = useState({ width: 0, height: 600 });
  const [sort, setSort] = useState(firstSort);
  const heldUntil = useRef(0);
  const detailRow = useRef<HTMLTableRowElement>(null);
  const [detailHeight, setDetailHeight] = useState(0);
  const places = useRef<{ sort: Sort; at: Map<string, number> }>({ sort, at: new Map() });

  useLayoutEffect(() => {
    const element = box.current;
    if (!element) return;
    const measure = () => setSize({ width: element.clientWidth, height: element.clientHeight });
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const shown = columns.filter((c) => !c.from || size.width >= c.from);
  const ordered = useMemo(() => {
    const sorted = sortRows(rows, columns, sort);
    return live && performance.now() < heldUntil.current && places.current.sort === sort
      ? keepOrder(sorted, places.current.at, rowKey) : sorted;
  }, [rows, columns, sort, live, rowKey]);
  useLayoutEffect(() => {
    if (live) places.current = { sort, at: new Map(ordered.map((row, i) => [rowKey(row), i])) };
  }, [ordered, sort, live, rowKey]);

  const count = Math.ceil(size.height / ROW) + 2 * SPARE;
  const start = Math.max(0, Math.min(first - SPARE, ordered.length - count));
  const visible = ordered.slice(start, start + count);
  const after = ordered.length - start - visible.length;
  const seen = new Map<string, number>();
  // The details scroll out of sight together with their row, but keep their place.
  const at = detail && selected ? ordered.findIndex((row) => rowKey(row) === selected) : -1;
  const above = start * ROW + (at >= 0 && at < start ? detailHeight : 0);
  const below = after * ROW + (at >= start + visible.length ? detailHeight : 0);
  const inSight = at >= start && at < start + visible.length;
  useLayoutEffect(() => {
    const element = detailRow.current;
    if (!inSight || !element) return;
    const observer = new ResizeObserver(() => { if (element.offsetHeight) setDetailHeight(element.offsetHeight); });
    observer.observe(element);
    return () => observer.disconnect();
  }, [inSight, selected]);

  const sortBy = (column: Column<T>) => {
    const number = rows.length > 0 && typeof column.sort?.(rows[0]) === "number";
    setSort((old) => (old.id === column.id ? { id: old.id, desc: !old.desc } : { id: column.id, desc: number }));
  };

  return (
    <div ref={box} className="nt-scroll" tabIndex={rows.length ? 0 : -1} role="region" aria-label={label}
      onScroll={(e) => setFirst(Math.floor(e.currentTarget.scrollTop / ROW))}>
      <table className="nt-table" aria-rowcount={ordered.length + 1} style={{ scrollPaddingTop: HEAD }}>
        <colgroup>{shown.map((c) => <col key={c.id} style={{ width: (size.width < NARROW && c.narrow) || c.width }} />)}</colgroup>
        <thead>
          <tr>
            {shown.map((c) => (
              <th key={c.id} scope="col" data-right={c.right || undefined}
                aria-sort={sort.id === c.id ? (sort.desc ? "descending" : "ascending") : undefined}>
                {c.sort ? <button type="button" onClick={() => sortBy(c)}>{c.label}</button> : c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody onPointerMove={live ? () => { heldUntil.current = performance.now() + HOLD_MS; } : undefined}
          onPointerLeave={() => { heldUntil.current = 0; }}>
          {start > 0 && <tr aria-hidden="true" className="nt-space"><td colSpan={shown.length} style={{ height: above }} /></tr>}
          {visible.map((row, i) => {
            const id = rowKey(row);
            const copies = seen.get(id) ?? 0;
            seen.set(id, copies + 1);
            const opened = detail !== undefined && selected === id && copies === 0;
            return (
              <Fragment key={copies ? `${id}#${copies}` : id}>
              <tr aria-rowindex={start + i + 2} data-dim={dim?.(row) || undefined}
                data-selected={selected === id || undefined} data-open={onOpen ? "" : undefined} onClick={onOpen && (() => onOpen(row))}>
                {shown.map((c, n) => (
                  <td key={c.id} data-right={c.right || undefined} title={c.title?.(row)}>
                    {/* The button is for the keyboard. Its click reaches the row. */}
                    {n === 0 && onOpen ? <button type="button" className="nt-open" aria-expanded={detail && opened}>{detail && <span className="nt-turn" aria-hidden="true">{opened ? "▾" : "▸"}</span>}{c.cell(row)}</button> : c.cell(row)}
                  </td>
                ))}
              </tr>
              {opened && <tr ref={detailRow} className="nt-detail"><td colSpan={shown.length} className="conn-details">{detail(row)}</td></tr>}
              </Fragment>
            );
          })}
          {after > 0 && <tr aria-hidden="true" className="nt-space"><td colSpan={shown.length} style={{ height: below }} /></tr>}
        </tbody>
      </table>
      {rows.length === 0 && children}
    </div>
  );
}
