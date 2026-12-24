// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it, vi } from "vitest";
import { toCsv } from "./csv";
import { formatAgo, formatBytes, formatRate } from "./format";
import { addPoint, type LivePoint } from "./live";
import { answer } from "./sample/monitor";
import { keepOrder, sortRows, type Column } from "./table";
import { appBands, dayBars, hourBars, totalBands } from "./traffic/series";
import type { Breakdown, Live } from "./types";

vi.hoisted(() => { globalThis.location ??= { search: "" } as Location; });

it("writes sizes like the command line", () => {
  expect([0, 999, 1000, 1_500_000, 2_340_000_000, 5e15].map(formatBytes)).toEqual(["0 B", "999 B", "1.0 KB", "1.50 MB", "2.34 GB", "5000.00 TB"]);
  expect(formatRate(1234)).toBe("1.2 KB/s");
  expect([2, 30, 120, 7200, 86_400, 200_000].map((s) => formatAgo(1_000_000 - s, 1_000_000))).toEqual(["just now", "30 s ago", "2 min ago", "2 h ago", "1 day ago", "2 days ago"]);
});

it("keeps names from outside harmless in a CSV file", () => {
  expect(toCsv([["=cmd()", 'a "b", c', null, -5]])).toBe(`'=cmd(),"a ""b"", c",,-5\r\n`);
});

describe("tables", () => {
  const columns: Column<{ n: string; v: number }>[] = [{ id: "n", label: "", cell: () => "", sort: (r) => r.n }, { id: "v", label: "", cell: () => "", sort: (r) => r.v }];
  const rows = [{ n: "b10", v: 1 }, { n: "b9", v: 2 }, { n: "A", v: 2 }];
  it("sorts numbers and names, equal rows stay", () => {
    expect(sortRows(rows, columns, { id: "v", desc: true }).map((r) => r.n)).toEqual(["b9", "A", "b10"]);
    expect(sortRows(rows, columns, { id: "n", desc: false }).map((r) => r.n)).toEqual(["A", "b9", "b10"]);
  });
  it("holds the order under the pointer", () => {
    expect(keepOrder(rows, new Map([["A", 0], ["b10", 1]]), (r) => r.n).map((r) => r.n)).toEqual(["A", "b10", "b9"]);
  });
});

const tick = (ts: number, apps: Record<string, number> = { "/a": 10 }): Live => ({
  ts, dropped_events: 0, total_up_bps: 0, total_down_bps: Object.values(apps).reduce((a, b) => a + b, 0),
  apps: Object.entries(apps).map(([exe_path, down_bps]) => ({ exe_path, name: exe_path, down_bps, up_bps: 0 })),
});
const record = (ticks: Live[]) => ticks.reduce<readonly LivePoint[]>(addPoint, []);

describe("speeds in memory", () => {
  it("keeps one hour, ignores the same second and survives a clock that is set back", () => {
    const hour = record(Array.from({ length: 4000 }, (_, i) => tick(i + 1)));
    expect(hour).toHaveLength(3600);
    expect(addPoint(hour, tick(4000))).toBe(hour);
    expect(addPoint(hour, tick(100))).toHaveLength(1);
  });
  it("shows a gap after a silence", () => {
    const [down] = totalBands(record([tick(100), tick(101), tick(200)]), 300);
    expect(down.points.map((p) => p[1])).toEqual([10, 10, null, 10]);
  });
  it("adds the bands of apps up to the total", () => {
    const apps = Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`/bin/app${i}`, i + 1]));
    const bands = appBands(record([tick(100, apps), tick(101, apps)]), 300, "down");
    expect(bands.map((b) => b.name)).toEqual(["app7", "app6", "app5", "app4", "app3", "Others"]);
    expect(bands.reduce((sum, b) => sum + (b.points[0][1] ?? 0), 0)).toBe(36);
    expect(new Set(bands.map((b) => b.color)).size).toBe(6);
  });
});

it("fills hours and days without traffic", () => {
  const now = new Date(2026, 11, 24, 15, 20).getTime() / 1000;
  const at = (day: number, hour: number) => new Date(2026, 11, day, hour).getTime() / 1000;
  const answerOf = (by: "hour" | "day", ts: number): Breakdown => ({ from: 0, by, rows: [{ key: ts, label: "", bytes_down: 5, bytes_up: 6 }] });
  const hours = hourBars(answerOf("hour", at(24, 14)), now);
  expect(hours).toHaveLength(24);
  expect(hours[22]).toEqual({ label: "14:00", down: 5, up: 6 });
  const days = dayBars(answerOf("day", at(23, 0)), 7, now);
  expect(days.map((d) => d.down)).toEqual([0, 0, 0, 0, 0, 5, 0]);
});

it("has sample data for every request of these views", () => {
  for (const cmd of ["status", "live", "flows", "ports", "apps", "metrics"]) expect(answer(cmd, {}), cmd).toBeDefined();
  for (const by of ["hour", "day", "host", "country", "network", "port", "service", "user"]) {
    expect((answer("breakdown", { by, app: null, days: 7 }) as Breakdown).rows.length, by).toBeGreaterThan(0);
  }
  expect(answer("devices", {})).toBeUndefined();
});
