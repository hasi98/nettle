// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { addPoint, type LivePoint } from "../live";
import type { Alert, History, Live } from "../types";
import { alertMarks } from "./marks";
import { appSums, historyTrack, layers, totalTrack, trailTrack, withTicks, type Track } from "./track";

const tick = (ts: number, apps: Record<string, number>): Live => ({
  ts, dropped_events: 0, total_up_bps: 0, total_down_bps: 0,
  apps: Object.entries(apps).map(([exe_path, down_bps]) => ({ exe_path, name: exe_path.slice(5), down_bps, up_bps: 1 })),
});
const trailOf = (...ticks: Live[]) => ticks.reduce<readonly LivePoint[]>(addPoint, []);
const hour = (points: Record<string, History["series"][number]["points"]>, from = 6000, to = 6270): History => ({
  from, to, resolution: "1m", bucket_secs: 60, series: Object.entries(points).map(([exe_path, p]) => ({ name: exe_path.slice(5), exe_path, points: p })),
});
const down = (track: Track, path: string) => track.apps.find((a) => a.path === path)?.down;

describe("history", () => {
  it("fills the minutes that the service leaves out", () => {
    const track = historyTrack(hour({ "/bin/a": [[6060, 600, 60], [6240, 90, 0]], "/bin/b": [[6120, 60, 0]] }));
    expect(track.starts).toEqual([6000, 6060, 6120, 6180, 6240]);
    expect(down(track, "/bin/a")).toEqual([0, 600, 0, 0, 90]);
    expect(down(track, "/bin/b")).toEqual([0, 0, 60, 0, 0]);
  });
  it("keeps hours that start at half past", () => {
    expect(historyTrack({ from: 0, to: 7200, resolution: "1h", bucket_secs: 3600, series: [{ name: "a", exe_path: "/a", points: [[5400, 1, 1]] }] }).starts)
      .toEqual([-1800, 1800, 5400]);
  });
  it("uses the days of this time zone, also around a clock change", () => {
    const midnight = (day: number) => new Date(2026, 2, day).getTime() / 1000;
    const track = historyTrack({ from: midnight(27) + 50_000, to: midnight(31) + 100, resolution: "1d", bucket_secs: 86_400, series: [{ name: "a", exe_path: "/a", points: [[midnight(29), 5, 0]] }] });
    expect(track.starts).toEqual([27, 28, 29, 30, 31].map(midnight));
    expect(down(track, "/a")).toEqual([0, 0, 5, 0, 0]);
  });
  it("is empty without traffic, but not without time", () => {
    const track = historyTrack(hour({}));
    expect(track.starts).toHaveLength(5);
    expect(appSums(track)).toEqual([]);
    expect(layers(track, "down")).toEqual([]);
  });
});

describe("live seconds on top of the history", () => {
  const base = historyTrack(hour({ "/bin/a": [[6000, 6000, 0], [6240, 300, 0]] }));
  it("adds only what is newer, in the right minute", () => {
    const track = withTicks(base, trailOf(tick(6269, { "/bin/a": 999 }), tick(6270, { "/bin/a": 999 }), tick(6271, { "/bin/a": 10 }), tick(6300, { "/bin/a": 7, "/bin/new": 3 })));
    expect(track.to).toBe(6300);
    expect(track.from).toBe(6030);
    expect(track.starts).toEqual([6000, 6060, 6120, 6180, 6240, 6300]);
    expect(down(track, "/bin/a")).toEqual([6000, 0, 0, 0, 310, 7]);
    expect(down(track, "/bin/new")).toEqual([0, 0, 0, 0, 0, 3]);
    expect(down(base, "/bin/a")).toEqual([6000, 0, 0, 0, 300]);
  });
  it("lets old minutes go, and changes nothing without new seconds", () => {
    expect(withTicks(base, trailOf(tick(6400, { "/bin/a": 1 }))).starts[0]).toBe(6120);
    expect(withTicks(base, trailOf(tick(6270, { "/bin/a": 1 })))).toBe(base);
  });
  it("divides the running minute by the time it has lasted", () => {
    const [layer] = layers(base, "down");
    expect(layer.points[0]).toEqual([6_000_000, 100]);
    expect(layer.points.slice(-2)).toEqual([[6_240_000, 10], [6_270_000, 10]]);
  });
});

describe("layers", () => {
  const apps = Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`/bin/app${i}`, i + 1]));
  it("stacks the five biggest and the rest up to the total", () => {
    const stack = layers(trailTrack(trailOf(tick(100, apps), tick(101, apps)), 300), "down");
    expect(stack.map((l) => l.name)).toEqual(["app7", "app6", "app5", "app4", "app3", "Other"]);
    expect(stack.reduce((sum, l) => sum + (l.points[0][1] ?? 0), 0)).toBe(36);
    expect(new Set(stack.map((l) => l.color)).size).toBe(6);
  });
  it("keeps programs with one name apart", () => {
    const track = historyTrack(hour({ "/bin/x": [[6000, 60, 0]], "/opt/x": [[6000, 30, 0]] }));
    expect(layers(track, "down").map((l) => l.path)).toEqual(["/bin/x", "/opt/x"]);
  });
  it("shows a gap when nothing was recorded, and only the chosen program", () => {
    const trail = trailOf(tick(100, apps), tick(101, apps), tick(200, apps));
    const [layer] = layers(trailTrack(trail, 300, "/bin/app2"), "down");
    expect(layer.points.map((p) => p[1])).toEqual([3, 3, null, 3]);
    expect(trailTrack(trail, 50).starts).toEqual([200]);
  });
});

it("draws one layer from the sums of an older service", () => {
  const track = totalTrack({ from: 0, by: "hour", rows: [{ key: 0, label: "", bytes_down: 9, bytes_up: 1 }, { key: 7200, label: "", bytes_down: 3600, bytes_up: 0 }] }, 3600, 10_800, 3600, "All programs");
  expect(track.starts).toEqual([3600, 7200, 10_800]);
  expect(appSums(track)).toEqual([{ name: "All programs", path: "", down: 3600, up: 0 }]);
});

it("puts alerts that are close together in one mark", () => {
  const alert = (id: number, created_at: number, severity: Alert["severity"], kind: Alert["kind"] = "spike") => ({ id, created_at, severity, kind, title: `t${id}` }) as Alert;
  const marks = alertMarks([alert(3, 2000, "info", "new-app"), alert(2, 1010, "high"), alert(1, 1000, "info"), alert(0, 5, "info")], 100, 3700);
  expect(marks.map((m) => [m.id, m.text])).toEqual([[2, "2"], [3, "New"]]);
  expect(marks[0].color).not.toBe(marks[1].color);
});
