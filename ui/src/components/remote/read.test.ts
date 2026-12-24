// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { readApps, readConnections, readLimits, readLive, readRules, readStatus, readUsage } from "./read";

describe("answers from other computers", () => {
  it.each([null, undefined, 7, "text", [], {}, { apps: "no", rules: 1, connections: null, limits: {}, by_day: [null, 3] }])(
    "never breaks on %j", answer => {
      expect(readStatus(answer).blocked_apps).toBe(0);
      expect(readLive(answer).apps).toEqual([]);
      expect(readApps(answer)).toEqual([]);
      expect(readUsage(answer).apps).toEqual([]);
      expect(readConnections(answer)).toEqual([]);
      expect(readRules(answer)).toEqual([]);
      expect(readLimits(answer)).toEqual({ limits: [], error: null });
    });

  it("keeps good rows and drops rows without a program", () => {
    expect(readApps({ apps: [{ name: "a", exe_path: "/a", today_bytes_down: 5, extra: true }, { name: "b" }] }))
      .toEqual([{ app_id: 0, name: "a", exe_path: "/a", today_bytes_down: 5, today_bytes_up: 0 }]);
  });

  it("turns odd values into empty ones", () => {
    expect(readLive({ total_down_bps: "fast", apps: [{ exe_path: "/a", name: {}, down_bps: NaN, up_bps: 3 }] }))
      .toEqual({ ts: 0, total_down_bps: 0, total_up_bps: 0, apps: [{ exe_path: "/a", name: "", down_bps: 0, up_bps: 3 }] });
  });

  it("reads one-way limits and the reason why limits do not work", () => {
    expect(readLimits({ limits: [{ app: "a", exe_path: "/a", download_bps: null, upload_bps: 70_000 }], error: "no tc" }))
      .toEqual({ limits: [{ app: "a", exe_path: "/a", download_bps: null, upload_bps: 70_000 }], error: "no tc" });
  });
});
