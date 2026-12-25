// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { readApps, readConnections, readIcon, readLimits, readLive, readLock, readRules, readStatus, readUsage } from "./read";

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
      expect(readLock(answer)).toMatchObject({ available: false, locked: false, owner: null, mine: false });
    });

  it("reads the lock of a Linux PC, where empty times are null", () => {
    const lock = { available: true, locked: true, open_until: null, owner: { id: "us", name: "DESK-PC" }, has_passcode: true, wait_until: null, admin_account: false, mine: true };
    expect(readLock({ ...lock, extra: 1 })).toEqual(lock);
  });

  it("takes only small PNG icons", () => {
    const good = "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAmUlEQVR42sXGEZYCAABF0becv8QgCIIgCIIgCIIgCAYGgiAIgiAIgoEgCILx+rt4cM+5ZHD/mMiwEZFRIyLjRkQmjYhMGxGZNSIyb0Rk0YjIshGRVSMi60ZENo2IbBsR2TUi8tOIyG8jIvtGRA6NiBwbETk1InJuROTSiMi1EZFbIyL3RkT+GhF5NCLybETk1YjIuxGR/0b0BaLi5Jf9TCNjAAAAAElFTkSuQmCC";
    expect(readIcon({ png: good })).toBe(`data:image/png;base64,${good}`);
    const huge = "iVBORw0KGgoAAAANSUhEUgAATiAAAAABCAYAAAA7tJ6OAAAAaklEQVR42u3DQQ0AAAgEIOMY0bDXRf9mgI3qyaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6n/aCtSwM1v+CQAAAABJRU5ErkJggg==";
    for (const png of [huge, null, 5, "", `${good}"onload=`, "A".repeat(100), good + "A".repeat(90_000)]) {
      expect(readIcon({ png })).toBeNull();
    }
    expect(readIcon(null)).toBeNull();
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
