// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import type { Rule } from "../types";
import {
  compareAddresses, allowRequest, describeChange, duration, groupApps, mergeApps, parseSize, parseSpeed, secondsUntilTomorrow, sizeField, speedField, timeLeft,
} from "./logic";

const rule = (exe_path: string, direction: "in" | "out", expires_at: number | null = null, enabled = true): Rule =>
  ({ app_name: exe_path.slice(1), exe_path, direction, action: "block", expires_at, enabled });

describe("firewall", () => {
  it("joins traffic, speeds, blocks and limits by program file", () => {
    const rows = mergeApps(
      [{ app_id: 1, name: "curl", exe_path: "/curl", today_bytes_down: 5, today_bytes_up: 2 }],
      { ts: 0, total_down_bps: 0, total_up_bps: 0, dropped_events: 0, apps: [{ name: "curl", exe_path: "/curl", down_bps: 9, up_bps: 1 }] },
      [rule("/curl", "in"), rule("/curl", "out"), rule("/idle", "out"), rule("/curl2", "in", null, false)],
      [{ app: "slow", exe_path: "/slow", download_bps: 70_000, upload_bps: null }],
    );
    expect(rows.map((r) => r.name)).toEqual(["curl", "idle", "slow"]);
    expect(rows[0]).toMatchObject({ today: 7, down_bps: 9, blocked: ["in", "out"], limit: null });
    expect(rows[1].blocked).toEqual(["out"]);
    expect(rows[2].limit?.download_bps).toBe(70_000);
  });

  it("puts managed apps first and programs without a file last", () => {
    const app = (name: string, more = {}) => ({ name, exe_path: `/${name}`, today: 1, down_bps: 0, up_bps: 0, blocked: [], limit: null, ...more });
    const groups = groupApps([app("busy", { down_bps: 1 }), app("z", { blocked: ["in"] }), app("quiet"), app("b", { blocked: ["out"], up_bps: 3 }), app("gone", { exe_path: "unknown:gone" })]);
    expect(groups.map((g) => [g.id, g.apps.map((a) => a.name)])).toEqual([["managed", ["b", "z"]], ["active", ["busy"]], ["idle", ["quiet"]], ["unidentified", ["gone"]]]);
  });

  it("lets one direction through and keeps the other as it was", () => {
    const both = [rule("/a", "in", 100), rule("/a", "out"), rule("/b", "out")];
    expect(allowRequest(both, "/a", "in", 40)).toEqual({ cmd: "block", params: { app: "/a", directions: ["out"], seconds: null, replace: true } });
    expect(allowRequest(both, "/a", "out", 40)).toEqual({ cmd: "block", params: { app: "/a", directions: ["in"], seconds: 60, replace: true } });
    expect(allowRequest(both, "/a", "out", 100)).toEqual({ cmd: "unblock", params: { app: "/a" } });
    expect(allowRequest(both, "/b", "out", 0)).toEqual({ cmd: "unblock", params: { app: "/b" } });
  });

  it("says how long a block lasts", () => {
    expect(timeLeft(null, 0)).toBe("Until unblocked");
    expect(timeLeft(30, 0)).toBe("Less than a minute left");
    expect(timeLeft(1800, 0)).toBe("30 min left");
    expect(timeLeft(3540, 0)).toBe("59 min left");
    expect(timeLeft(3600, 0)).toBe("1 h 0 min left");
    expect(timeLeft(5, 9)).toBe("Ending now");
    expect(secondsUntilTomorrow(new Date(2026, 0, 5, 23, 59, 0))).toBe(60);
  });

  it("reads speeds and refuses what the service refuses", () => {
    expect(parseSpeed(" ", "KB")).toBeNull();
    expect(parseSpeed("1,5", "MB")).toBe(1_500_000);
    expect(parseSpeed("66", "KB")).toBe(66_000);
    for (const bad of ["65", "0", "-5", "x"]) expect(parseSpeed(bad, "KB")).toBeTypeOf("string");
    expect(parseSpeed("1100", "MB")).toBeTypeOf("string");
    for (const speed of [66_000, 65_536, 1_500_000]) {
      const { text, unit } = speedField(speed);
      expect(parseSpeed(text, unit)).toBe(speed);
    }
  });

  it("explains the change history", () => {
    const time = () => "18:00";
    const say = (action: string, detail: string) => describeChange({ ts: 0, action, detail, actor: "cli" }, time);
    expect(say("create", "curl (/usr/bin/curl) created out block rule (expires_at=Some(12))"))
      .toEqual({ text: "Outbound blocked until 18:00", app: "curl", path: "/usr/bin/curl" });
    expect(say("create", "a (b) (/opt/a (b)/x) created in block rule (expires_at=None)"))
      .toEqual({ text: "Inbound blocked", app: "a (b)", path: "/opt/a (b)/x" });
    expect(say("expire", "curl (/usr/bin/curl) expire in block rule").text).toBe("Inbound block ended, its time was up");
    expect(say("create", "Speed limit: a (b) (/opt/a (b)/x) down 1.50 MB/s, up no limit"))
      .toEqual({ text: "Speed limit set: download 1.50 MB/s, upload no limit", app: "a (b)", path: "/opt/a (b)/x" });
    expect(say("delete", "Speed limit removed: curl (/usr/bin/curl)")).toEqual({ text: "Speed limit removed", app: "curl", path: "/usr/bin/curl" });
    expect(say("panic", "").app).toBe("All apps");
    expect(say("enable", "Lock turned on by an administrator, managed by Main PC"))
      .toEqual({ text: "Lock turned on by an administrator, managed by Main PC", app: null, path: null });
  });
});

describe("settings and devices", () => {
  it("reads data plan sizes", () => {
    expect(parseSize("1.5", "TB")).toBe(1.5e12);
    expect(parseSize("", "GB")).toBeNull();
    expect(parseSize("0", "GB")).toBe(0);
    expect(parseSize("0", "GB", 1)).toBeTypeOf("string");
    expect(parseSize("-1", "GB")).toBeTypeOf("string");
    expect(sizeField(5e11)).toEqual({ text: "500", unit: "GB" });
  });
  it("shows how long the service runs", () => {
    expect(duration(30)).toBe("Less than a minute");
    expect(duration(3_700)).toBe("1 h 1 min");
    expect(duration(90_000)).toBe("1 day 1 h");
  });
  it("sorts addresses by number", () => {
    expect(["10.0.0.10", "10.0.0.9"].sort(compareAddresses)).toEqual(["10.0.0.9", "10.0.0.10"]);
  });
});
