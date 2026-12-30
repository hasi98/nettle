// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from "vitest";
import type { Mode, Priorities } from "../../modesApi";
import { appsOf, chooseLevel, effectiveHigh, effectiveLow, gamingSuggestions, groupsOf, hasSpeeds, mbps, priorityStatus, restricted, settingsOf, speed } from "./modeLogic";

const game = "C:\\Games\\Arena.exe";
const sync = "D:\\Apps\\OneDrive.exe";
const mode: Mode = {
  id: "gaming", auto: false, programs: [game], schedule: null, high: [], low: [], blocked: [], websites: [], quiet: true,
};
const priorities: Priorities = {
  enabled: false, download_bps: 12500000, upload_bps: 2500000, apps: [], available: true, error: null,
  active: true, high_active: false, low_download_bps: null, low_upload_bps: null,
};

describe("connection speeds", () => {
  it("converts decimal Mbps and preserves exact service values", () => {
    expect(speed("100")).toBe(12500000);
    expect(speed("2,5")).toBe(312500);
    for (const rate of [65536, 100002, 1234567, 1073741824]) expect(speed(mbps(rate))).toBe(rate);
    for (const text of ["", "0", "-1", "0.5", "8590", "1e3", "10 Mbps"]) expect(speed(text)).toBeNull();
  });
  it("needs both speeds and keeps the mode status separate from saved settings", () => {
    expect(hasSpeeds(priorities)).toBe(true);
    expect(hasSpeeds({ ...priorities, upload_bps: null })).toBe(false);
    expect(hasSpeeds({ ...priorities, download_bps: null })).toBe(false);
    expect(priorityStatus(priorities).text).toContain("mode");
    expect(settingsOf(priorities)).toEqual({ enabled: false, download_bps: 12500000, upload_bps: 2500000, apps: [] });
  });
});

describe("Windows program choices", () => {
  it("moves between levels regardless of path case, removing a choice restores Normal", () => {
    const groups = chooseLevel({ high: [game], low: [] }, "low", [game.toUpperCase(), sync]);
    expect(groups.high).toEqual([]);
    expect(groupsOf(appsOf(groups))).toEqual(groups);
    expect(groupsOf([{ path: game, level: "normal" }])).toEqual({ high: [], low: [] });
    expect(appsOf(chooseLevel(groups, "low", [sync]))).toEqual([{ path: sync, level: "low" }]);
  });
  it("keeps selected games High even with an old Low setting", () => {
    expect(effectiveHigh(mode)).toEqual([game]);
    expect(effectiveHigh({ ...mode, high: [game] })).toEqual([game]);
    const legacy = { ...mode, low: ["c:/games/arena.exe", sync], blocked: [game] };
    expect(effectiveHigh(legacy)).toEqual([game]);
    expect(effectiveLow(legacy)).toEqual([sync]);
    expect(legacy.blocked).toEqual([game]);
  });
  it("excludes protected programs and only suggests unassigned launchers and storage", () => {
    for (const path of ["C:\\WINDOWS\\shell.exe", "D:\\apps\\nettle-ui.exe", "C:\\Games\\..\\test.exe", "unknown:1"]) expect(restricted(path)).toBe(true);
    expect(gamingSuggestions([game, sync, "C:\\Windows\\Steam.exe"], mode)).toEqual([sync]);
    expect(gamingSuggestions([sync], { ...mode, high: [sync.toUpperCase()] })).toEqual([]);
  });
});
