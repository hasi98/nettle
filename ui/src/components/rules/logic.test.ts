// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from "vitest";
import {
  appMarks, clockText, computerText, daysText, draftOf, explain, hourText, isOutdated, parseData, readAutoRules, readComputerLimit, readDraft, ruleStatus,
  sameFolder, sentence, speedText, stillBlocked, toSave, usedText, type AutoRule, type RuleRow,
} from "./logic";

const style = { binary: false, locale: "en-GB" };
const STEAM = "C:\\Steam\\steam.exe";
const row = (change: Partial<RuleRow> = {}): RuleRow => ({
  id: 3, name: "", enabled: true, target: { kind: "apps", apps: [STEAM] },
  when: { kind: "schedule", days: [1, 2, 3, 4, 5], from: "22:00", to: "07:00" }, then: { kind: "block" },
  app_names: ["Steam"], active: false, next_change: null, used_bytes: null, period_start: null, period_end: null, error: null, ...change,
});
const allowance = (change: Partial<RuleRow> = {}) => row({ when: { kind: "allowance", bytes: 5e9, period: "month", reset_day: 1 }, used_bytes: 3.1e9, ...change });
const status = (rule: RuleRow, now: number) => ruleStatus(rule, now, style).text;

describe("sentences", () => {
  it("say what a rule does", () => {
    expect(sentence(row(), ["Steam"], style)).toBe("Block Steam, Mon to Fri, 22:00 to 07:00");
    expect(sentence(row({ then: { kind: "limit", down: 2e6, up: 5e5 }, target: { kind: "computer" } }), [], style))
      .toBe("Slow the whole computer to 2 MB/s down, 500 KB/s up, Mon to Fri, 22:00 to 07:00");
    expect(sentence(allowance(), ["A", "B", "C", "D"], style)).toBe("Block A, B and 2 more after 5 GB a month");
    expect(explain(row(), ["Steam"], style)).toBe("Nettle blocks Steam on Mon to Fri, from 22:00 until 07:00 the next day.");
    expect(explain(row({ when: { kind: "schedule", days: [1, 2, 3, 4, 5, 6, 7], from: "00:00", to: "00:00" } }), ["Steam"], style)).toBe("Nettle blocks Steam every day, all day.");
    expect(explain(row({ when: { kind: "schedule", days: [6], from: "20:00", to: "00:00" } }), ["Steam"], style)).toBe("Nettle blocks Steam on Sat, from 20:00 until 00:00.");
    expect(explain(allowance({ when: { kind: "allowance", bytes: 5e9, period: "week", reset_day: 7 } }), ["A", "B"], style))
      .toBe("After A and B together use 5 GB in a week, Nettle blocks them until the week ends. A new week starts on Sunday.");
  });
  it("name days", () => {
    expect([[1, 2, 3, 4, 5], [6, 7], [1, 3, 6], [5, 6, 7, 1], [1, 2, 3, 5], [7], [1, 2, 3, 4, 5, 6, 7], [7, 1]].map(daysText)).toEqual(
      ["Mon to Fri", "Sat and Sun", "Mon, Wed and Sat", "Fri to Mon", "Mon to Wed and Fri", "Sun", "every day", "Sun and Mon"]);
  });
  it("follow the clock style of the PC", () => {
    expect([clockText(1320, "en-US"), clockText(1320, "en-GB"), hourText(0, "en-US"), hourText(12, "en-US"), hourText(9, "en-GB")]).toEqual(["10:00 PM", "22:00", "12 AM", "12 PM", "09"]);
  });
  it("write amounts", () => {
    expect([usedText(3.1e9, 5e9, false), usedText(0, 5e9, false), usedText(12e6, 5e9, false), usedText(1024 ** 3, 2 * 1024 ** 3, true)])
      .toEqual(["3.1 of 5 GB used", "0 of 5 GB used", "12 MB of 5 GB used", "1 of 2 GiB used"]);
    expect([speedText(5e5, 5e5, false), speedText(null, 65536, true), speedText(1048576, null, false)]).toEqual(["500 KB/s", "64 KiB/s up", "1.05 MB/s down"]);
    expect(usedText(999_999_999, 5e9, false)).toBe("1 of 5 GB used");
  });
});

describe("states", () => {
  // Saturday 2 January 2027, 12:00 UTC. The other computer is somewhere else: its clock is found from the change.
  const noon = Date.UTC(2027, 0, 2, 12) / 1000;
  const at = (day: number, hour: number) => Date.UTC(2027, 0, day, hour) / 1000;
  it("of schedules use the clock of the computer with the rule", () => {
    const ours = -new Date(noon * 1000).getTimezoneOffset() / 60;
    // The same wall clock there, whatever zone it is in.
    for (const ahead of [ours, ours + 3, ours - 5]) {
      const there = (day: number, hour: number) => at(day, hour - ahead);
      const now = there(2, 12);
      expect(status(row({ next_change: there(4, 22) }), now)).toBe("Starts Mon, 22:00");
      expect(status(row({ next_change: there(3, 22) }), now)).toBe("Starts tomorrow, 22:00");
      expect(status(row({ next_change: there(2, 22) }), now)).toBe("Starts at 22:00");
      expect(status(row({ next_change: there(9, 22) }), now)).toBe("Starts next Sat, 22:00");
      expect(status(row({ active: true, next_change: there(3, 7) }), now)).toBe("Active until 07:00");
      expect(status(row({ active: true, next_change: there(4, 0), when: { kind: "schedule", days: [6, 7], from: "09:00", to: "09:00" } }), now)).toBe("Active until Mon, 00:00");
    }
    expect(status(row({ active: true }), noon)).toBe("Always active");
    expect(status(row({ enabled: false, active: true }), noon)).toBe("Off");
  });
  it("of allowances say what is left", () => {
    const midnight = (day: number, month = 0) => new Date(2027, month, day).getTime() / 1000;
    expect(ruleStatus(allowance(), noon, style)).toEqual({ text: "3.1 of 5 GB used", tone: "wait", share: 0.62 });
    expect(status(allowance({ active: true, used_bytes: 6e9, period_end: midnight(1, 1) }), noon)).toBe("Used up, blocked until 1 February");
    expect(status(allowance({ active: true, period_end: midnight(3), then: { kind: "limit", down: 1e5, up: null } }), midnight(2) + 3600)).toBe("Used up, slowed until tomorrow");
    expect(status(allowance({ active: true }), noon)).toBe("Used up, blocked");
  });
  it("of the whole computer say why", () => {
    const limit = readComputerLimit({ download_bps: 2e6, active_download_bps: 1e6, source: "auto", available: true });
    const rule = row({ active: true, name: "Office", target: { kind: "computer" } });
    expect(computerText(limit, [rule], style)).toBe("Now: 1 MB/s down, set by the rule “Office”.");
    expect(computerText(limit, [rule, rule], style)).toBe("Now: 1 MB/s down, set by automatic rules.");
    expect(computerText(readComputerLimit({}), [], style)).toBe("Now: no limit.");
    expect(computerText(readComputerLimit({ available: false }), [], style)).toContain("do not work");
  });
});

it("reads odd answers without failing", () => {
  expect(readAutoRules(null)).toEqual({ rules: [], error: null, hidden: 0 });
  const good = { ...toSave(row()), app_names: [], active: true };
  const odd = [good, null, { ...good, when: { kind: "moon" } }, { ...good, then: { kind: "sing" } }, { ...good, target: { kind: "apps", apps: [] } }, { ...good, when: { ...good.when, from: "25:00" } }];
  const read = readAutoRules({ rules: odd, error: "The file is damaged." });
  expect(read).toMatchObject({ hidden: 5, error: "The file is damaged.", rules: [{ app_names: ["steam.exe"], active: true, next_change: null }] });
  expect(isOutdated("Unknown request. Is Nettle up to date on both PCs?") && isOutdated("Service returned 404 Not Found: ")).toBe(true);
  expect(isOutdated("Nettle is locked on this PC.")).toBe(false);
});

describe("the form", () => {
  it("gives a rule back unchanged", () => {
    const rules: AutoRule[] = [
      toSave(row({ name: "Night", enabled: false })),
      // Both do not fit the two decimals of the form.
      toSave(allowance({ then: { kind: "limit", down: 123_456_789, up: 65_536 }, when: { kind: "allowance", bytes: 5_368_709_121, period: "week", reset_day: 7 } })),
    ];
    for (const binary of [false, true]) for (const rule of rules) expect(readDraft(draftOf(rule, binary), rule, binary)).toEqual({ rule });
  });
  it("says what is missing", () => {
    const draft = draftOf(null, false);
    const problem = (change: object) => { const r = readDraft({ ...draft, apps: [STEAM], ...change }, null, false); return "field" in r ? r.field : r.rule; };
    expect(problem({ apps: [] })).toBe("apps");
    expect(problem({ apps: Array(33).fill(STEAM) })).toBe("apps");
    expect(problem({ days: [] })).toBe("days");
    expect(problem({ when: "allowance" })).toBe("amount");
    expect(problem({ then: "limit" })).toBe("speeds");
    // The computer can only be slowed, also when "Block" was chosen before.
    expect(problem({ target: "computer" })).toBe("speeds");
    expect(problem({ name: "x".repeat(61) })).toBe("name");
    expect(problem({ days: [7, 1] })).toMatchObject({ id: 0, enabled: true, when: { days: [1, 7] } });
  });
  it("blocks websites only on a schedule", () => {
    const rule = toSave(row({ target: { kind: "websites", sites: ["youtube.com", "tiktok.com"] } }));
    expect(readAutoRules({ rules: [rule, { ...rule, then: { kind: "limit", down: 1e5, up: null } }] })).toMatchObject({ hidden: 1, rules: [rule] });
    const draft = draftOf(rule, false);
    // What was chosen before for an app does not count.
    expect(readDraft({ ...draft, when: "allowance", then: "limit" }, rule, false)).toEqual({ rule });
    expect(readDraft({ ...draft, sites: "https://www.youtube.com/watch, 10.0.0.1" }, rule, false)).toMatchObject({ field: "sites", error: expect.stringContaining("“10.0.0.1”") });
    expect(readDraft({ ...draft, sites: " " }, rule, false)).toMatchObject({ field: "sites" });
    expect(sentence(rule, [], style)).toBe("Block youtube.com and tiktok.com, Mon to Fri, 22:00 to 07:00");
  });
  it("reads amounts", () => {
    expect([parseData("1,5", "G", false), parseData("5", "G", true)]).toEqual([1.5e9, 5 * 1024 ** 3]);
    for (const bad of ["", "0", "-1", "five", "1e9"]) expect(() => parseData(bad, "G", false)).toThrow();
    expect(() => parseData("2000", "T", false)).toThrow("1125 TB");
  });
});

it("marks apps, and a block wins", () => {
  const slow = row({ id: 1, active: true, then: { kind: "limit", down: 1e5, up: null } });
  const rules = [slow, row({ id: 2, active: true, name: "Night" }), row({ id: 4, target: { kind: "apps", apps: ["C:\\x.exe"] } })];
  const marks = appMarks(rules, "windows");
  expect([...marks]).toEqual([[STEAM.toLowerCase(), { rule: 2, blocked: true, text: "Blocked by schedule" }]]);
  expect(appMarks(rules, "linux").has(STEAM.toLowerCase())).toBe(false);
  expect(stillBlocked("Steam", marks.get(STEAM.toLowerCase()), rules)).toContain("The rule “Night” still blocks it.");
  expect(stillBlocked("Steam", appMarks([slow], "linux").get(STEAM), rules)).toBeNull();
});

it("suggests programs of the same folder only where that means something", () => {
  const apps = (...paths: string[]) => paths.map(path => ({ path }));
  const windows = apps(STEAM, "c:\\steam\\helper.exe", "C:\\Steam\\bin\\web.exe", "C:\\Windows\\System32\\curl.exe", "C:\\Windows\\System32\\ftp.exe");
  expect(sameFolder(windows[0], windows, "windows")).toEqual([windows[1]]);
  expect(sameFolder(windows[3], windows, "windows")).toEqual([]);
  const linux = apps("/usr/bin/curl", "/usr/bin/wget", "/opt/chat/chat", "/opt/chat/helper");
  expect(sameFolder(linux[0], linux, "linux")).toEqual([]);
  expect(sameFolder(linux[2], linux, "linux")).toEqual([linux[3]]);
});
