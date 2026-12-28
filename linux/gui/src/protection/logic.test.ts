// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from "vitest";
import {
  adapterChoices, askMarks, askStatus, COUNTRY_CODES, countriesProblem, countriesStatus, countriesWarning, countryName, findAnswers, guardEffects, guardStatus,
  isFullPath, isOutdated, MAX_COUNTRIES, pickAdapter, readAsk, readCountries, readVpnGuard, shownHost, shownPath, targetText, toCodes, toSelection,
} from "./logic";

const VPN = "C:\\VPN\\vpn.exe";
const guard = (change = {}) => readVpnGuard({
  enabled: true, adapter: "{a}", adapter_name: "WireGuard", programs: [], allow_lan: true, available: true, error: null, adapter_up: true, blocking: false,
  adapters: [{ id: "{e}", name: "Ethernet", up: true, likely_vpn: false, program: null }, { id: "{a}", name: "WireGuard", up: true, likely_vpn: true, program: VPN }], ...change,
});

describe("text from programs", () => {
  it("cannot hide or reorder what is shown", () => {
    const path = "C:\\x\\invoice\u202efdp.exe";
    const [q] = readAsk({ waiting: [{ path, name: `Setup\u202e\n\u200bAllow ${"x".repeat(500)}`, publisher: "\u200b \u3164" }] }).waiting;
    expect(q.path).toBe(path);
    expect(shownPath(q.path)).toBe("C:\\x\\invoice\ufffdfdp.exe");
    expect(q.name).toMatch(/^Setup Allow x+…$/);
    expect([...q.name].length).toBe(60);
    expect(q.publisher).toBeNull();
  });
  it("keeps the end of a long host", () => {
    const host = shownHost(`www.bank.example.${"a".repeat(80)}.evil.example`);
    expect(host).toMatch(/^www\.bank.*….*\.evil\.example$/);
    expect(host.length).toBe(60);
  });
  it("names a program without a name after its file", () => {
    expect(readAsk({ waiting: [{ path: "/opt/x/tool", name: " " }, { name: "no path" }] }).waiting.map(q => q.name)).toEqual(["tool"]);
  });
  it("describes the target", () => {
    const target = (q: object) => targetText(readAsk({ waiting: [{ path: "/a", ...q }] }).waiting[0]);
    expect(target({ remote_ip: "203.0.113.9", host: "example.com", country: "DE", port: 443 })).toBe("example.com (203.0.113.9), Germany, port 443");
    expect(target({ remote_ip: "203.0.113.9", country: "<b" })).toBe("203.0.113.9");
    expect(target({})).toBe("Unknown address");
  });
  it("accepts only full paths", () => {
    expect(["C:\\a\\b.exe", "a.exe", "C:\\a\\..\\b.exe", "C:\\a\\", "C:\\a\u202e.exe"].map(p => isFullPath(p, "windows"))).toEqual([true, false, false, false, false]);
    expect(["/usr/bin/x", "usr/x", "/a/../b", "/a/"].map(p => isFullPath(p, "linux"))).toEqual([true, false, false, false]);
  });
});

describe("countries", () => {
  it("fit the limit of the service, also all but one", () => {
    expect(new Set(COUNTRY_CODES).size).toBe(COUNTRY_CODES.length);
    expect(COUNTRY_CODES.length).toBeLessThanOrEqual(MAX_COUNTRIES);
    expect(COUNTRY_CODES.filter(c => countryName(c) === c)).toEqual([]);
  });
  it("survive the way to the service and back", () => {
    for (const selection of [{ only: true, codes: ["DE", "LK"] }, { only: false, codes: ["CN", "RU"] }, { only: false, codes: [] }]) {
      expect(toSelection(toCodes(selection))).toEqual(selection);
    }
  });
  it("say what is blocked", () => {
    const status = (c: object) => countriesStatus(readCountries({ enabled: true, ...c })).text;
    expect(status({ codes: ["ru", "CN", "CN", "x1", 5] })).toBe("Connections with China and Russia are blocked.");
    expect(status({ codes: toCodes({ only: true, codes: ["LK"] }) })).toBe("Only connections with Sri Lanka are allowed.");
    expect(status({ codes: [] })).toBe("On, but no country is chosen.");
    expect(status({ codes: COUNTRY_CODES })).toBe("Connections with all countries are blocked.");
    expect(status({ enabled: false, codes: ["CN"] })).toBe("Off. 1 country chosen.");
    expect(status({ codes: ["CN"], error: "Too many" })).toBe("On, but there is a problem.");
    expect(status({ available: false })).toContain("does not work");
  });
  it("warn before much stops working", () => {
    expect(countriesWarning({ only: true, codes: ["LK"] })).toContain("249 in total");
    expect(countriesWarning({ only: false, codes: ["US"] })).toContain("United States");
    expect(countriesWarning({ only: false, codes: ["CN"] })).toBeNull();
    expect(countriesProblem({ only: true, codes: [] })).toBeTruthy();
  });
});

describe("ask before connecting", () => {
  const ask = readAsk({
    mode: "ask", waiting: [{ path: "C:\\New.exe" }],
    answers: [{ path: "C:\\old.exe", name: "Old", allow: true, known_before: true, time: 9 }, { path: "C:\\No.exe", name: "No", allow: false, time: 1 }, { path: "C:\\yes.exe", name: "Yes", allow: true, time: 2 }],
  });
  it("marks apps without looking at the case of a Windows path", () => {
    expect([...askMarks(ask, "windows")].map(([path, m]) => [path, m.text])).toEqual([["c:\\no.exe", "Blocked in Protection"], ["c:\\new.exe", "Waiting for your answer"]]);
    expect(askMarks({ ...ask, on: false }, "windows").size).toBe(0);
  });
  it("lists the newest answers first, known programs last", () => {
    expect(findAnswers(ask.answers, "").map(a => a.name)).toEqual(["Yes", "No", "Old"]);
    expect(findAnswers(ask.answers, " OLD").map(a => a.name)).toEqual(["Old"]);
  });
  it("counts an unclear answer as a block and an unknown mode as off", () => {
    expect(readAsk({ mode: "learn", answers: [{ path: "/a" }] })).toMatchObject({ on: false, answers: [{ allow: false }] });
    expect(askStatus(ask).text).toBe("On. 1 program is waiting for an answer.");
    expect(readAsk(null).waiting).toEqual([]);
  });
});

describe("VPN guard", () => {
  it("promises protection only when it is certain", () => {
    expect(guardStatus(guard()).text).toContain("Protected");
    expect(guardStatus(guard({ blocking: true, adapter_up: false })).text).toBe("VPN is off, internet is blocked.");
    for (const change of [{ error: "x" }, { adapter_up: false }]) expect(guardStatus(guard(change)).text).toContain("may leave outside");
    expect(guardStatus(guard({ available: false })).tone).toBe("bad");
  });
  it("offers likely VPNs first and keeps an adapter that is gone", () => {
    expect(adapterChoices(guard()).map(a => a.label)).toEqual(["WireGuard (VPN, connected)", "Ethernet (connected)"]);
    expect(adapterChoices(guard({ adapter: "{gone}", adapter_name: "Old VPN" }))[0]).toEqual({ id: "{gone}", label: "Old VPN (not connected)" });
  });
  it("suggests the program of the adapter, but keeps chosen ones", () => {
    const { adapters } = guard();
    const empty = { adapter: "", programs: [], allow_lan: true };
    const chosen = pickAdapter(empty, "{a}", adapters);
    expect(chosen.programs).toEqual([VPN]);
    expect(pickAdapter(chosen, "{e}", adapters).programs).toEqual([]);
    expect(pickAdapter({ ...empty, programs: ["C:\\own.exe"] }, "{a}", adapters).programs).toEqual(["C:\\own.exe"]);
  });
  it("tells first that the internet stops when the VPN is down", () => {
    const down = guard({ adapters: [{ id: "{a}", name: "WireGuard", up: false }] });
    expect(guardEffects(down, down)[0]).toBe("WireGuard is not connected now. The internet is blocked at once, until the VPN connects.");
    expect(guardEffects(guard(), guard())[0]).toContain("When the VPN drops");
  });
});

it("knows an older Nettle", () => {
  expect(["Unknown request. Is Nettle up to date on both PCs?", "Service returned 404 Not Found: ", "Service not running"].map(isOutdated)).toEqual([true, true, false]);
});
