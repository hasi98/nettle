// SPDX-License-Identifier: GPL-3.0-or-later

import { describe, expect, it } from "vitest";
import {
  adapterChoices, addSites, adLists, alsoTurnsOn, askMarks, askStatus, blockSite, canAllow, checkText, COUNTRY_CODES, countriesProblem, countriesReady, countriesStatus, countriesWarning, countryName, findAnswers, guardEffects,
  guardStatus, isFullPath, isOutdated, listStatus, MAX_COUNTRIES, ownChoice, pickAdapter, readAsk, readCountries, readSiteCheck, readSites, readTyped, readVpnGuard, refusedText, shownHost,
  setAds, shownPath, siteChoices, sitesChange, sitesReady, sitesStatus, targetText, toCodes, toSelection, undoBlock,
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

it("turns countries on without a question only when they are chosen and break little", () => {
  expect([[], ["KP"], ["KP", "US"]].map(codes => countriesReady(readCountries({ codes })))).toEqual([false, true, false]);
});

it("knows an older Nettle", () => {
  expect(["Unknown request. Is Nettle up to date on both PCs?", "Service returned 404 Not Found: ", "Service not running"].map(isOutdated)).toEqual([true, true, false]);
});

describe("websites", () => {
  const typed = (text: string) => readTyped(text).names;
  const sites = (change = {}) => readSites({
    enabled: true, blocked: ["youtube.com"], allowed: ["news.example"], lists: [{ id: "ads", name: "Ads and trackers", on: true, state: "ready", domains: 1200 }, { id: "malware", name: "Malware" }], ...change,
  });
  it("are read from whatever was pasted", () => {
    expect(typed("YouTube.com, https://www.Example.com:8443/a?b=c#d;https://sam:pw@shop.example/x\n\t*.ads.example. “news.example” www.co.uk")).toEqual(
      ["youtube.com", "example.com", "shop.example", "ads.example", "news.example", "www.co.uk"]);
    // A comma can belong to a link, or stand between two.
    expect(typed("https://a.example/1,2.html,https://b.example,c.example https://d.example/,e.example")).toEqual(["a.example", "b.example", "c.example", "d.example", "e.example"]);
    expect(typed("bücher.example 例え。テスト")).toEqual(["xn--bcher-kva.example", "xn--r8jz45g.xn--zckzah"]);
    expect(typed("- a.example\n- www.a.example")).toEqual(["a.example"]);
  });
  it("are refused with a reason", () => {
    const why = (text: string) => readTyped(text).refused.map(r => r.why.split(".")[0]);
    expect(readTyped("a.example youtube http://192.168.1.1/x").refused.map(refusedText)[0]).toBe("“youtube”: Enter the whole name, for example youtube.com.");
    expect(why("127.1 0x7f.1 １２７.0.0.1 [::1]:80 fe80::1")).toEqual(Array(5).fill("This is an IP address"));
    expect(why("co.uk com.au")).toEqual(Array(2).fill("This covers too many websites"));
    expect(why("localhost:3000 app.localhost")).toEqual(Array(2).fill("This is the name of this computer, not a website"));
    expect(why("a..example a_b!.example foo:bar ja va://x.example")).toEqual(expect.arrayContaining(["This is not the name of a website"]));
    expect(why(`${"a.".repeat(130)}example`)).toEqual(["This name is too long for a website"]);
    expect(readTyped(" ,;\n- ")).toEqual({ names: [], refused: [] });
  });
  it("move to the side that was chosen last", () => {
    const moved = addSites(sitesChange(sites()), "allowed", ["youtube.com"]);
    expect(moved).toEqual({ enabled: true, blocked: [], allowed: ["news.example", "youtube.com"], lists: ["ads"], block_encrypted_dns: false });
    expect(() => addSites(moved, "blocked", Array.from({ length: 501 }, (_, i) => `${i}.example`))).toThrow("At most 500");
  });
  it("follow the longest entry of the user", () => {
    const own = { blocked: ["example.com", "both.example"], allowed: ["news.example.com", "both.example"] };
    expect(["a.news.example.com", "www.example.com", "notexample.com", "both.example"].map(n => ownChoice(n, own))).toEqual(["allowed", "blocked", null, "allowed"]);
  });
  it("say what blocks them, and whether an allow helps", () => {
    const say = (d: object) => { const found = readSiteCheck({ name: "m.youtube.com", blocked: true, ...d }); return [checkText(found, sites()).text, canAllow(found)]; };
    expect(say({ reason: "list", entry: "ads" })).toEqual(["m.youtube.com is blocked: in the list “Ads and trackers”.", true]);
    expect(say({ reason: "user", entry: "youtube.com" })).toEqual(["m.youtube.com is blocked: blocked by you with youtube.com.", true]);
    expect(say({ reason: "schedule", entry: "youtube.com" })[1]).toBe(false);
    expect(say({ name: "use-application-dns.net", reason: "encrypted_dns" })[1]).toBe(false);
    expect(say({ name: "news.example", blocked: false })[0]).toBe("news.example is allowed by you.");
  });
  it("block ads with one switch, and leave everything else alone", () => {
    const now = sitesChange(sites({ enabled: false, lists: [{ id: "malware", on: true }] }));
    const on = setAds(now, true);
    expect(on).toEqual({ ...now, enabled: true, lists: ["malware", "ads"] });
    expect(setAds({ ...on, lists: ["malware", "ads", "ads-strict", "adguard"] }, false)).toEqual({ ...on, lists: ["malware"] });
    expect(adLists(sites({ lists: [{ id: "ads" }, { id: "adguard", on: true }, { id: "malware", on: true }] })).map(l => l.id)).toEqual(["adguard"]);
    expect([sitesReady(now), sitesReady({ ...now, lists: [] }), sitesReady({ ...now, blocked: [], lists: [] })]).toEqual([true, true, false]);
  });
  it("can be chosen from a connection: the exact name, then the whole website", () => {
    expect(siteChoices("cdn.ads.example.co.uk")).toEqual(["cdn.ads.example.co.uk", "example.co.uk"]);
    expect(siteChoices("www.shop.example.com")).toEqual(["shop.example.com", "example.com"]);
    expect(["www.example.com", "example.co.uk", "news.example.or.jp"].map(h => siteChoices(h).join())).toEqual(["example.com", "example.co.uk", "news.example.or.jp,example.or.jp"]);
    // Never everything at a company that hosts for others, and no names from the local network.
    expect(["d1.cloudfront.net", "sam.github.io", "printer.local", "co.uk", "nas", "192.168.1.1"].map(h => siteChoices(h))).toEqual([["d1.cloudfront.net"], ["sam.github.io"], [], [], [], []]);
  });
  it("can be blocked from a connection and undone", () => {
    const before = sitesChange(sites({ enabled: false }));
    const after = blockSite(before, "news.example");
    expect(after).toMatchObject({ enabled: true, blocked: ["youtube.com", "news.example"], allowed: [] });
    expect(undoBlock(after, before, "news.example")).toEqual(before);
    // Changed elsewhere in between, or blocked before.
    expect(undoBlock({ ...after, blocked: [...after.blocked, "new.example"], enabled: false }, { ...before, enabled: true }, "news.example")).toMatchObject({ enabled: false, blocked: ["youtube.com", "new.example"] });
    expect(undoBlock(blockSite(before, "youtube.com"), before, "youtube.com")).toEqual(before);
    expect([alsoTurnsOn(sites()), alsoTurnsOn(sites({ enabled: false })), alsoTurnsOn(sites({ enabled: false, blocked: [], lists: [] }))]).toEqual([null, "1 website and 1 block list", null]);
  });
  it("promise blocking only when something works", () => {
    const text = (change: object) => sitesStatus(sites(change)).text;
    expect(text({ blocked_today: 1 })).toBe("On. Blocks 1 website and 1 block list. 1 try blocked today.");
    expect(text({ blocked: [], lists: [{ id: "ads", on: true, state: "loading" }] })).toBe("On, but no block list is loaded yet.");
    expect(text({ blocked: [], lists: [] })).toBe("On, but nothing is chosen.");
    expect(text({ error: "x" })).toBe("On, but there is a problem.");
    expect(text({ enabled: false })).toBe("Off. 1 website and 1 block list chosen.");
    expect(text({ enabled: false, scheduled: ["a.example"] })).toBe("Off, except for websites on a schedule.");
  });
  it("show the state of a list", () => {
    const status = (l: object) => listStatus(sites({ lists: [{ id: "x", on: true, ...l }] }).lists[0], () => "1 May").text;
    expect(status({ state: "ready", domains: 5, updated: 9, skipped: 1 })).toBe("5 names from 1 May. 1 line not used.");
    expect(status({ state: "ready", error: "no answer", domains: 5, updated: 9 })).toBe("The download failed: no answer. Uses the last copy, 5 names from 1 May.");
    expect(status({ state: "off" })).toBe("Works when Websites & ads is on.");
    expect(status({ state: "failed" })).toContain("tries again");
  });
  it("read odd answers without failing, and open only plain links", () => {
    expect(readSites(null)).toMatchObject({ enabled: false, blocked: [], lists: [], recent: [] });
    const urls = ["https://example.com/a?b", "javascript:alert(1)", "http://example.com", "https://example.com@evil.example", "https://a.example/\u202e"];
    expect(readSites({ lists: urls.map((url, i) => ({ id: `${i}`, url })) }).lists.map(l => l.url)).toEqual([urls[0], null, null, null, null]);
    expect(readSites({ recent: [{ name: "a\u202eb.example", reason: "magic", last: 1 }, { name: "c.example", last: 2 }, {}] }).recent.map(r => [r.name, r.reason])).toEqual([["c.example", null], ["a b.example", null]]);
  });
});
