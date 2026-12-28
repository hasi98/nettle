// SPDX-License-Identifier: GPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());
const listen = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke, isTauri: () => true }));
vi.mock("@tauri-apps/api/event", () => ({ listen }));
import { localProtection, lockApi, remote, remoteProtection } from "./remoteApi";
import contract from "./remoteTypes.ts?raw";

const input = { name: "Web", host: "web.example.com", user: "", port: null, identity_file: null, view_only: true };
const sites = { enabled: true, blocked: ["example.com"], allowed: [], lists: ["ads"], block_encrypted_dns: true };

beforeEach(() => { invoke.mockReset().mockResolvedValue(null); listen.mockReset(); });

describe("remote commands", () => {
  const calls: Array<[() => Promise<unknown>, string, Record<string, unknown>?]> = [
    [() => remote.list(), "remote_list"],
    [() => remote.addServer(input), "remote_add_server", { input }],
    [() => remote.updateServer("d", input), "remote_update_server", { id: "d", input }],
    [() => remote.rename("d", "New"), "remote_rename", { id: "d", name: "New" }],
    [() => remote.remove("d"), "remote_remove", { id: "d" }],
    [() => remote.connect("d"), "remote_connect", { id: "d" }],
    [() => remote.disconnect("d"), "remote_disconnect", { id: "d" }],
    [() => remote.live("d"), "remote_request", { id: "d", request: { cmd: "live" } }],
    [() => remote.icon("d", "/a"), "remote_icon", { id: "d", app: "/a" }],
    [() => remote.hostKeys("d"), "remote_host_keys", { id: "d" }],
    [() => remote.trustHost("d", ["SHA256:x"]), "remote_trust_host", { id: "d", fingerprints: ["SHA256:x"] }],
    [() => remote.findPcs(), "remote_find_pcs"],
    [() => remote.pair({ endpoint_id: "e", name: "PC" }, "12345678"), "remote_pair", { endpointId: "e", name: "PC", code: "12345678" }],
    [() => remote.hostStatus(), "remote_host_status"],
    [() => remote.hostEnable(true), "remote_host_enable", { enabled: true }],
    [() => remote.hostStartPairing(), "remote_host_start_pairing"],
    [() => remote.hostStopPairing(), "remote_host_stop_pairing"],
    [() => remote.hostAnswer("r", null), "remote_host_answer", { requestId: "r", access: null }],
    [() => remote.hostSetAccess("c", "control"), "remote_host_set_access", { id: "c", access: "control" }],
    [() => remote.hostForget("c"), "remote_host_forget", { id: "c" }],
    [() => remote.lockStatus("d"), "remote_lock_status", { id: "d" }],
    [() => remote.lockRequest("d"), "remote_lock_request", { id: "d" }],
    [() => remote.lockPasscode("d", "secret1"), "remote_lock_passcode", { id: "d", passcode: "secret1" }],
    [() => remote.lockOff("d"), "remote_lock_off", { id: "d" }],
    [() => lockApi.status(), "lock_status"],
    [() => lockApi.open("secret1"), "lock_open", { passcode: "secret1" }],
    [() => lockApi.close(), "lock_close"],
    [() => lockApi.remove("secret1"), "lock_remove", { passcode: "secret1" }],
    [() => lockApi.setPasscode("secret2", "secret1"), "lock_set_passcode", { new: "secret2", old: "secret1" }],
    [() => lockApi.asAdmin("on"), "lock_as_admin", { action: "on", passcode: null }],
    [() => lockApi.answer("c", true), "lock_answer", { id: "c", accept: true }],
  ];

  it.each(calls)("%s", async (run, command, args) => {
    await run();
    expect(invoke).toHaveBeenCalledWith(command, args);
  });

  it("covers every command of the contract with its argument names", () => {
    const wanted = [...contract.matchAll(/^\/\/ {3}((?:remote|lock)_\w+)\((?:\{([^}]*)\})?\)/gm)]
      .map(([, name, args = ""]) => [name, args.split(/,(?![^<]*>)/).map(a => a.split(":")[0].trim()).filter(Boolean)]);
    expect(wanted.length).toBe(31);
    expect(calls.map(([, name, args]) => [name, Object.keys(args ?? {})])).toEqual(wanted);
  });

  it("sends requests the way the protocol describes them", async () => {
    const sent = async (run: () => Promise<unknown>) => { await run(); return (invoke.mock.lastCall![1] as { request: unknown }).request; };
    expect(await sent(() => remote.status("d"))).toEqual({ cmd: "status" });
    expect(await sent(() => remote.apps("d"))).toEqual({ cmd: "apps" });
    expect(await sent(() => remote.usage("d", 30))).toEqual({ cmd: "usage", app: null, days: 30 });
    expect(await sent(() => remote.connections("d", 200))).toEqual({ cmd: "connections", app: null, limit: 200 });
    expect(await sent(() => remote.block("d", "/a", ["in", "out"], 3600))).toEqual({ cmd: "block", app: "/a", directions: ["in", "out"], seconds: 3600 });
    expect(await sent(() => remote.unblock("d", "/a"))).toEqual({ cmd: "unblock", app: "/a" });
    expect(await sent(() => remote.limit("d", "/a", { down: 70_000, up: null, off: false }))).toEqual({ cmd: "limit", app: "/a", down: 70_000, up: null, off: false });
    expect(await sent(() => remote.panic("d"))).toEqual({ cmd: "panic" });
    const protection = remoteProtection("d");
    const draft = { adapter: "wg0", programs: ["/a"], allow_lan: false };
    expect(await sent(protection.ask)).toEqual({ cmd: "ask" });
    expect(await sent(() => protection.setAsk(true))).toEqual({ cmd: "ask_set", mode: "ask" });
    expect(await sent(() => protection.answer("/a", true, false))).toEqual({ cmd: "ask_answer", path: "/a", allow: true, for: "always" });
    expect(await sent(() => protection.forget("/a"))).toEqual({ cmd: "ask_forget", path: "/a" });
    expect(await sent(protection.countries)).toEqual({ cmd: "countries" });
    expect(await sent(() => protection.setCountries(true, ["CN"], ["/a"]))).toEqual({ cmd: "countries_set", enabled: true, codes: ["CN"], except_apps: ["/a"] });
    expect(await sent(protection.guard)).toEqual({ cmd: "vpn_guard" });
    expect(await sent(() => protection.setGuard(true, draft))).toEqual({ cmd: "vpn_guard_set", enabled: true, ...draft });
    expect(await sent(protection.sites)).toEqual({ cmd: "sites" });
    expect(await sent(() => protection.setSites(sites))).toEqual({ cmd: "sites_set", ...sites });
    expect(await sent(() => protection.checkSite("example.com"))).toEqual({ cmd: "sites_check", name: "example.com" });
  });

  it("changes the protection of this PC", async () => {
    const sent = async (run: () => Promise<unknown>) => { await run(); return invoke.mock.lastCall; };
    expect(await sent(() => localProtection.setAsk(false))).toEqual(["set_ask", { mode: "off" }]);
    expect(await sent(() => localProtection.answer("C:\\a.exe", false, true))).toEqual(["answer_ask", { path: "C:\\a.exe", allow: false, for: "restart" }]);
    expect(await sent(() => localProtection.setCountries(true, ["CN"], []))).toEqual(["set_countries", { enabled: true, codes: ["CN"], exceptApps: [] }]);
    expect(await sent(() => localProtection.setGuard(true, { adapter: "a", programs: [], allow_lan: true })))
      .toEqual(["set_vpn_guard", { enabled: true, adapter: "a", programs: [], allowLan: true }]);
    const { block_encrypted_dns: blockEncryptedDns, ...rest } = sites;
    expect(await sent(() => localProtection.setSites(sites))).toEqual(["set_sites", { ...rest, blockEncryptedDns }]);
    expect(await sent(() => localProtection.checkSite("example.com"))).toEqual(["check_site", { name: "example.com" }]);
  });
});

describe("remote events", () => {
  it("is ready only after it listens, and stops a late subscription", async () => {
    const stop = vi.fn();
    let subscribed = (_: () => void) => {};
    listen.mockReturnValue(new Promise(resolve => { subscribed = resolve; }));
    const ready = vi.fn();
    remote.onState(() => {}, ready);
    const late = remote.onHost(() => {}, ready);
    expect(listen.mock.calls.map(c => c[0])).toEqual(["nettle:remote-state", "nettle:remote-host"]);
    late();
    await Promise.resolve();
    expect(ready).not.toHaveBeenCalled();
    subscribed(stop);
    await vi.waitFor(() => expect(stop).toHaveBeenCalledTimes(1));
    expect(ready).toHaveBeenCalledTimes(1);
  });

  it("still loads when events are not available", async () => {
    listen.mockRejectedValue(new Error("no events"));
    const ready = vi.fn();
    remote.onState(() => {}, ready);
    await vi.waitFor(() => expect(ready).toHaveBeenCalledTimes(1));
  });
});
