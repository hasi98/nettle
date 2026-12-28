// SPDX-License-Identifier: GPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());
const listen = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke, isTauri: () => true }));
vi.mock("@tauri-apps/api/event", () => ({ listen }));
import { localProtection, localRules, lockApi, remote, remoteProtection } from "../remoteApi";
import { isOutdated, type AutoRule } from "../rules/logic";
import contract from "../remoteTypes.ts?raw";

const input = { name: "Web", host: "web.example.com", user: "", port: null, identity_file: null, view_only: true };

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
    expect(await sent(() => remote.recent("d"))).toEqual({ cmd: "recent" });
    expect(await sent(() => remote.apps("d"))).toEqual({ cmd: "apps" });
    expect(await sent(() => remote.usage("d", 30))).toEqual({ cmd: "usage", app: null, days: 30 });
    expect(await sent(() => remote.connections("d", 200))).toEqual({ cmd: "connections", app: null, limit: 200 });
    expect(await sent(() => remote.block("d", "/a", ["in", "out"], 3600))).toEqual({ cmd: "block", app: "/a", directions: ["in", "out"], seconds: 3600 });
    expect(await sent(() => remote.unblock("d", "/a"))).toEqual({ cmd: "unblock", app: "/a" });
    expect(await sent(() => remote.limit("d", "/a", { down: 70_000, up: null, off: false }))).toEqual({ cmd: "limit", app: "/a", down: 70_000, up: null, off: false });
    expect(await sent(() => remote.panic("d"))).toEqual({ cmd: "panic" });
    const rule: AutoRule = { id: 0, name: "", enabled: true, target: { kind: "apps", apps: ["/a"] }, when: { kind: "schedule", days: [1], from: "22:00", to: "07:00" }, then: { kind: "block" } };
    expect(await sent(() => remote.setComputerLimit("d", 70_000, null))).toEqual({ cmd: "computer_limit_set", down: 70_000, up: null });
    expect(await sent(() => remote.saveAutoRule("d", rule))).toEqual({ cmd: "auto_rule_save", rule: { ...rule, id: null } });
    expect(await sent(() => remote.deleteAutoRule("d", 3))).toEqual({ cmd: "auto_rule_delete", id: 3 });
    // This computer gets the same.
    expect(await sent(() => localRules([]).save({ ...rule, id: 3 }))).toEqual({ cmd: "auto_rule_save", rule: { ...rule, id: 3 } });
  });

  it("changes the protection of both computers with the same requests", async () => {
    const sites = { enabled: true, blocked: ["example.com"], allowed: [], lists: ["ads"], block_encrypted_dns: true };
    const draft = { adapter: "wg0", programs: ["/a"], allow_lan: false };
    for (const [api, request] of [[remoteProtection("d"), () => invoke.mock.lastCall![1].request], [localProtection, () => invoke.mock.lastCall![1].request]] as const) {
      const sent = async (run: () => Promise<unknown>) => { await run(); return request(); };
      expect(await sent(api.ask)).toEqual({ cmd: "ask" });
      expect(await sent(() => api.setAsk(true))).toEqual({ cmd: "ask_set", mode: "ask" });
      expect(await sent(() => api.answer("/a", true, false))).toEqual({ cmd: "ask_answer", path: "/a", allow: true, for: "always" });
      expect(await sent(() => api.answer("/a", false, true))).toEqual({ cmd: "ask_answer", path: "/a", allow: false, for: "restart" });
      expect(await sent(() => api.forget("/a"))).toEqual({ cmd: "ask_forget", path: "/a" });
      expect(await sent(api.countries)).toEqual({ cmd: "countries" });
      expect(await sent(() => api.setCountries(true, ["CN"], ["/a"]))).toEqual({ cmd: "countries_set", enabled: true, codes: ["CN"], except_apps: ["/a"] });
      expect(await sent(api.guard)).toEqual({ cmd: "vpn_guard" });
      expect(await sent(() => api.setGuard(true, draft))).toEqual({ cmd: "vpn_guard_set", enabled: true, ...draft });
      expect(await sent(api.sites)).toEqual({ cmd: "sites" });
      expect(await sent(() => api.setSites(sites))).toEqual({ cmd: "sites_set", ...sites });
      expect(await sent(() => api.checkSite("example.com"))).toEqual({ cmd: "sites_check", name: "example.com" });
    }
  });

  it("knows an older service by its answer", async () => {
    // From src-tauri/src/client.rs.
    invoke.mockRejectedValue("This app and the Nettle service are different versions. Update both, then restart the service with: sudo systemctl restart nettled");
    expect(isOutdated(await localRules([]).rules().then(() => "", (e: Error) => e.message))).toBe(true);
    expect(isOutdated(await localProtection.guard().then(() => "", (e: Error) => e.message))).toBe(true);
    invoke.mockRejectedValue("Nettle is locked on this PC.");
    expect(await localRules([]).remove(1).catch((e: Error) => e.message)).toBe("Nettle is locked on this PC.");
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
