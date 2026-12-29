// SPDX-License-Identifier: GPL-3.0-or-later

// The commands and events of remoteTypes.ts, with types.

import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  readApps, readConnections, readIcon, readLimits, readLive, readLock, readRules, readStatus, readUsage,
} from "./components/remote/read";
import { readAutoRules, readComputerLimit, sameFolder, type AutoRule, type ComputerLimit } from "./components/rules/logic";
import {
  readAsk, readCountries, readSiteCheck, readSites, readVpnGuard, type Ask, type Countries, type GuardDraft, type SiteDecision, type Sites, type SitesChange, type VpnGuard,
} from "./components/protection/logic";
import type { PickableApp } from "./components/rules/RuleDialog";
import type {
  FoundPc, HostKey, HostStatus, LockStatus, RemoteAccess, RemoteDevice, RemoteState, ServerInput,
} from "./remoteTypes";

// The browser preview answers from sample data. Production builds leave all of it out.
const sample = import.meta.env.DEV && !isTauri() && new URLSearchParams(globalThis.location?.search).has("preview")
  ? import("./components/remote/sample") : null;

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  return sample ? ((await sample).answer(command, args) as Promise<T>) : invoke<T>(command, args);
}

/** Calls `ready` once events can arrive, so that nothing is missed between a first load and an event. */
function on<T>(event: string, handler: (payload: T) => void, ready: () => void): () => void {
  let stopped = false;
  let stop = () => {};
  const started = sample
    ? sample.then(s => s.subscribe(event, payload => handler(payload as T)))
    : listen<T>(event, e => handler(e.payload));
  started
    .then(fn => { if (stopped) fn(); else stop = fn; })
    .catch(() => {})
    .then(() => { if (!stopped) ready(); });
  return () => { stopped = true; stop(); };
}

const ask = (id: string, request: { cmd: string } & Record<string, unknown>) => call<unknown>("remote_request", { id, request });

export const remote = {
  list: () => call<RemoteDevice[]>("remote_list"),
  addServer: (input: ServerInput) => call<RemoteDevice>("remote_add_server", { input }),
  updateServer: (id: string, input: ServerInput) => call<RemoteDevice>("remote_update_server", { id, input }),
  rename: (id: string, name: string) => call<RemoteDevice>("remote_rename", { id, name }),
  remove: (id: string) => call<void>("remote_remove", { id }),
  connect: (id: string) => call<void>("remote_connect", { id }),
  disconnect: (id: string) => call<void>("remote_disconnect", { id }),
  hostKeys: (id: string) => call<HostKey[]>("remote_host_keys", { id }),
  trustHost: (id: string, fingerprints: string[]) => call<void>("remote_trust_host", { id, fingerprints }),
  findPcs: () => call<FoundPc[]>("remote_find_pcs"),
  pair: (pc: FoundPc, code: string) => call<RemoteDevice>("remote_pair", { endpointId: pc.endpoint_id, name: pc.name, code }),
  onState: (handler: (change: { id: string; status: RemoteState }) => void, ready: () => void) =>
    on("nettle:remote-state", handler, ready),

  status: (id: string) => ask(id, { cmd: "status" }).then(readStatus),
  live: (id: string) => ask(id, { cmd: "live" }).then(readLive),
  apps: (id: string) => ask(id, { cmd: "apps" }).then(readApps),
  usage: (id: string, days: number) => ask(id, { cmd: "usage", app: null, days }).then(readUsage),
  connections: (id: string, limit: number) => ask(id, { cmd: "connections", app: null, limit }).then(readConnections),
  rules: (id: string) => ask(id, { cmd: "rules" }).then(readRules),
  limits: (id: string) => ask(id, { cmd: "limits" }).then(readLimits),
  computerLimit: (id: string) => ask(id, { cmd: "computer_limit" }).then(readComputerLimit),
  setComputerLimit: (id: string, down: number | null, up: number | null) => ask(id, { cmd: "computer_limit_set", down, up }).then(readComputerLimit),
  autoRules: (id: string) => ask(id, { cmd: "auto_rules" }).then(readAutoRules),
  saveAutoRule: (id: string, rule: AutoRule) => ask(id, { cmd: "auto_rule_save", rule: { ...rule, id: rule.id || null } }),
  deleteAutoRule: (id: string, rule: number) => ask(id, { cmd: "auto_rule_delete", id: rule }),
  icon: (id: string, app: string) => call<unknown>("remote_icon", { id, app }).then(readIcon),
  block: (id: string, app: string, directions: Array<"in" | "out">, seconds: number | null) =>
    ask(id, { cmd: "block", app, directions, seconds }),
  unblock: (id: string, app: string) => ask(id, { cmd: "unblock", app }),
  limit: (id: string, app: string, change: { down: number | null; up: number | null; off: boolean }) =>
    ask(id, { cmd: "limit", app, ...change }),
  panic: (id: string) => ask(id, { cmd: "panic" }),

  hostStatus: () => call<HostStatus>("remote_host_status"),
  hostEnable: (enabled: boolean) => call<HostStatus>("remote_host_enable", { enabled }),
  hostStartPairing: () => call<HostStatus>("remote_host_start_pairing"),
  hostStopPairing: () => call<HostStatus>("remote_host_stop_pairing"),
  hostAnswer: (requestId: string, access: RemoteAccess | null) => call<HostStatus>("remote_host_answer", { requestId, access }),
  hostSetAccess: (id: string, access: RemoteAccess) => call<HostStatus>("remote_host_set_access", { id, access }),
  hostForget: (id: string) => call<HostStatus>("remote_host_forget", { id }),
  lockStatus: (id: string) => call<unknown>("remote_lock_status", { id }).then(readLock),
  lockRequest: (id: string) => call<void>("remote_lock_request", { id }),
  lockPasscode: (id: string, passcode: string | null) => call<void>("remote_lock_passcode", { id, passcode }),
  lockOff: (id: string) => call<void>("remote_lock_off", { id }),
  onHost: (handler: (status: HostStatus) => void, ready: () => void) => on("nettle:remote-host", handler, ready),
};

export type AdminAction = "on" | "off" | "open" | "passcode";

/** The lock of this PC. */
export const lockApi = {
  status: () => call<LockStatus>("lock_status"),
  open: (passcode: string) => call<void>("lock_open", { passcode }),
  close: () => call<void>("lock_close"),
  remove: (passcode: string) => call<void>("lock_remove", { passcode }),
  setPasscode: (passcode: string | null, old: string) => call<void>("lock_set_passcode", { new: passcode, old }),
  /** Windows asks for an administrator. Resolves to false if someone said no. */
  asAdmin: (action: AdminAction, passcode: string | null = null) => call<boolean>("lock_as_admin", { action, passcode }),
  answer: (id: string, accept: boolean) => call<HostStatus>("lock_answer", { id, accept }),
  onChange: (handler: () => void, ready: () => void) => on<unknown>("nettle:lock-changed", handler, ready),
  onRefused: (handler: (window: string) => void) => on<string>("nettle:locked", handler, () => {}),
};

/** The limits and schedules of one computer. */
export interface RulesApi {
  limit: () => Promise<ComputerLimit>;
  setLimit: (down: number | null, up: number | null) => Promise<unknown>;
  rules: () => Promise<ReturnType<typeof readAutoRules>>;
  save: (rule: AutoRule) => Promise<unknown>;
  remove: (id: number) => Promise<unknown>;
  /** Other programs that belong to an app. */
  related: (app: PickableApp) => Promise<PickableApp[]>;
}

export const localRules: RulesApi = {
  limit: () => call<unknown>("get_computer_limit").then(readComputerLimit),
  setLimit: (downloadBps, uploadBps) => call<unknown>("set_computer_limit", { downloadBps, uploadBps }),
  rules: () => call<unknown>("get_auto_rules").then(readAutoRules),
  save: rule => call<unknown>("save_auto_rule", { rule: { ...rule, id: rule.id || null } }),
  remove: id => call<unknown>("delete_auto_rule", { id }),
  related: async app => (app.id ? await call<Array<{ exe_path: string; name: string }>>("get_speed_group_related", { appId: app.id }) : [])
    .map(({ exe_path, name }) => ({ path: exe_path, name })),
};

/** `apps` are those a rule can be for. Another computer cannot be asked which programs belong together. */
export const remoteRules = (id: string, os: "linux" | "windows", apps: PickableApp[]): RulesApi => ({
  limit: () => remote.computerLimit(id),
  setLimit: (down, up) => remote.setComputerLimit(id, down, up),
  rules: () => remote.autoRules(id),
  save: rule => remote.saveAutoRule(id, rule),
  remove: rule => remote.deleteAutoRule(id, rule),
  related: async app => sameFolder(app, apps, os),
});

/** Ask before connecting, blocked websites, blocked countries and the VPN guard of one computer. */
export interface ProtectionApi {
  ask: () => Promise<Ask>;
  setAsk: (on: boolean) => Promise<unknown>;
  answer: (path: string, allow: boolean, untilRestart: boolean) => Promise<unknown>;
  /** The program is asked about again. */
  forget: (path: string) => Promise<unknown>;
  countries: () => Promise<Countries>;
  setCountries: (enabled: boolean, codes: string[], exceptApps: string[]) => Promise<unknown>;
  guard: () => Promise<VpnGuard>;
  setGuard: (enabled: boolean, draft: GuardDraft) => Promise<unknown>;
  sites: () => Promise<Sites>;
  setSites: (change: SitesChange) => Promise<unknown>;
  /** Whether a name is blocked, and by what. */
  checkSite: (name: string) => Promise<SiteDecision>;
}

const duration = (untilRestart: boolean) => (untilRestart ? "restart" : "always");

export const localProtection: ProtectionApi = {
  ask: () => call<unknown>("get_ask").then(readAsk),
  setAsk: on => call<unknown>("set_ask", { mode: on ? "ask" : "off" }),
  answer: (path, allow, untilRestart) => call<unknown>("answer_ask", { path, allow, for: duration(untilRestart) }),
  forget: path => call<unknown>("forget_ask", { path }),
  countries: () => call<unknown>("get_countries").then(readCountries),
  setCountries: (enabled, codes, exceptApps) => call<unknown>("set_countries", { enabled, codes, exceptApps }),
  guard: () => call<unknown>("get_vpn_guard").then(readVpnGuard),
  setGuard: (enabled, { adapter, programs, allow_lan }) => call<unknown>("set_vpn_guard", { enabled, adapter, programs, allowLan: allow_lan }),
  sites: () => call<unknown>("get_sites").then(readSites),
  setSites: ({ enabled, blocked, allowed, lists, block_encrypted_dns }) =>
    call<unknown>("set_sites", { enabled, blocked, allowed, lists, blockEncryptedDns: block_encrypted_dns }),
  checkSite: name => call<unknown>("check_site", { name }).then(readSiteCheck),
};

export const remoteProtection = (id: string): ProtectionApi => ({
  ask: () => ask(id, { cmd: "ask" }).then(readAsk),
  setAsk: on => ask(id, { cmd: "ask_set", mode: on ? "ask" : "off" }),
  answer: (path, allow, untilRestart) => ask(id, { cmd: "ask_answer", path, allow, for: duration(untilRestart) }),
  forget: path => ask(id, { cmd: "ask_forget", path }),
  countries: () => ask(id, { cmd: "countries" }).then(readCountries),
  setCountries: (enabled, codes, except_apps) => ask(id, { cmd: "countries_set", enabled, codes, except_apps }),
  guard: () => ask(id, { cmd: "vpn_guard" }).then(readVpnGuard),
  setGuard: (enabled, draft) => ask(id, { cmd: "vpn_guard_set", enabled, ...draft }),
  sites: () => ask(id, { cmd: "sites" }).then(readSites),
  setSites: change => ask(id, { cmd: "sites_set", ...change }),
  checkSite: name => ask(id, { cmd: "sites_check", name }).then(readSiteCheck),
});

/** The window that asks about a new program. */
export const askPopup = {
  /** Paths of waiting programs that the user put off. */
  later: () => call<string[]>("ask_popup_later"),
  /** Closes the window. It comes back only for a program that is not in `later`. */
  close: (later: string[]) => call<void>("ask_popup_close", { later }),
  /** Opens Nettle at the questions, and asks to unlock it. */
  openNettle: (unlock: boolean, later: string[]) => call<void>("ask_popup_open_nettle", { unlock, later }),
  /** The page that the main window should open now. */
  takePending: () => call<{ unlock: boolean } | null>("take_pending_protection"),
  onOpen: (handler: () => void, ready: () => void) => on<unknown>("nettle:open-protection", handler, ready),
  onChange: (handler: () => void) => on<unknown>("nettle:ask-changed", handler, () => {}),
};
