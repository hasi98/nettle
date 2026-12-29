// SPDX-License-Identifier: GPL-3.0-or-later

// Ask before connecting, blocked websites, blocked countries and VPN guard without React or Tauri: reading answers, sentences and states.
// This file imports nothing, so that both desktop apps can use the same copy.

export interface BlockedToday { code: string; count: number; last_app: string; last_time: number | null }

export interface Countries {
  enabled: boolean;
  codes: string[];
  except_apps: string[];
  available: boolean;
  error: string | null;
  /** When the country data was made. */
  data_date: number | null;
  blocked_today: BlockedToday[];
}

export interface Question {
  id: number;
  /** As the service sent it. Show it with `shownPath`. */
  path: string;
  name: string;
  publisher: string | null;
  remote_ip: string;
  host: string | null;
  country: string | null;
  port: number | null;
  protocol: string;
  last: number | null;
  tries: number;
}

export interface Answer { path: string; name: string; allow: boolean; until_restart: boolean; time: number | null; known_before: boolean }

export interface Ask {
  on: boolean;
  available: boolean;
  error: string | null;
  waiting: Question[];
  answers: Answer[];
}

export interface Adapter { id: string; name: string; up: boolean; likely_vpn: boolean; program: string | null }

export interface GuardDraft { adapter: string; programs: string[]; allow_lan: boolean }

export interface VpnGuard extends GuardDraft {
  enabled: boolean;
  adapter_name: string;
  available: boolean;
  error: string | null;
  adapter_up: boolean;
  /** The VPN is down and the internet is blocked now. */
  blocking: boolean;
  adapters: Adapter[];
}

export interface BlockList {
  id: string;
  name: string;
  author: string;
  url: string | null;
  licence: string;
  on: boolean;
  state: "off" | "loading" | "ready" | "failed";
  domains: number;
  /** Lines of the list that cannot be used here. */
  skipped: number;
  updated: number | null;
  error: string | null;
}

export type SiteReason = "list" | "user" | "schedule" | "encrypted_dns";
/** `entry` is the id of the list, or the website of the user or of the schedule. */
export interface SiteDecision { name: string; blocked: boolean; reason: SiteReason | null; entry: string }
export interface BlockedSite extends SiteDecision { count: number; last: number | null }

/** What is sent. `lists` are the ids of those that are on. */
export interface SitesChange { enabled: boolean; blocked: string[]; allowed: string[]; lists: string[]; block_encrypted_dns: boolean }

export interface Sites extends Omit<SitesChange, "lists"> {
  available: boolean;
  error: string | null;
  note: string | null;
  lists: BlockList[];
  /** Websites of automatic rules that are blocked now. */
  scheduled: string[];
  blocked_today: number;
  recent: BlockedSite[];
}

export type Os = "linux" | "windows";

export const MAX_COUNTRIES = 250;
export const MAX_APPS = 64;
export const MAX_SITES = 500;
/** Clicks and keys that were meant for something else must not answer a question that just appeared. */
export const SETTLE_MS = 800;
const MAX_NAME = 60;

// --- Text from programs and other computers ---

const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202f\u205f-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb]|[\u{e0000}-\u{e0fff}]/gu;

/** Text without characters that hide or reorder what is shown. */
export const plain = (text: string) => text.replace(HIDDEN, " ").replace(/\s+/g, " ").trim();

const cut = (text: string, most = MAX_NAME) => {
  const letters = [...text];
  return letters.length > most ? `${letters.slice(0, most - 1).join("").trimEnd()}…` : text;
};

/** The end of a host name tells who owns it, so a long one is cut in the middle. */
export function shownHost(host: string, most = MAX_NAME): string {
  const letters = [...plain(host)];
  if (letters.length <= most) return letters.join("");
  const end = Math.ceil((most - 1) * 0.7);
  return `${letters.slice(0, most - 1 - end).join("")}…${letters.slice(-end).join("")}`;
}

/** The whole path. A hidden character shows as a mark, because it can be there to deceive. */
export const shownPath = (path: string) => path.replace(HIDDEN, "\ufffd");

export const fileName = (path: string) => cut(plain(path.split(/[\\/]/).pop() ?? "") || plain(path));
export const pathKey = (path: string, os: Os) => (os === "windows" ? path.toLowerCase() : path);
export const isFullPath = (path: string, os: Os) =>
  path.length <= 1024 && (os === "windows" ? /^[a-z]:\\[^<>:"/|?*]*[^<>:"/|?*\\. ]$/i : /^\/.*[^/]$/).test(path) && !/[\\/]\.{1,2}([\\/]|$)/.test(path) && shownPath(path) === path;

// --- Answers of the service, or of another computer ---

type Fields = Record<string, unknown>;
const fields = (v: unknown): Fields => (v && typeof v === "object" ? (v as Fields) : {});
const text = (v: unknown) => (typeof v === "string" ? v : "");
const rows = (v: unknown): Fields[] => (Array.isArray(v) ? v.map(fields) : []);
const count = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);
const time = (v: unknown) => count(v) || null;
const message = (v: unknown) => cut(plain(text(v)), 400) || null;
const paths = (v: unknown) => (Array.isArray(v) ? [...new Set(v.filter((p): p is string => typeof p === "string" && p !== ""))] : []);
const nameOf = (v: unknown, path: string) => cut(plain(text(v))) || fileName(path);

const code = (v: unknown) => (/^[a-z]{2}$/i.test(text(v)) ? text(v).toUpperCase() : null);

export function readCountries(answer: unknown): Countries {
  const a = fields(answer);
  const codes = Array.isArray(a.codes) ? a.codes.map(code).filter(c => c !== null) : [];
  return {
    enabled: a.enabled === true, codes: [...new Set(codes)], except_apps: paths(a.except_apps),
    available: a.available !== false, error: message(a.error), data_date: time(a.data_date),
    blocked_today: rows(a.blocked_today).flatMap(b => {
      const found = code(b.code);
      return found ? [{ code: found, count: count(b.count), last_app: cut(plain(text(b.last_app))), last_time: time(b.last_time) }] : [];
    }).sort((x, y) => y.count - x.count),
  };
}

export function readAsk(answer: unknown): Ask {
  const a = fields(answer);
  return {
    on: a.mode === "ask", available: a.available !== false, error: message(a.error),
    waiting: rows(a.waiting).filter(q => text(q.path)).map(q => {
      const path = text(q.path);
      return {
        id: count(q.id), path, name: nameOf(q.name, path), publisher: cut(plain(text(q.publisher))) || null,
        remote_ip: cut(plain(text(q.remote_ip))), host: plain(text(q.host)) || null, country: code(q.country), port: time(q.port),
        protocol: cut(plain(text(q.protocol)), 10).toUpperCase(), last: time(q.last), tries: count(q.tries),
      };
    }),
    answers: rows(a.answers).filter(r => text(r.path)).map(r => ({
      path: text(r.path), name: nameOf(r.name, text(r.path)), allow: r.allow === true, until_restart: r.until_restart === true,
      time: time(r.time), known_before: r.known_before === true,
    })),
  };
}

export function readVpnGuard(answer: unknown): VpnGuard {
  const a = fields(answer);
  const adapters = rows(a.adapters).filter(d => text(d.id)).map(d => ({
    id: text(d.id), name: cut(plain(text(d.name)) || plain(text(d.id))), up: d.up === true, likely_vpn: d.likely_vpn === true, program: text(d.program) || null,
  }));
  const adapter = text(a.adapter);
  return {
    enabled: a.enabled === true, adapter, programs: paths(a.programs), allow_lan: a.allow_lan !== false,
    adapter_name: cut(plain(text(a.adapter_name))) || adapters.find(d => d.id === adapter)?.name || cut(plain(adapter)),
    available: a.available !== false, error: message(a.error), adapter_up: a.adapter_up === true, blocking: a.blocking === true,
    adapters: adapters.sort((x, y) => Number(y.likely_vpn) - Number(x.likely_vpn) || Number(y.up) - Number(x.up) || x.name.localeCompare(y.name)),
  };
}

const REASONS: SiteReason[] = ["list", "user", "schedule", "encrypted_dns"];
const STATES: Array<BlockList["state"]> = ["off", "loading", "ready", "failed"];
const names = (v: unknown) => (Array.isArray(v) ? [...new Set(v.filter((n): n is string => typeof n === "string").map(plain).filter(Boolean))] : []);

function readDecision(answer: Fields): SiteDecision {
  return { name: plain(text(answer.name)), blocked: answer.blocked === true, reason: REASONS.find(r => r === answer.reason) ?? null, entry: plain(text(answer.entry)) };
}
export const readSiteCheck = (answer: unknown) => readDecision(fields(answer));

export function readSites(answer: unknown): Sites {
  const a = fields(answer);
  return {
    enabled: a.enabled === true, blocked: names(a.blocked), allowed: names(a.allowed), block_encrypted_dns: a.block_encrypted_dns === true,
    available: a.available !== false, error: message(a.error), note: message(a.note),
    lists: rows(a.lists).filter(l => text(l.id)).map(l => ({
      id: text(l.id), name: cut(plain(text(l.name)) || plain(text(l.id)), 80), author: cut(plain(text(l.author))), licence: cut(plain(text(l.licence))),
      // The answer can come from another computer, and a click opens this in the browser.
      url: /^https:\/\/[a-z0-9.-]+(\/[!-~]*)?$/i.test(text(l.url)) ? text(l.url) : null,
      on: l.on === true, state: STATES.find(s => s === l.state) ?? "off", domains: count(l.domains), skipped: count(l.skipped), updated: time(l.updated), error: message(l.error),
    })),
    scheduled: names(a.scheduled), blocked_today: count(a.blocked_today),
    recent: rows(a.recent).filter(r => text(r.name)).map(r => ({ ...readDecision({ ...r, blocked: true }), count: count(r.count), last: time(r.last) }))
      .sort((x, y) => (y.last ?? 0) - (x.last ?? 0)),
  };
}

/** What an older Nettle says to these requests. */
export const isOutdated = (error: string) => /unknown request|404 not found/i.test(error);

export function outdatedHelp(computer: string | null, os: Os, what = "Protection"): { title: string; text: string } {
  if (computer === null) return {
    title: "Nettle needs updating",
    text: "The monitoring service is older than this window. Install the newest version of Nettle to use this.",
  };
  return {
    title: `Nettle on ${computer} needs updating`,
    text: `${what} needs a newer version. ${os === "windows" ? "On that PC, open Settings > Updates." : "Install the newest Nettle for Linux there."}`,
  };
}

export interface Status { text: string; tone: "on" | "bad" | "off" }

/** The parts of the page. Each has a tile. */
export type PartId = "sites" | "countries" | "ask" | "guard" | "modes" | "priorities";

const list = (parts: string[]) => (parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`);
const many = (n: number, one: string, more = `${one}s`) => `${n} ${n === 1 ? one : more}`;

// --- Countries ---

/** ISO 3166-1, and Kosovo. The names come from the system. */
export const COUNTRY_CODES = ("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ "
  + "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI "
  + "GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK "
  + "LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH "
  + "PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO "
  + "TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW").split(" ");

let regions: Intl.DisplayNames | null | undefined;
export function countryName(country: string): string {
  try {
    regions ??= new Intl.DisplayNames(["en"], { type: "region" });
    return regions.of(country) ?? country;
  } catch {
    return country;
  }
}

export const byName = (codes: string[]) => [...codes].sort((a, b) => countryName(a).localeCompare(countryName(b), "en"));

/** What the user chose: these are blocked, or only these are allowed. The service only knows blocked ones. */
export interface Selection { only: boolean; codes: string[] }

export function toSelection(blocked: string[]): Selection {
  const only = blocked.length > COUNTRY_CODES.length / 2;
  return { only, codes: byName(only ? COUNTRY_CODES.filter(c => !blocked.includes(c)) : blocked) };
}

export const toCodes = ({ only, codes }: Selection) => (only ? COUNTRY_CODES.filter(c => !codes.includes(c)) : [...codes].sort());

const countries = (codes: string[]) => (codes.length > 3 ? many(codes.length, "country", "countries") : list(codes.map(countryName)));

export function countriesStatus(c: Countries): Status {
  if (!c.available) return { text: c.error ? "Not available." : "Blocking countries does not work on this computer now.", tone: "bad" };
  const { only, codes } = toSelection(c.codes);
  if (!c.enabled) return { text: !c.codes.length ? "Off" : only ? `Off. Only ${countries(codes) || "no country"} would be allowed.` : `Off. ${many(codes.length, "country", "countries")} chosen.`, tone: "off" };
  if (!c.codes.length) return { text: "On, but no country is chosen.", tone: "bad" };
  if (c.error) return { text: "On, but there is a problem.", tone: "bad" };
  return { text: !only ? `Connections with ${countries(codes)} are blocked.` : codes.length ? `Only connections with ${countries(codes)} are allowed.` : "Connections with all countries are blocked.", tone: "on" };
}

/** What the user must know before this works. Null when there is nothing to warn about. */
export function countriesWarning(selection: Selection): string | null {
  const { only, codes } = selection;
  if (only) {
    return `All other countries are blocked, ${COUNTRY_CODES.length - codes.length} in total. Many websites and apps use servers abroad and will stop working, also updates and email. `
      + `${codes.includes("US") ? "Keep your own country in the list." : "Keep your own country in the list, and think about the United States, where many services run."}`;
  }
  return codes.includes("US") ? "Many websites and apps from all over the world use servers in the United States. They will stop working." : null;
}

/** Whether the switch works without asking for anything first. */
export const countriesReady = (c: Countries) => c.codes.length > 0 && countriesWarning(toSelection(c.codes)) === null;

export function countriesProblem({ only, codes }: Selection): string | null {
  if (!codes.length) return only ? "Choose at least one country to allow." : "Choose at least one country to block.";
  return toCodes({ only, codes }).length > MAX_COUNTRIES ? `At most ${MAX_COUNTRIES} countries can be blocked.` : null;
}

// --- Ask before connecting ---

export function askStatus(ask: Ask): Status {
  if (!ask.available) return { text: ask.error ? "Not available." : "This does not work on this computer now.", tone: "bad" };
  if (!ask.on) return { text: "Off", tone: "off" };
  if (ask.error) return { text: "On, but there is a problem.", tone: "bad" };
  const n = ask.waiting.length;
  return { text: n ? `On. ${many(n, "program is", "programs are")} waiting for an answer.` : "On. No program is waiting.", tone: "on" };
}

/** Like "example.com (203.0.113.9), Germany, port 443". */
export function targetText(q: Question): string {
  const host = q.host && shownHost(q.host);
  return [host && q.remote_ip ? `${host} (${q.remote_ip})` : host || q.remote_ip || "Unknown address", q.country && countryName(q.country), q.port && `port ${q.port}`]
    .filter(Boolean).join(", ");
}

export const publisherText = (publisher: string | null) => (publisher ? `Publisher: ${publisher}` : "Publisher unknown");
export const triesText = (tries: number) => (tries > 1 ? `${many(tries, "try", "tries")} so far` : "First try");

export function answerText(a: Answer): string {
  return `${a.allow ? "Allowed" : "Blocked"}${a.until_restart ? " until restart" : a.known_before ? ", known before" : ""}`;
}

export const afterAnswer = (name: string, allow: boolean, untilRestart: boolean) =>
  `${name} is ${allow ? "allowed" : "blocked"}${untilRestart ? " until the PC restarts" : ""}.${allow ? " If it does not connect by itself, try again in the program." : ""}`;

/** Newest first. Programs known before have no answer of the user, so they come last. */
export function findAnswers(answers: Answer[], search: string): Answer[] {
  const query = search.trim().toLowerCase();
  return answers.filter(a => `${a.name}\n${a.path}`.toLowerCase().includes(query))
    .sort((a, b) => Number(a.known_before) - Number(b.known_before) || (b.time ?? 0) - (a.time ?? 0) || a.name.localeCompare(b.name));
}

export interface AskMark { text: string; blocked: boolean }

/** Marks in the list of apps. */
export function askMarks(ask: Ask | null, os: Os): Map<string, AskMark> {
  const marks = new Map<string, AskMark>();
  if (!ask?.on) return marks;
  for (const a of ask.answers) if (!a.allow) marks.set(pathKey(a.path, os), { text: "Blocked in Protection", blocked: true });
  for (const q of ask.waiting) marks.set(pathKey(q.path, os), { text: "Waiting for your answer", blocked: true });
  return marks;
}

// --- VPN guard ---

export function guardStatus(g: VpnGuard): Status {
  if (!g.available) return { text: g.error ? "Not available." : "This does not work on this computer now.", tone: "bad" };
  if (!g.enabled) return { text: "Off", tone: "off" };
  if (g.blocking) return { text: "VPN is off, internet is blocked.", tone: "bad" };
  // Never promise a protection that is not certain.
  if (g.error || !g.adapter_up) return { text: "On, but there is a problem. Traffic may leave outside the VPN.", tone: "bad" };
  return { text: `Protected. The internet is only used through ${g.adapter_name || "the VPN"}.`, tone: "on" };
}

/** Adapters to choose from, with the saved one also while it does not exist. */
export function adapterChoices(g: VpnGuard): Array<{ id: string; label: string }> {
  const known = g.adapters.map(a => ({ id: a.id, label: `${a.name} (${[a.likely_vpn && "VPN", a.up ? "connected" : "not connected"].filter(Boolean).join(", ")})` }));
  return !g.adapter || g.adapters.some(a => a.id === g.adapter) ? known : [{ id: g.adapter, label: `${g.adapter_name} (not connected)` }, ...known];
}

/** Another adapter, with its program when Nettle knows it and the user has not chosen any. */
export function pickAdapter(draft: GuardDraft, id: string, adapters: Adapter[]): GuardDraft {
  const programOf = (adapter: string) => adapters.find(a => a.id === adapter)?.program ?? null;
  const suggested = programOf(draft.adapter);
  const own = draft.programs.filter(p => p !== suggested);
  const program = programOf(id);
  return { ...draft, adapter: id, programs: own.length || !program ? own : [program] };
}

export const guardDraft = ({ adapter, programs, allow_lan }: GuardDraft): GuardDraft => ({ adapter, programs, allow_lan });
export const sameDraft = (a: GuardDraft, b: GuardDraft) =>
  a.adapter === b.adapter && a.allow_lan === b.allow_lan && a.programs.length === b.programs.length && a.programs.every(p => b.programs.includes(p));

/** What happens when this is turned on now. The first line is the most important one. */
export function guardEffects(draft: GuardDraft, g: VpnGuard): string[] {
  const adapter = g.adapters.find(a => a.id === draft.adapter);
  const name = adapter?.name ?? (draft.adapter === g.adapter ? g.adapter_name : "The VPN");
  return [
    adapter?.up
      ? `The internet is only used through ${name}. When the VPN drops, the internet is blocked until it is back.`
      : `${name} is not connected now. The internet is blocked at once, until the VPN connects.`,
    ...(draft.programs.length ? [] : ["No VPN program is chosen. If your VPN needs one to connect, it may not get through."]),
    ...(draft.allow_lan ? [] : ["Printers, shared folders and other devices in your local network cannot be reached outside the VPN."]),
    "While the VPN is down, names of websites can still be looked up outside it. The VPN needs this to find its server.",
  ];
}

// --- Websites ---

const NOT_A_SITE = "This is not the name of a website.";
export const NO_SITE = "Enter a website, for example example.com.";

/** The name of the website in an address, by the same rules as in the service. */
export function siteName(typed: string): { name: string } | { why: string } {
  let name = typed.trim();
  const scheme = name.indexOf("://");
  if (scheme >= 0) {
    if (!/^[a-z0-9+.-]+$/i.test(name.slice(0, scheme))) return { why: NOT_A_SITE };
    name = name.slice(scheme + 3);
  }
  name = name.split(/[/?#\\]/)[0].split("@").pop()!;
  const ip = { why: "This is an IP address. Enter the name of a website." };
  if (name.startsWith("[") || /^[0-9a-f.]*:[0-9a-f.]*:[0-9a-f:.]*$/i.test(name)) return ip;
  const port = /^([^:]*):([^:]*)$/.exec(name);
  if (port && /^[0-9]*$/.test(port[2])) name = port[1];
  if (/[^\u0000-\u007f]/.test(name)) {
    try { name = new URL(`http://${name}`).hostname; } catch { return { why: NOT_A_SITE }; }
  }
  name = name.replace(/^\*\./, "").replace(/\.$/, "").toLowerCase();
  if (!name) return { why: NO_SITE };
  if (name.length > 253) return { why: "This name is too long for a website." };
  if (!name.split(".").every(label => /^[a-z0-9_-]{1,63}$/.test(label))) return { why: NOT_A_SITE };
  if (/(^|\.)(\d+|0x[^.]*)$/.test(name)) return ip;
  if (/(^|\.)localhost$/.test(name) || name === "localhost.localdomain") return { why: "This is the name of this computer, not a website." };
  const broad = (n: string) => !n.includes(".") || /^(ac|co|com|edu|gov|mil|net|org)\.[^.]{2}$/.test(n);
  if (!name.includes(".")) return { why: `Enter the whole name, for example ${name}.com.` };
  if (broad(name)) return { why: "This covers too many websites. Add the name before it, for example example.com." };
  const rest = name.replace(/^www\./, "");
  return { name: broad(rest) ? name : rest };
}

export interface TypedSites { names: string[]; refused: Array<{ text: string; why: string }> }

// A comma can be part of a link. Behind a path it only ends the link when another link follows.
const PIECE = /[a-z][a-z0-9+.-]*:\/\/[^\s,;/?#]+(?:\/(?=[,;\s]|$)|[/?#]\S*?(?=[,;]*(?:\s|$)|[,;]+[a-z][a-z0-9+.-]*:\/\/))?|[^\s,;]+/gi;

/** Reads pasted addresses: names or whole links, with spaces, lines or commas between them. */
export function readTyped(typed: string): TypedSites {
  const names = new Set<string>();
  const refused = new Map<string, string>();
  for (const piece of typed.match(PIECE) ?? []) {
    const address = piece.replace(/^["'`<>(){}“”‘’«»]+|["'`<>(){}“”‘’«»]+$/g, "");
    if (!/[\p{L}\p{N}]/u.test(address)) continue;
    const found = siteName(address);
    if ("name" in found) names.add(found.name);
    else refused.set(address, found.why);
  }
  return { names: [...names], refused: [...refused].map(([text, why]) => ({ text, why })) };
}

export const refusedText = (r: { text: string; why: string }) => `“${shownHost(r.text)}”: ${r.why}`;

export const sitesChange = ({ enabled, blocked, allowed, lists, block_encrypted_dns }: Sites): SitesChange =>
  ({ enabled, blocked, allowed, lists: lists.filter(l => l.on).map(l => l.id), block_encrypted_dns });

/** Turning blocking on has an effect. */
export const sitesReady = (s: SitesChange) => s.blocked.length + s.lists.length > 0 || s.block_encrypted_dns;

/** The list behind the switch for ads, and others that block the same. */
export const ADS = "ads";
const AD_LISTS = [ADS, "ads-strict", "adguard"];
export const adLists = (s: Sites) => s.lists.filter(l => l.on && AD_LISTS.includes(l.id));
export const setAds = (now: SitesChange, on: boolean): SitesChange => (on
  ? { ...now, enabled: true, lists: [...new Set([...now.lists, ADS])] }
  : { ...now, lists: now.lists.filter(id => !AD_LISTS.includes(id)) });

export type SiteSide = "blocked" | "allowed";

/** A website is only on one side. The last choice counts. Throws a message for the user. */
export function addSites(now: SitesChange, side: SiteSide, names: string[]): SitesChange {
  const other = side === "blocked" ? "allowed" : "blocked";
  const all = [...new Set([...now[side], ...names])];
  if (all.length > MAX_SITES) throw new Error(`At most ${MAX_SITES} websites can be ${side}. ${now[side].length} are in the list now.`);
  return { ...now, [side]: all, [other]: now[other].filter(n => !names.includes(n)) };
}

/** What the lists of the user say about a name. The longest entry that fits counts, and then the allowed one. */
export function ownChoice(name: string, { blocked, allowed }: Pick<Sites, "blocked" | "allowed">): SiteSide | null {
  for (let at = name.toLowerCase(); at; at = at.includes(".") ? at.slice(at.indexOf(".") + 1) : "") {
    if (allowed.includes(at)) return "allowed";
    if (blocked.includes(at)) return "blocked";
  }
  return null;
}

const LOCAL = /\.(arpa|home|internal|lan|local|localdomain)$/;
/** Behind these names are many websites that have nothing to do with each other. */
const SHARED = new Set(("1e100.net akadns.net akamai.net akamaiedge.net akamaihd.net akamaized.net amazonaws.com appspot.com azureedge.net azurefd.net azurewebsites.net "
  + "b-cdn.net blogspot.com cdn77.org cloudapp.net cloudflare.net cloudfront.net edgekey.net edgesuite.net fastly.net fastlylb.net firebaseapp.com github.io gitlab.io "
  + "googleusercontent.com gvt1.com herokuapp.com jsdelivr.net llnwd.net netlify.app onrender.com pages.dev trafficmanager.net vercel.app web.app windows.net workers.dev").split(" "));

/** What can be blocked for the name of a connection: the name itself, and then the whole website. */
export function siteChoices(host: string): string[] {
  const found = siteName(host);
  if (!("name" in found) || LOCAL.test(found.name)) return [];
  const parts = found.name.split(".");
  // Like co.uk, or.jp and gob.mx. A few names get one part more than they need, which only blocks less.
  const short = parts[parts.length - 1].length === 2 && parts[parts.length - 2].length <= 3;
  const whole = parts.slice(short ? -3 : -2).join(".");
  return whole === found.name || SHARED.has(whole) || !("name" in siteName(whole)) ? [found.name] : [found.name, whole];
}

/** Not for a name that was only looked up from the address: the website can have another one. */
export const canBlockSite = (host: string | null, likely: boolean) => host !== null && !likely && siteChoices(host).length > 0;

/** Blocks one website, also when blocking was off. */
export const blockSite = (now: SitesChange, name: string): SitesChange => ({ ...addSites(now, "blocked", [name]), enabled: true });

/** Takes `blockSite` back and keeps what was changed since. */
export function undoBlock(now: SitesChange, before: SitesChange, name: string): SitesChange {
  const back = { ...now, enabled: now.enabled && before.enabled };
  if (before.blocked.includes(name)) return back;
  return { ...back, blocked: now.blocked.filter(n => n !== name), allowed: before.allowed.includes(name) ? [...new Set([...now.allowed, name])] : now.allowed };
}

/** What else starts to work when blocking is turned on for one website. Null when it is on, or nothing else is chosen. */
export function alsoTurnsOn(s: Sites): string | null {
  const lists = s.lists.filter(l => l.on).length;
  const parts = [s.blocked.length && many(s.blocked.length, "website"), lists && many(lists, "block list"), s.block_encrypted_dns && "encrypted DNS in browsers"].filter(p => typeof p === "string");
  return s.enabled || !parts.length ? null : list(parts);
}

/** Firefox asks for this name to find out whether to use its own DNS. */
const FIREFOX_CANARY = "use-application-dns.net";

/** Whether a place in the list of allowed websites opens this name again. A schedule is changed at its rule. */
export const canAllow = (d: SiteDecision) => d.blocked && d.reason !== null && d.reason !== "schedule" && d.name !== FIREFOX_CANARY && "name" in siteName(d.name);

/** Like "in the list “Malware”". */
export function reasonText({ name, reason, entry }: SiteDecision, lists: BlockList[]): string {
  const under = entry && entry !== name ? shownHost(entry) : "";
  switch (reason) {
    case "list": return `in the list “${lists.find(l => l.id === entry)?.name ?? shownHost(entry)}”`;
    case "user": return under ? `blocked by you with ${under}` : "blocked by you";
    case "schedule": return under ? `on a schedule with ${under}` : "on a schedule";
    case "encrypted_dns": return "encrypted DNS";
    default: return "";
  }
}

export function checkText(d: SiteDecision, sites: Sites): Status {
  const name = shownHost(d.name);
  if (d.blocked) return { text: `${name} is blocked: ${reasonText(d, sites.lists) || "the reason is not known"}.`, tone: "bad" };
  const own = ownChoice(d.name, sites) === "allowed" ? `${name} is allowed by you.` : `${name} is not blocked.`;
  return { text: sites.enabled ? own : `${own} Blocking websites is off.`, tone: "on" };
}

export function sitesStatus(s: Sites): Status {
  if (!s.available) return { text: s.error ? "Not available." : "Blocking websites does not work on this computer now.", tone: "bad" };
  const on = s.lists.filter(l => l.on);
  const chosen = [s.blocked.length && many(s.blocked.length, "website"), on.length && many(on.length, "block list")].filter(p => typeof p === "string");
  // Automatic rules block websites also while the rest is off.
  if (!s.enabled && s.scheduled.length) return s.error ? { text: "Websites on a schedule are not blocked now.", tone: "bad" } : { text: "Off, except for websites on a schedule.", tone: "off" };
  if (!s.enabled) return { text: chosen.length ? `Off. ${list(chosen)} chosen.` : "Off", tone: "off" };
  if (s.error) return { text: "On, but there is a problem.", tone: "bad" };
  const ready = on.filter(l => l.domains > 0);
  const works = [s.blocked.length && many(s.blocked.length, "website"), ready.length && many(ready.length, "block list"), s.scheduled.length && "websites on a schedule",
    s.block_encrypted_dns && "encrypted DNS"].filter(p => typeof p === "string");
  if (!works.length) return on.length ? { text: "On, but no block list is loaded yet.", tone: "bad" } : { text: "On, but nothing is chosen.", tone: "off" };
  return { text: `On. Blocks ${list(works)}. ${s.blocked_today ? `${s.blocked_today.toLocaleString()} ${s.blocked_today === 1 ? "try" : "tries"} blocked today.` : "Nothing blocked today."}`, tone: "on" };
}

/** `date` writes a time as a day. */
export function listStatus(l: BlockList, date: (at: number) => string): Status {
  const has = l.domains ? `${l.domains.toLocaleString()} names${l.updated ? ` from ${date(l.updated)}` : ""}` : "";
  if (!l.on) return { text: "Off", tone: "off" };
  if (l.state === "loading") return { text: has ? `Updating… Uses ${has}.` : "Downloading…", tone: "off" };
  if (l.state === "off") return { text: "Works when Websites & ads is on.", tone: "off" };
  // The last copy stays in use after an update that failed.
  if (l.error || l.state === "failed") {
    const why = l.error ? `The download failed: ${l.error.replace(/\.$/, "")}.` : "The download failed.";
    return { text: `${why} ${has ? `Uses the last copy, ${has}.` : "Nettle tries again later."}`, tone: "bad" };
  }
  if (!has) return { text: "Waits for the download.", tone: "off" };
  return { text: `${has}.${l.skipped ? ` ${many(l.skipped, "line")} not used.` : ""}`, tone: "on" };
}
