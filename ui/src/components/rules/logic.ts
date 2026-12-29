// SPDX-License-Identifier: GPL-3.0-or-later

// Limits and schedules without React or Tauri: reading answers, forms, sentences and states.
// This file imports only other logic, so that both desktop apps can use the same copy.

import { NO_SITE, readTyped, refusedText } from "../protection/logic";

export type Period = "day" | "week" | "month";
export interface Schedule { kind: "schedule"; days: number[]; from: string; to: string }
export interface Allowance { kind: "allowance"; bytes: number; period: Period; reset_day: number }
export interface Limit { kind: "limit"; down: number | null; up: number | null }

/** What is sent. Days are 1 (Monday) to 7 (Sunday), times "HH:MM", speeds bytes per second. */
export interface AutoRule {
  /** 0 for a new rule. */
  id: number;
  name: string;
  enabled: boolean;
  target: { kind: "computer" } | { kind: "apps"; apps: string[] } | { kind: "websites"; sites: string[] };
  when: Schedule | Allowance;
  then: { kind: "block" } | Limit;
}

export interface RuleRow extends AutoRule {
  app_names: string[];
  active: boolean;
  next_change: number | null;
  used_bytes: number | null;
  period_start: number | null;
  period_end: number | null;
  error: string | null;
}

export interface ComputerLimit {
  download_bps: number | null;
  upload_bps: number | null;
  active_download_bps: number | null;
  active_upload_bps: number | null;
  source: "manual" | "auto" | null;
  available: boolean;
  error: string | null;
}

/** How numbers and times are written. `locale` is only set in tests. */
export interface Style { binary: boolean; locale?: string }

export const MAX_RULES = 64;
export const MAX_APPS = 32;
export const MAX_SITES = 100;
export const MAX_NAME = 60;
const MIN_SPEED = 64 * 1024;
const MAX_SPEED = 1024 ** 3;
const MAX_ALLOWANCE = 1024 ** 5;
const DAY = 86_400;

/** Text without characters that hide or reorder what is shown. */
export function plain(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, " ").replace(/\s+/g, " ").trim();
}

// --- Answers of the service, or of another computer ---

type Fields = Record<string, unknown>;
const fields = (v: unknown): Fields => (v && typeof v === "object" ? (v as Fields) : {});
const text = (v: unknown) => (typeof v === "string" ? v : "");
const amount = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);
const rate = (v: unknown) => amount(v) || null;
const message = (v: unknown) => plain(text(v)) || null;

export function readComputerLimit(answer: unknown): ComputerLimit {
  const a = fields(answer);
  return {
    download_bps: rate(a.download_bps), upload_bps: rate(a.upload_bps),
    active_download_bps: rate(a.active_download_bps), active_upload_bps: rate(a.active_upload_bps),
    source: a.source === "manual" || a.source === "auto" ? a.source : null,
    available: a.available !== false, error: message(a.error),
  };
}

function readRule(answer: unknown): RuleRow | null {
  const a = fields(answer);
  const [target, when, then] = [fields(a.target), fields(a.when), fields(a.then)];
  const apps = Array.isArray(target.apps) ? target.apps.filter(p => typeof p === "string" && p !== "") as string[] : [];
  const names = Array.isArray(a.app_names) ? a.app_names : [];
  const days = Array.isArray(when.days) ? [1, 2, 3, 4, 5, 6, 7].filter(d => (when.days as unknown[]).includes(d)) : [];
  const period = text(when.period);
  const isPeriod = (p: string): p is Period => p === "day" || p === "week" || p === "month";
  const readWhen = when.kind === "schedule" && minutes(text(when.from)) !== null && minutes(text(when.to)) !== null
    ? { kind: "schedule" as const, days, from: text(when.from), to: text(when.to) }
    : when.kind === "allowance" && isPeriod(period)
      ? { kind: "allowance" as const, bytes: amount(when.bytes) ?? 0, period, reset_day: amount(when.reset_day) || 1 } : null;
  const readThen = then.kind === "block" ? { kind: "block" as const }
    : then.kind === "limit" ? { kind: "limit" as const, down: rate(then.down), up: rate(then.up) } : null;
  const sites = Array.isArray(target.sites) ? target.sites.map(s => plain(text(s))).filter(Boolean) : [];
  const isTarget = target.kind === "computer" || (target.kind === "apps" && apps.length > 0)
    || (target.kind === "websites" && sites.length > 0 && readWhen?.kind === "schedule" && readThen?.kind === "block");
  // A newer Nettle may have other kinds of rules. They must not be saved half understood.
  if (!amount(a.id) || !isTarget || !readWhen || !readThen) return null;
  return {
    id: a.id as number, name: plain(text(a.name)), enabled: a.enabled !== false,
    target: target.kind === "computer" ? { kind: "computer" } : target.kind === "websites" ? { kind: "websites", sites } : { kind: "apps", apps },
    when: readWhen, then: readThen,
    app_names: apps.map((path, i) => plain(text(names[i])) || fileName(path)),
    active: a.active === true, next_change: rate(a.next_change), used_bytes: amount(a.used_bytes),
    period_start: rate(a.period_start), period_end: rate(a.period_end), error: message(a.error),
  };
}

export function readAutoRules(answer: unknown): { rules: RuleRow[]; error: string | null; hidden: number } {
  const a = fields(answer);
  const all = Array.isArray(a.rules) ? a.rules : [];
  const rules = all.map(readRule).filter(rule => rule !== null);
  return { rules, error: message(a.error), hidden: all.length - rules.length };
}

/** Only what the service expects, without the state of the rule. */
export const toSave = ({ id, name, enabled, target, when, then }: AutoRule): AutoRule => ({ id, name, enabled, target, when, then });

/** What an older Nettle says to these requests, or to a rule of a kind it does not know. */
export const isOutdated = (error: string) => /unknown (request|variant)|404 not found/i.test(error);

export function outdatedHelp(computer: string | null, os: "linux" | "windows", what = "Limits and schedules"): { title: string; text: string } {
  if (computer === null) return {
    title: "Nettle needs updating",
    text: "The monitoring service is older than this window. Install the newest version of Nettle to use limits and schedules.",
  };
  return {
    title: `Nettle on ${computer} needs updating`,
    text: `${what} need a newer version. ${os === "windows" ? "On that PC, open Settings > Updates." : "Install the newest Nettle for Linux there."}`,
  };
}

// --- Numbers ---

export type SpeedUnit = "K" | "M";
export type DataUnit = "M" | "G" | "T";
export interface NumberField<U> { text: string; unit: U }

const POWER = { K: 1, M: 2, G: 3, T: 4 };
type Unit = keyof typeof POWER;
const size = (unit: Unit, binary: boolean) => (binary ? 1024 : 1000) ** POWER[unit];
const short = (n: number) => String(Number(n.toFixed(n < 100 ? 2 : 1)));
export const dataLabel = (unit: Unit, binary: boolean) => `${unit}${binary ? "iB" : "B"}`;
export const unitLabel = (unit: SpeedUnit, binary: boolean) => `${dataLabel(unit, binary)}/s`;

function unitOf(bytes: number, binary: boolean): Unit {
  return (["T", "G", "M"] as const).find(unit => Number(short(bytes / size(unit, binary))) >= 1) ?? "K";
}

/** Like "5 GB", without zeros that say nothing. */
export function dataText(bytes: number, binary: boolean): string {
  const unit = unitOf(bytes, binary);
  return `${short(bytes / size(unit, binary))} ${dataLabel(unit, binary)}`;
}

/** Like "3.1 of 5 GB used". */
export function usedText(used: number, total: number, binary: boolean): string {
  const unit = unitOf(total, binary);
  const same = used === 0 || unitOf(used, binary) === unit;
  return `${same ? short(used / size(unit, binary)) : dataText(used, binary)} of ${dataText(total, binary)} used`;
}

/** Like "2 MB/s down, 500 KB/s up". */
export function speedText(down: number | null, up: number | null, binary: boolean): string {
  if (down !== null && down === up) return `${dataText(down, binary)}/s`;
  return [down !== null && `${dataText(down, binary)}/s down`, up !== null && `${dataText(up, binary)}/s up`].filter(Boolean).join(", ");
}

const NUMBER = /^\d{1,15}([.,]\d{1,2})?$/;
const typedNumber = (typed: string) => Number(typed.replace(",", "."));

/** Reads a typed speed as bytes per second. Empty means no limit. Throws a message for the user. */
export function parseSpeed(value: string, unit: SpeedUnit, binary: boolean): number | null {
  const typed = value.trim();
  if (!typed) return null;
  if (!NUMBER.test(typed)) throw new Error("Write a number like 500 or 1.5.");
  const speed = Math.round(typedNumber(typed) * size(unit, binary));
  if (speed < MIN_SPEED) throw new Error(`The lowest limit is ${Math.ceil(MIN_SPEED / size("K", binary))} ${unitLabel("K", binary)}.`);
  if (speed > MAX_SPEED) throw new Error(`The highest limit is ${Math.floor(MAX_SPEED / size("M", binary))} ${unitLabel("M", binary)}.`);
  return speed;
}

/** How a saved limit is shown in the form. */
export function speedField(speed: number | null, binary: boolean): NumberField<SpeedUnit> {
  const unit: SpeedUnit = speed != null && speed >= size("M", binary) ? "M" : "K";
  return { text: speed == null ? "" : String(Number((speed / size(unit, binary)).toFixed(2))), unit };
}

export function parseData(value: string, unit: DataUnit, binary: boolean): number {
  const typed = value.trim();
  if (!typed) throw new Error("Type an amount of data.");
  if (!NUMBER.test(typed)) throw new Error("Write an amount like 5 or 1.5.");
  const bytes = Math.round(typedNumber(typed) * size(unit, binary));
  if (bytes <= 0) throw new Error("The amount must be more than 0.");
  if (bytes > MAX_ALLOWANCE) throw new Error(`The highest amount is ${Math.floor(MAX_ALLOWANCE / size("T", binary))} ${dataLabel("T", binary)}.`);
  return bytes;
}

export function dataField(bytes: number | null, binary: boolean): NumberField<DataUnit> {
  if (bytes === null) return { text: "", unit: "G" };
  const found = unitOf(bytes, binary);
  const unit = found === "K" ? "M" : found;
  return { text: String(Number((bytes / size(unit, binary)).toFixed(2))), unit };
}

/** The exact old value while nobody touched the field, also when the form shows it rounded. */
function kept<U, V>(field: NumberField<U>, before: V, shown: NumberField<U>, read: () => V): V {
  return field.text === shown.text && field.unit === shown.unit && before !== null ? before : read();
}

export interface SpeedFields { down: NumberField<SpeedUnit>; up: NumberField<SpeedUnit> }

export const speedFields = (down: number | null, up: number | null, binary: boolean): SpeedFields =>
  ({ down: speedField(down, binary), up: speedField(up, binary) });

/** Both speeds of a form. Throws a message for the user. */
export function readSpeeds(form: SpeedFields, before: { down: number | null; up: number | null }, binary: boolean) {
  const read = (way: "down" | "up") =>
    kept(form[way], before[way], speedField(before[way], binary), () => parseSpeed(form[way].text, form[way].unit, binary));
  const speeds = { down: read("down"), up: read("up") };
  if (speeds.down === null && speeds.up === null) throw new Error("Type a speed for download, upload or both.");
  return speeds;
}

// --- Times ---

/** "22:30" as minutes since midnight. */
export function minutes(time: string): number | null {
  const found = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(time);
  return found ? Number(found[1]) * 60 + Number(found[2]) : null;
}

/** A time of day in the 12 or 24 hour style of this PC. */
export function clockText(minute: number, locale?: string): string {
  return new Date(minute * 60_000).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit", timeZone: "UTC" });
}

/** The label of an hour in a list: "22", or "10 PM". */
export function hourText(hour: number, locale?: string): string {
  const is12 = new Intl.DateTimeFormat(locale, { hour: "numeric" }).resolvedOptions().hour12;
  return is12 ? `${hour % 12 || 12} ${hour < 12 ? "AM" : "PM"}` : String(hour).padStart(2, "0");
}

export const DAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const dayName = (day: number) => DAY_NAMES[day - 1].slice(0, 3);

const list = (parts: string[]) => (parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`);

/** Like "Mon to Fri" or "Mon, Wed and Sat". */
export function daysText(days: number[]): string {
  const on = (day: number) => days.includes((day + 6) % 7 + 1);
  if (days.length >= 7) return "every day";
  const parts: string[] = [];
  for (let day = 1; day <= 7; day++) {
    if (!on(day) || on(day - 1)) continue;
    let last = day;
    while (on(last + 1)) last++;
    const names = Array.from({ length: last - day + 1 }, (_, i) => dayName((day + i - 1) % 7 + 1));
    parts.push(...(names.length > 2 ? [`${names[0]} to ${names[names.length - 1]}`] : names));
  }
  return list(parts);
}

export const isAllDay = (when: Schedule) => when.from === when.to;
/** Runs past midnight. Until midnight itself is still the same day for people. */
export const endsNextDay = (when: Schedule) => when.to !== "00:00" && when.from > when.to;

/**
 * How far the clock of the computer with the rule is ahead of UTC. The answers do not say it, but a
 * change of a schedule happens at a known time of the day there. Of the possible zones it takes the one nearest to ours.
 */
function zoneOffset(at: number, wallMinute: number, ours: number): number {
  const ahead = (wallMinute * 60 - at) % DAY;
  return ahead + Math.round((ours - ahead) / DAY) * DAY;
}
const ourOffset = (at: number) => -new Date(at * 1000).getTimezoneOffset() * 60;
const wallDay = (at: number, offset: number) => Math.floor((at + offset) / DAY);

/** A calendar day, given in days since 1970. */
const dateText = (day: number, locale?: string) =>
  new Date(day * DAY * 1000).toLocaleDateString(locale, { day: "numeric", month: "long", timeZone: "UTC" });

// --- Sentences ---

export const fileName = (path: string) => plain(path.split(/[\\/]/).pop() ?? "") || plain(path);

function whoText(rule: AutoRule, names: string[]): string {
  if (rule.target.kind === "computer") return "the whole computer";
  if (rule.target.kind === "websites") names = rule.target.sites;
  return names.length > 3 ? `${names[0]}, ${names[1]} and ${names.length - 2} more` : list(names);
}

/** One line that says everything about a rule: "Block Steam, Mon to Fri, 22:00 to 07:00". */
export function sentence(rule: AutoRule, names: string[], { binary, locale }: Style): string {
  const who = whoText(rule, names);
  const what = rule.then.kind === "block" ? `Block ${who}` : `Slow ${who} to ${speedText(rule.then.down, rule.then.up, binary)}`;
  const { when } = rule;
  if (when.kind === "allowance") return `${what} after ${dataText(when.bytes, binary)} a ${when.period}`;
  const time = isAllDay(when) ? "all day" : `${clockText(minutes(when.from)!, locale)} to ${clockText(minutes(when.to)!, locale)}`;
  return `${what}, ${daysText(when.days)}, ${time}`;
}

/** What will happen, for someone who is about to save the rule. */
export function explain(rule: AutoRule, names: string[], { binary, locale }: Style): string {
  const who = whoText(rule, names);
  const does = (whom: string) => (rule.then.kind === "block" ? `blocks ${whom}` : `slows ${whom} to ${speedText(rule.then.down, rule.then.up, binary)}`);
  const { when } = rule;
  if (when.kind === "schedule") {
    const time = isAllDay(when) ? "all day"
      : `from ${clockText(minutes(when.from)!, locale)} until ${clockText(minutes(when.to)!, locale)}${endsNextDay(when) ? " the next day" : ""}`;
    return `Nettle ${does(who)} ${when.days.length >= 7 ? "" : "on "}${daysText(when.days)}, ${time}.`;
  }
  const several = names.length > 1 && rule.target.kind === "apps";
  const next = when.period === "week" ? ` A new week starts on ${DAY_NAMES[when.reset_day - 1]}.`
    : when.period === "month" && when.reset_day > 1 ? ` A new month starts on day ${when.reset_day}.` : "";
  return `After ${who} ${several ? "together use" : "uses"} ${dataText(when.bytes, binary)} in a ${when.period}, Nettle ${does(several ? "them" : "it")} until the ${when.period} ends.${next}`;
}

export const ruleTitle = (rule: RuleRow, style: Style) => rule.name || sentence(rule, rule.app_names, style);

export interface RuleStatus {
  text: string;
  tone: "on" | "wait" | "off";
  /** Part of the allowance that is used, 0 to 1. Null without a bar. */
  share: number | null;
}

/** Whether a rule works right now, or when it starts. Times are those of the computer with the rule. */
export function ruleStatus(rule: RuleRow, now: number, { binary, locale }: Style): RuleStatus {
  if (!rule.enabled) return { text: "Off", tone: "off", share: null };
  const { when } = rule;
  if (when.kind === "allowance") {
    const used = rule.used_bytes ?? 0;
    const share = when.bytes > 0 ? Math.min(1, used / when.bytes) : 0;
    if (!rule.active) return { text: usedText(used, when.bytes, binary), tone: "wait", share };
    const what = `Used up, ${rule.then.kind === "block" ? "blocked" : "slowed"}`;
    if (rule.period_end === null) return { text: what, tone: "on", share: 1 };
    // A period ends at midnight there.
    const offset = zoneOffset(rule.period_end, 0, ourOffset(rule.period_end));
    const [end, today] = [wallDay(rule.period_end + DAY / 2, offset), wallDay(now, offset)];
    return { text: `${what} until ${end - today === 1 ? "tomorrow" : dateText(end, locale)}`, tone: "on", share: 1 };
  }
  const at = rule.next_change;
  if (at === null) return { text: rule.active ? "Always active" : "Not active", tone: rule.active ? "on" : "wait", share: null };
  const minute = isAllDay(when) ? 0 : minutes(rule.active ? when.to : when.from)!;
  const offset = zoneOffset(at, minute, ourOffset(at));
  const ahead = wallDay(at, offset) - wallDay(now, offset);
  const time = clockText(minute, locale);
  const weekday = dayName((wallDay(at, offset) + 3) % 7 + 1);
  if (rule.active) return { text: `Active until ${at - now < DAY ? "" : `${weekday}, `}${time}`, tone: "on", share: null };
  return { text: ahead <= 0 ? `Starts at ${time}` : `Starts ${ahead === 1 ? "tomorrow" : ahead < 7 ? weekday : `next ${weekday}`}, ${time}`, tone: "wait", share: null };
}

/** What limits the whole computer now, and why. */
export function computerText(limit: ComputerLimit, rules: RuleRow[], style: Style): string {
  if (!limit.available) return "Speed limits do not work on this computer now.";
  const [down, up] = [limit.active_download_bps, limit.active_upload_bps];
  if (down === null && up === null) return "Now: no limit.";
  const now = `Now: ${speedText(down, up, style.binary)}`;
  if (limit.source !== "auto") return `${now}.`;
  const why = rules.filter(r => r.active && r.enabled && r.target.kind === "computer");
  if (why.length !== 1) return `${now}, set by automatic rules.`;
  return `${now}, set by ${why[0].name ? `the rule “${why[0].name}”` : "an automatic rule"}.`;
}

// --- Apps that a rule blocks or slows now ---

export interface AppMark { rule: number; blocked: boolean; text: string }

/** Windows does not tell large from small letters in paths. */
export const pathKey = (path: string, os: "linux" | "windows") => (os === "windows" ? path.toLowerCase() : path);

export function appMarks(rules: RuleRow[], os: "linux" | "windows"): Map<string, AppMark> {
  const marks = new Map<string, AppMark>();
  for (const rule of rules) {
    if (!rule.active || !rule.enabled || rule.target.kind !== "apps") continue;
    const blocked = rule.then.kind === "block";
    const mark = { rule: rule.id, blocked, text: `${blocked ? "Blocked" : "Slowed"} by ${rule.when.kind === "schedule" ? "schedule" : "data allowance"}` };
    for (const path of rule.target.apps) {
      const key = pathKey(path, os);
      if (!marks.has(key) || (blocked && !marks.get(key)!.blocked)) marks.set(key, mark);
    }
  }
  return marks;
}

/** After a manual block was removed, when a rule keeps the app blocked. */
export function stillBlocked(app: string, mark: AppMark | undefined, rules: RuleRow[]): string | null {
  if (!mark?.blocked) return null;
  const name = rules.find(r => r.id === mark.rule)?.name;
  return `Your own block of ${app} is removed. ${name ? `The rule “${name}”` : "An automatic rule"} still blocks it.`;
}

/** Programs in the same folder, unless many unrelated programs share it. For computers that cannot be asked. */
export function sameFolder<A extends { path: string }>(app: A, apps: A[], os: "linux" | "windows"): A[] {
  const folder = (path: string) => pathKey(path, os).replace(/[\\/][^\\/]*$/, "");
  const home = folder(app.path);
  const shared = os === "windows" ? /^[a-z]:(\\(program files( \(x86\))?|windows(\\.*)?))?$/ : /^(\/(usr|snap))?(\/local)?(\/(s?bin|games|libexec|lib))?$/;
  if (home === pathKey(app.path, os) || shared.test(home)) return [];
  return apps.filter(other => pathKey(other.path, os) !== pathKey(app.path, os) && folder(other.path) === home);
}

// --- The form of a rule ---

export interface Draft {
  name: string;
  target: "apps" | "websites" | "computer";
  apps: string[];
  /** As typed: names or links, with spaces, lines or commas between them. */
  sites: string;
  when: "schedule" | "allowance";
  days: number[];
  from: string;
  to: string;
  amount: NumberField<DataUnit>;
  period: Period;
  weekDay: number;
  monthDay: number;
  then: "block" | "limit";
  speeds: SpeedFields;
}

export const WEEKDAYS = [1, 2, 3, 4, 5];
export const WEEKEND = [6, 7];
export const EVERY_DAY = [...WEEKDAYS, ...WEEKEND];

export function draftOf(rule: AutoRule | null, binary: boolean): Draft {
  const schedule = rule?.when.kind === "schedule" ? rule.when : null;
  const allowance = rule?.when.kind === "allowance" ? rule.when : null;
  const limit = rule?.then.kind === "limit" ? rule.then : null;
  return {
    name: rule?.name ?? "",
    target: rule?.target.kind ?? "apps",
    apps: rule?.target.kind === "apps" ? rule.target.apps : [],
    sites: rule?.target.kind === "websites" ? rule.target.sites.join("\n") : "",
    when: rule?.when.kind ?? "schedule",
    days: schedule?.days ?? WEEKDAYS, from: schedule?.from ?? "22:00", to: schedule?.to ?? "07:00",
    amount: dataField(allowance?.bytes ?? null, binary), period: allowance?.period ?? "month",
    weekDay: allowance?.period === "week" ? allowance.reset_day : 1,
    monthDay: allowance?.period === "month" ? allowance.reset_day : 1,
    then: rule?.then.kind ?? "block",
    speeds: speedFields(limit?.down ?? null, limit?.up ?? null, binary),
  };
}

export type DraftField = "name" | "apps" | "sites" | "days" | "amount" | "speeds";

/** The data of websites is not counted, so they only have schedules. */
export const isScheduled = (draft: Draft) => draft.when === "schedule" || draft.target === "websites";
/** The whole computer can only be slowed, and websites can only be blocked. */
export const isSlowed = (draft: Draft) => draft.target === "computer" || (draft.target === "apps" && draft.then === "limit");

/** Turns the form into a rule, or says what is missing and where. */
export function readDraft(draft: Draft, before: AutoRule | null, binary: boolean): { rule: AutoRule } | { field: DraftField; error: string } {
  const name = plain(draft.name);
  if ([...name].length > MAX_NAME) return { field: "name", error: `The name can have at most ${MAX_NAME} characters.` };
  if (draft.target === "apps") {
    if (!draft.apps.length) return { field: "apps", error: "Choose at least one app." };
    if (draft.apps.length > MAX_APPS) return { field: "apps", error: `A rule can have at most ${MAX_APPS} apps.` };
  }
  const typed = readTyped(draft.target === "websites" ? draft.sites : "");
  if (draft.target === "websites") {
    if (typed.refused.length) return { field: "sites", error: refusedText(typed.refused[0]) };
    if (!typed.names.length) return { field: "sites", error: NO_SITE };
    if (typed.names.length > MAX_SITES) return { field: "sites", error: `A rule can have at most ${MAX_SITES} websites.` };
  }
  const scheduled = isScheduled(draft);
  if (scheduled && !draft.days.length) return { field: "days", error: "Choose at least one day." };
  const was = draftOf(before, binary);
  let when: AutoRule["when"] = { kind: "schedule", days: [...draft.days].sort(), from: draft.from, to: draft.to };
  if (!scheduled) {
    const old = before?.when.kind === "allowance" ? before.when.bytes : null;
    try {
      const bytes = kept(draft.amount, old, was.amount, () => parseData(draft.amount.text, draft.amount.unit, binary))!;
      when = { kind: "allowance", bytes, period: draft.period, reset_day: draft.period === "week" ? draft.weekDay : draft.period === "month" ? draft.monthDay : 1 };
    } catch (e) {
      return { field: "amount", error: (e as Error).message };
    }
  }
  let then: AutoRule["then"] = { kind: "block" };
  if (isSlowed(draft)) {
    try {
      then = { kind: "limit", ...readSpeeds(draft.speeds, before?.then.kind === "limit" ? before.then : { down: null, up: null }, binary) };
    } catch (e) {
      return { field: "speeds", error: (e as Error).message };
    }
  }
  return {
    rule: {
      id: before?.id ?? 0, name, enabled: before?.enabled ?? true,
      target: draft.target === "computer" ? { kind: "computer" } : draft.target === "websites" ? { kind: "websites", sites: typed.names } : { kind: "apps", apps: draft.apps },
      when, then,
    },
  };
}
