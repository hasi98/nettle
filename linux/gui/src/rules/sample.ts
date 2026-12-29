// SPDX-License-Identifier: GPL-3.0-or-later

// Sample limits and schedules for the browser preview. Imported only by the other sample data.
//   ?preview&rules=none    no rules and no limit
//   ?preview&rules=many    30 rules
//   ?preview&rules=error   the settings file is damaged, and limits do not work
//   ?preview&rules=0.4     a service that does not know rules for websites
//   ?preview&rules=old     an older service that does not know these requests

import { fileName, minutes, type AutoRule, type RuleRow } from "./logic";

const mode = new URLSearchParams(globalThis.location?.search ?? "").get("rules");
const GB = 1e9;
const unix = (date: Date) => Math.floor(date.getTime() / 1000);
/** Midnight, some days from today. */
const midnight = (days: number) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() + days); return d; };

/** From src-tauri/src/client.rs. */
const OLD_SERVICE = "This app and the Nettle service are different versions. Update both, then restart the service with: sudo systemctl restart nettled";

type Args = Record<string, unknown>;
export type SampleRules = ReturnType<typeof sampleRules>;

export function sampleRules(apps: Array<{ name: string; path: string }>) {
  const path = (i: number) => apps[i % apps.length].path;
  const used = new Map<number, number>([[3, 3.1 * GB], [4, 21.4 * GB]]);
  const schedule = (days: number[], from: string, to: string) => ({ kind: "schedule" as const, days, from, to });
  const everyDay = [1, 2, 3, 4, 5, 6, 7];
  const block = { kind: "block" as const };
  let limit = { down: mode === "none" ? null : 12e6 as number | null, up: null as number | null };
  let rules: AutoRule[] = [
    { id: 1, name: "", enabled: true, target: { kind: "apps", apps: [path(1)] }, when: schedule(everyDay, "00:00", "23:55"), then: block },
    { id: 2, name: "Office hours", enabled: true, target: { kind: "computer" }, when: schedule([1, 2, 3, 4, 5], "08:30", "17:00"), then: { kind: "limit", down: 5e6, up: 1e6 } },
    { id: 3, name: "", enabled: true, target: { kind: "apps", apps: [path(0), path(2)] }, when: { kind: "allowance", bytes: 5 * GB, period: "week", reset_day: 1 }, then: { kind: "limit", down: 5e5, up: 5e5 } },
    { id: 4, name: "Backups on the mobile plan", enabled: true, target: { kind: "apps", apps: [path(3)] }, when: { kind: "allowance", bytes: 20 * GB, period: "month", reset_day: 1 }, then: { kind: "limit", down: null, up: 1e5 } },
    { id: 5, name: "", enabled: false, target: { kind: "apps", apps: [path(1), path(2)] }, when: schedule([6, 7], "09:00", "09:00"), then: block },
    { id: 6, name: "Homework time", enabled: true, target: { kind: "websites", sites: ["youtube.com", "tiktok.com"] }, when: schedule([1, 2, 3, 4, 5], "15:00", "18:00"), then: block },
  ];
  if (mode === "none") rules = [];
  if (mode === "many") rules = Array.from({ length: 30 }, (_, i) => ({ ...rules[i % 6], id: i + 1, name: i % 7 === 2 ? "A rule with a long name that says what it is for, 60 letters" : rules[i % 6].name }));

  function isActive({ enabled, when, id }: AutoRule, at = new Date()): boolean {
    if (!enabled) return false;
    if (when.kind === "allowance") return (used.get(id) ?? 0) >= when.bytes;
    const [from, to, now, day] = [minutes(when.from)!, minutes(when.to)!, at.getHours() * 60 + at.getMinutes(), (at.getDay() + 6) % 7 + 1];
    const yesterday = (day + 5) % 7 + 1;
    if (from === to) return when.days.includes(day);
    if (from < to) return when.days.includes(day) && now >= from && now < to;
    return (when.days.includes(day) && now >= from) || (when.days.includes(yesterday) && now < to);
  }

  function row(rule: AutoRule): RuleRow {
    const { when, target } = rule;
    const active = isActive(rule);
    const state: RuleRow = {
      ...rule, app_names: target.kind === "apps" ? target.apps.map(p => apps.find(a => a.path === p)?.name ?? fileName(p)) : [],
      active, next_change: null, used_bytes: null, period_start: null, period_end: null,
      error: mode === "error" && rule.id === 1 ? "The block could not be applied. Nettle tries again." : null,
    };
    if (when.kind === "schedule") {
      const start = Math.ceil(Date.now() / 60_000);
      for (let m = start; rule.enabled && m < start + 8 * 1440; m++) {
        if (isActive(rule, new Date(m * 60_000)) !== active) { state.next_change = m * 60; break; }
      }
      return state;
    }
    const now = new Date();
    state.used_bytes = used.get(rule.id) ?? 0;
    const week = -((now.getDay() - when.reset_day + 7) % 7);
    const month = (add: number) => unix(new Date(now.getFullYear(), now.getMonth() + add - (now.getDate() < when.reset_day ? 1 : 0), when.reset_day));
    [state.period_start, state.period_end] = when.period === "day" ? [unix(midnight(0)), unix(midnight(1))]
      : when.period === "week" ? [unix(midnight(week)), unix(midnight(week + 7))] : [month(0), month(1)];
    return state;
  }

  const lowest = (...speeds: Array<number | null>) => { const set = speeds.filter(s => s !== null); return set.length ? Math.min(...set) : null; };
  function computer() {
    const auto = rules.filter(r => r.target.kind === "computer" && isActive(r)).flatMap(r => (r.then.kind === "limit" ? [r.then] : []));
    const down = lowest(limit.down, ...auto.map(a => a.down));
    const up = lowest(limit.up, ...auto.map(a => a.up));
    const works = mode !== "error";
    return {
      download_bps: limit.down, upload_bps: limit.up, active_download_bps: works ? down : null, active_upload_bps: works ? up : null,
      source: down === null && up === null ? null : down !== limit.down || up !== limit.up ? "auto" : "manual",
      available: works, error: works ? null : "Speed limits need a newer kernel.",
    };
  }

  return {
    /** Rules that work now, for the sample speeds and "Clear all rules". */
    off() {
      const before = { auto_rules: rules.filter(r => r.enabled).length, computer_limit: limit.down !== null || limit.up !== null };
      rules = rules.map(r => ({ ...r, enabled: false }));
      limit = { down: null, up: null };
      return before;
    },
    /** The rule that blocks an app now, or null. */
    blocking: (app: string) => rules.find(r => r.then.kind === "block" && r.target.kind === "apps" && r.target.apps.includes(app) && isActive(r)) ?? null,
    /** `undefined` when the request is not about limits and schedules. */
    answer(command: string, args: Args, own = true): unknown {
      const known = ["computer_limit", "computer_limit_set", "auto_rules", "auto_rule_save", "auto_rule_delete"].includes(command);
      if (!known) return undefined;
      if (mode === "old") throw { code: "other", message: own ? OLD_SERVICE : "Unknown request. Is Nettle up to date on both PCs?" };
      switch (command) {
        case "computer_limit_set": limit = { down: args.down as number | null, up: args.up as number | null }; return computer();
        case "computer_limit": return computer();
        case "auto_rules": return { rules: rules.map(row), error: mode === "error" ? "The file with the rules is damaged. Saving a rule writes a new one." : null };
        case "auto_rule_delete": rules = rules.filter(r => r.id !== args.id); return {};
        default: {
          const rule = args.rule as AutoRule;
          if (mode === "0.4" && rule.target.kind === "websites") throw { code: "other", message: own ? OLD_SERVICE : "Unknown request. Is Nettle up to date on both PCs?" };
          if (rule.name === "fail") throw { code: "other", message: "Nettle could not save this rule. The disk may be full." };
          const saved = { ...rule, id: rule.id || Math.max(0, ...rules.map(r => r.id)) + 1 };
          rules = rule.id ? rules.map(r => (r.id === rule.id ? saved : r)) : [...rules, saved];
          return row(saved);
        }
      }
    },
  };
}
