// SPDX-License-Identifier: GPL-3.0-or-later
import type { Alert, AlertKind } from "../types";

/** `chip` filters the list, `label` stands beside an alert and `setting` in the settings. */
export const ALERT_KINDS: ReadonlyArray<{ kind: AlertKind; chip: string; label: string; badge: string; setting: string }> = [
  { kind: "new-app", chip: "New apps", label: "First network activity", badge: "NEW", setting: "First activity of a new app" },
  { kind: "spike", chip: "Spikes", label: "Bandwidth spike", badge: "!", setting: "Bandwidth spikes" },
  { kind: "new-hosts", chip: "New hosts", label: "New destinations", badge: "HOST", setting: "New hosts for a known app (daily digest)" },
  { kind: "data-plan", chip: "Data use", label: "Data plan limit", badge: "%", setting: "Data plan limits and used up allowances" },
  { kind: "new-device", chip: "Devices", label: "New device", badge: "LAN", setting: "New devices on local networks" },
];

/** The service uses the kind of the data plan for an automatic rule whose allowance is used up. Only the title tells. */
export const isAllowance = (alert: Pick<Alert, "kind" | "title">) => alert.kind === "data-plan" && alert.title.startsWith("Data allowance used up");

export const alertLabel = (alert: Pick<Alert, "kind" | "title">): string =>
  isAllowance(alert) ? "Data allowance used up" : ALERT_KINDS.find((k) => k.kind === alert.kind)?.label ?? "Alert";

const dayStart = (date: Date) => new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();

export function dayLabel(ts: number, now = new Date()): string {
  const day = new Date(ts * 1000);
  // Rounded, because a day can have 23 or 25 hours.
  const ago = Math.round((dayStart(now) - dayStart(day)) / 86_400_000);
  if (ago <= 0) return "Today";
  if (ago === 1) return "Yesterday";
  return day.toLocaleDateString("en", { weekday: "long", day: "numeric", month: "long", year: day.getFullYear() === now.getFullYear() ? undefined : "numeric" });
}

/** Keeps the order of the list. */
export function groupByDay<T extends { created_at: number }>(items: readonly T[], now = new Date()): Array<{ label: string; items: T[] }> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const label = dayLabel(item.created_at, now);
    const group = groups.get(label);
    if (group) group.push(item);
    else groups.set(label, [item]);
  }
  return [...groups].map(([label, group]) => ({ label, items: group }));
}
