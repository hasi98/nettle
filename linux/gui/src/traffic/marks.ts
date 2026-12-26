// SPDX-License-Identifier: GPL-3.0-or-later

import type { Alert } from "../types";
import type { Mark } from "./Charts";

const COLORS = { high: "#d67373", warning: "#d4a359", info: "#5fa37a" };
const MOST = 16;

/** Marks for the alerts in the graph. Alerts that are close together share one, so that they do not cover each other. */
export function alertMarks(alerts: readonly Alert[], from: number, to: number): Mark[] {
  const gap = Math.max(5, (to - from) * 0.04);
  const groups: Alert[][] = [];
  for (const alert of alerts.filter((a) => a.created_at >= from && a.created_at <= to).sort((a, b) => a.created_at - b.created_at)) {
    const last = groups[groups.length - 1];
    if (last && alert.created_at - last[0].created_at <= gap) last.push(alert);
    else groups.push([alert]);
  }
  return groups.slice(-MOST).map((group) => {
    const latest = group[group.length - 1];
    const severity = (["high", "warning"] as const).find((s) => group.some((a) => a.severity === s)) ?? "info";
    return {
      ms: (group.reduce((sum, a) => sum + a.created_at, 0) / group.length) * 1000, id: latest.id, color: COLORS[severity],
      text: group.length > 1 ? String(group.length) : latest.kind === "new-app" ? "New" : latest.kind === "spike" ? "!" : "•",
      title: group.length > 1 ? `${group.length} alerts (${latest.title})` : latest.title,
    };
  });
}
