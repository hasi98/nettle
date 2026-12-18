// SPDX-License-Identifier: GPL-3.0-or-later
import type { AppSummary } from "../types";

export function connectionTargetKey(apps: AppSummary[], selected: number | "all"): string {
  const targets = selected === "all"
    ? apps.filter(app => app.app_id > 0).slice(0, 25)
    : apps.filter(app => app.app_id === selected);
  return JSON.stringify(targets.map(({ app_id, name }) => ({ app_id, name })));
}
