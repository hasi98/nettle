// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react";
import type { AppSummary, ConnectionRow, GroupRow } from "../types";
import { ask } from "./ask";
import { connectionTargetKey } from "./connectionTargets";
import { hostGroupLabel } from "./hostLabel";

const owners = new Map<string, string>();
const askedAt = new Map<string, number>();
const ASK_AGAIN = 5 * 60_000;

/**
 * Groups by host do not carry the owner of an unnamed address, so it is read from the connections of the apps.
 * Asks one app at a time, stops when every owner is known, and waits before it asks for the same address again.
 */
export function useHostOwners(groups: GroupRow[], apps: AppSummary[], appId: number | "all"): Map<string, string> {
  const [, update] = useState(0);
  const targets = connectionTargetKey(apps, appId);
  useEffect(() => {
    const due = (key: string) => Date.now() - (askedAt.get(`${appId} ${key}`) ?? 0) > ASK_AGAIN;
    const wanted = new Set(groups.map(g => g.key).filter(key => !owners.has(key) && due(key) && hostGroupLabel(key, null).kind === "unknown"));
    if (!wanted.size) return;
    let cancelled = false;
    void (async () => {
      const asked = [...wanted];
      for (const { app_id } of JSON.parse(targets) as AppSummary[]) {
        const rows = await ask<ConnectionRow[]>("get_connections", { appId: app_id, day: null }).catch(() => []);
        if (cancelled) return;
        for (const row of rows) {
          if (row.asn_org) owners.set(row.remote_addr, row.asn_org);
          if (owners.has(row.remote_addr)) wanted.delete(row.remote_addr);
        }
        if (!wanted.size) break;
      }
      for (const key of asked) askedAt.set(`${appId} ${key}`, Date.now());
      update(n => n + 1);
    })();
    return () => { cancelled = true; };
  }, [groups, targets, appId]);
  return owners;
}
