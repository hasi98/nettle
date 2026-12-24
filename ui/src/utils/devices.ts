// SPDX-License-Identifier: GPL-3.0-or-later

// The Devices data: the tab itself, and the names it gives to addresses elsewhere.

import { useEffect, useState } from "react";
import { addressKey, type Lan } from "./hostLabel";
import { ask } from "./ask";

export interface Network { id: string; name: string; local_mac?: string; subnets: { address: string; prefix: number }[] }
interface Observation { ip: string; mac: string | null; name: string | null; online: boolean }
export interface Device { key: string; mac: string | null; alias: string | null; name: string | null; manufacturer: string | null; addresses: string[]; first_seen: number; last_seen: number }
export interface Snapshot {
  preview_mode?: boolean;
  preview_alerts?: Array<{ id: number; title: string; body: string }>;
  manufacturers?: Record<string, string>;
  networks: Network[]; selected: string | null;
  preferences: { auto_scan: boolean; interval_minutes: number; last_scan: number | null; baseline: boolean };
  scan: { phase: string; completed: number; total: number; error: string | null };
  records: Device[]; observations: Observation[];
}

export function request<T>(action: string, body: object = {}): Promise<T> {
  return ask<T>("device_request", { action, body });
}

export function rowsFor(s: Snapshot): Device[] {
  const rows = new Map(s.records.map(r => [r.key, { ...r, addresses: [...r.addresses] }]));
  for (const o of s.observations) {
    const key = o.mac ? `mac:${o.mac}` : `ip:${o.ip}`;
    const existing = rows.get(key);
    if (existing) {
      if (!existing.addresses.includes(o.ip)) existing.addresses.unshift(o.ip);
      if (o.name) existing.name = o.name;
    } else {
      rows.set(key, { key, mac: o.mac, alias: null, name: o.name, manufacturer: null,
        addresses: [o.ip], first_seen: 0, last_seen: 0 });
    }
  }
  for (const row of rows.values()) {
    if (!row.manufacturer && row.mac) row.manufacturer = s.manufacturers?.[row.mac] ?? null;
  }
  return [...rows.values()].sort((a,b) => (a.alias || a.name || a.addresses[0] || "").localeCompare(b.alias || b.name || b.addresses[0] || "", undefined, { numeric: true }));
}

export function deviceName(device: Device): string | null {
  return device.alias || (device.name?.toLowerCase() !== "none.local" && device.name) || null;
}

/** Routers hand out addresses again, so only the latest address of a device counts, and the current scan before old records. */
export function lanFrom(s: Snapshot): Lan {
  const lan: Lan = { self: new Set(), names: new Map(), subnets: s.networks.flatMap(n => n.subnets) };
  const own = new Set(s.networks.map(n => n.local_mac).filter(Boolean));
  const rows = rowsFor(s);
  const add = (ip: string, device: Device | undefined) => {
    const key = addressKey(ip);
    const name = device && deviceName(device);
    if (name) lan.names.set(key, name);
    else lan.names.delete(key);
  };
  for (const row of [...rows].sort((a, b) => a.last_seen - b.last_seen)) if (row.addresses[0]) add(row.addresses[0], row);
  for (const o of s.observations) add(o.ip, rows.find(r => r.key === (o.mac ? `mac:${o.mac}` : `ip:${o.ip}`)));
  for (const net of lan.subnets) lan.self.add(addressKey(net.address));
  for (const o of s.observations) if (o.mac && own.has(o.mac)) lan.self.add(addressKey(o.ip));
  return lan;
}

/** The names of local devices. Without them, addresses still get a general label. */
export function useLan(visible = true): Lan | null {
  const [lan, setLan] = useState<Lan | null>(null);
  useEffect(() => {
    if (!visible) return;
    let cancelled = false;
    request<Snapshot>("snapshot").then(s => { if (!cancelled) setLan(lanFrom(s)); }).catch(() => {});
    return () => { cancelled = true; };
  }, [visible]);
  return lan;
}
