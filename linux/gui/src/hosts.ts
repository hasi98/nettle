// SPDX-License-Identifier: GPL-3.0-or-later
// What this computer knows about addresses: the devices around it, and who owns the rest.

import { useMemo } from "react";
import { usePolled } from "./api";
import { addressKey, type Lan } from "./hostLabel";
import type { Connection, Devices } from "./types";

export function lanOf(devices: Devices): Lan {
  const [address, prefix] = devices.network?.range.split("/") ?? [];
  return {
    names: new Map(devices.devices.filter((d) => d.name).map((d) => [addressKey(d.address), d.name ?? ""])),
    subnets: address && Number(prefix) > 0 ? [{ address, prefix: Number(prefix) }] : [],
  };
}

/** Names from the Devices page. */
export function useLan(): Lan | null {
  const { data } = usePolled<Devices>("devices", {}, 60_000);
  return useMemo(() => (data ? lanOf(data) : null), [data]);
}

export interface HostFacts { organization: string | null; country: string | null; likely: boolean }

const CONNECTIONS = 2000;

/** Groups by host only have a name or an address. The connections of today know more about them. */
export function useHostFacts(app: string | null): ReadonlyMap<string, HostFacts> {
  const { data } = usePolled<{ connections: Connection[] }>("connections", { app, limit: CONNECTIONS }, 60_000);
  return useMemo(() => {
    const facts = new Map<string, HostFacts>();
    for (const c of data?.connections ?? []) {
      const key = c.domain ?? c.remote_addr;
      if (!facts.has(key)) facts.set(key, { organization: c.organization, country: c.country, likely: c.domain_source === "reverse-dns" });
    }
    return facts;
  }, [data]);
}
