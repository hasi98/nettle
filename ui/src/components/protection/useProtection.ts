// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from "react";
import type { ProtectionApi } from "../../remoteApi";
import { startPoll } from "../remote/poll";
import { toRemoteError } from "../remote/logic";
import { isOutdated, plain, type Ask, type Countries, type Sites, type VpnGuard } from "./logic";

const REFRESH_MS = 4000;
/** An older Nettle can be updated while this window is open. */
const OUTDATED_MS = 60_000;

export const messageOf = (e: unknown) => plain(toRemoteError(e).message);

export interface Part<T> {
  data: T | null;
  /** Why the last loading failed. */
  problem: string;
  outdated: boolean;
  /** Loads again now. */
  reload: () => void;
}

/** One feature of one computer, refreshed while `on`. A new value of `again` loads it right away. */
export function usePart<T>(name: string, load: () => Promise<T>, on: boolean, again: unknown = 0): Part<T> {
  const [data, setData] = useState<T | null>(null);
  const [problem, setProblem] = useState("");
  const [turn, setTurn] = useState(0);
  const latest = useRef(load);
  latest.current = load;
  const outdated = isOutdated(problem);
  useEffect(() => {
    if (!on) return;
    return startPoll(name, outdated ? OUTDATED_MS : REFRESH_MS, () => latest.current(),
      next => { setData(next); setProblem(""); }, e => setProblem(messageOf(e)));
  }, [name, on, again, turn, outdated]);
  return { data: outdated ? null : data, problem, outdated, reload: useCallback(() => setTurn(n => n + 1), []) };
}

export interface Protection { ask: Part<Ask>; sites: Part<Sites>; countries: Part<Countries>; guard: Part<VpnGuard> }

/** Each feature loads on its own, so that a problem with one never hides the switch of another. The list of apps only needs `ask`. */
export function useProtection(name: string, api: ProtectionApi, on: { ask: boolean; all: boolean }, again: unknown = 0): Protection {
  return {
    ask: usePart(`${name} ask`, api.ask, on.ask || on.all, again),
    sites: usePart(`${name} sites`, api.sites, on.all, again),
    countries: usePart(`${name} countries`, api.countries, on.all, again),
    guard: usePart(`${name} vpn guard`, api.guard, on.all, again),
  };
}
