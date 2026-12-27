// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState } from "react";
import type { RulesApi } from "../../remoteApi";
import { startPoll } from "../remote/poll";
import { toRemoteError } from "../remote/logic";
import { isOutdated, plain, type ComputerLimit, type RuleRow } from "./logic";

export interface RulesData { limit: ComputerLimit; rules: RuleRow[]; error: string | null; hidden: number }

const REFRESH_MS = 4000;
/** An older Nettle can be updated while this window is open. */
const OUTDATED_MS = 60_000;

export interface Rules {
  data: RulesData | null;
  /** Why the last loading failed. */
  problem: string;
  outdated: boolean;
  /** Loads again now. */
  reload: () => void;
}

/** Limits and schedules of one computer, refreshed while `on`. A new value of `again` loads them right away. */
export function useRules(name: string, api: RulesApi, on: boolean, again: unknown = 0): Rules {
  const [data, setData] = useState<RulesData | null>(null);
  const [problem, setProblem] = useState("");
  const [turn, setTurn] = useState(0);
  const latest = useRef(api);
  latest.current = api;
  const outdated = isOutdated(problem);
  useEffect(() => {
    if (!on) return;
    const load = async (): Promise<RulesData> => {
      const [limit, rules] = await Promise.all([latest.current.limit(), latest.current.rules()]);
      return { limit, ...rules };
    };
    return startPoll(`${name} rules`, outdated ? OUTDATED_MS : REFRESH_MS, load,
      next => { setData(next); setProblem(""); }, e => setProblem(plain(toRemoteError(e).message)));
  }, [name, on, again, turn, outdated]);
  return { data: outdated ? null : data, problem, outdated, reload: useCallback(() => setTurn(n => n + 1), []) };
}
