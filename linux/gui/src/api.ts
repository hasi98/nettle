// SPDX-License-Identifier: GPL-3.0-or-later
// Every question to the service goes through `request`. The answers are described in
// ../../docs/SOCKET.md, and in types.ts.
import { invoke, isTauri } from "@tauri-apps/api/core";
import { useCallback, useEffect, useRef, useState } from "react";

/** Sample data in a browser during development (`?preview`). Not part of production builds. */
export const preview = import.meta.env.DEV && !isTauri() && new URLSearchParams(globalThis.location?.search).has("preview");

export type Params = Record<string, unknown>;

/** Rejects with a message that can be shown to the user as it is. */
export async function request<T>(cmd: string, params: Params = {}): Promise<T> {
  if (import.meta.env.DEV && preview) {
    const [monitor, manage] = await Promise.all([import("./sample/monitor"), import("./sample/manage")]);
    if (cmd !== "lock") (await import("./remote/sample")).refuseIfLocked(cmd);
    const answer = monitor.answer(cmd, params) ?? manage.answer(cmd, params);
    if (answer === undefined) throw new Error(`No sample data for ${cmd}`);
    return answer as T;
  }
  try {
    return await invoke<T>("request", { request: { ...params, cmd } });
  } catch (error) {
    throw new Error(typeof error === "string" ? error : "Could not reach the Nettle service.");
  }
}

export interface Polled<T> {
  /** The latest answer, kept while a later one fails. */
  data: T | null;
  error: string | null;
  refresh: () => void;
}

/**
 * Asks again `every` milliseconds while the window is visible, never twice at the same time. Without `cmd` it asks nothing.
 * Params that change with the clock come from a function, and `id` then says what is asked.
 */
export function usePolled<T>(cmd: string | null, params: Params | (() => Params) = {}, every = 2000, id = ""): Polled<T> {
  const key = JSON.stringify([cmd, id, params]);
  const [state, setState] = useState<{ key: string; data: T | null; error: string | null }>({ key, data: null, error: null });
  const [round, setRound] = useState(0);
  const latest = useRef(params);
  latest.current = params;

  useEffect(() => {
    if (cmd === null) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const ask = async () => {
      clearTimeout(timer);
      if (document.visibilityState === "visible") {
        try {
          const data = await request<T>(cmd, typeof latest.current === "function" ? latest.current() : latest.current);
          if (!stopped) setState({ key, data, error: null });
        } catch (error) {
          if (!stopped) {
            setState((old) => ({ key, data: old.key === key ? old.data : null, error: (error as Error).message }));
          }
        }
      }
      if (!stopped) timer = setTimeout(ask, every);
    };
    const shown = () => { if (document.visibilityState === "visible") void ask(); };
    document.addEventListener("visibilitychange", shown);
    void ask();
    return () => {
      stopped = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", shown);
    };
  }, [key, cmd, every, round]);

  const refresh = useCallback(() => setRound((n) => n + 1), []);
  const current = state.key === key;
  return { data: current ? state.data : null, error: current ? state.error : null, refresh };
}
