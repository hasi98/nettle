// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import { request } from "./api";
import { addFeed, type FeedState } from "./flows";
import type { Feed, Status } from "./types";

/** How often to look whether the service restarted. */
const CHECK_MS = 3000;

/** New connections, newest first. Starts with those the service still remembers. */
export function useFeed(every = 1000): { rows: FeedState["rows"] | null; error: string | null } {
  const [rows, setRows] = useState<FeedState["rows"] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let stopped = false;
    let busy = false;
    let state: FeedState = { after: 0, rows: [] };
    let uptime = 0;
    let checked = -CHECK_MS;
    const next = async () => { state = addFeed(state, await request<Feed>("feed", { after: state.after })); };
    const ask = async () => {
      if (busy || stopped || document.visibilityState !== "visible") return;
      busy = true;
      try {
        // The numbers of a restarted service can already be past `after`. Only its uptime tells.
        if (performance.now() - checked >= CHECK_MS) {
          const status = await request<Status>("status");
          if (status.uptime_secs < uptime) state = { ...state, after: null };
          uptime = status.uptime_secs;
          checked = performance.now();
        }
        await next();
        if (state.after === null) await next();
        if (!stopped) { setRows(state.rows); setError(null); }
      } catch (e) {
        if (!stopped) setError((e as Error).message);
      }
      busy = false;
    };
    const timer = setInterval(() => void ask(), every);
    const now = () => void ask();
    document.addEventListener("visibilitychange", now);
    now();
    return () => { stopped = true; clearInterval(timer); document.removeEventListener("visibilitychange", now); };
  }, [every]);
  return { rows, error };
}
