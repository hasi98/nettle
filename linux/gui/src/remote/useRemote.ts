// SPDX-License-Identifier: GPL-3.0-or-later

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { remote } from "../remoteApi";
import type { HostStatus, RemoteDevice, RemoteError, RemoteLive, RemoteState } from "../remoteTypes";
import { addPoint, fillTrail, toRemoteError, type TrailPoint } from "./logic";
import { startPoll } from "./poll";
import { rememberSystems } from "./systems";

const LIVE_MS = 2000;
/** After a longer silence the other computer is asked for the speeds that were missed. */
const MISSED_MS = 5000;
const TABLE_MS = 10_000;

/** Computers disconnected by hand. They stay that way until Connect is pressed. */
const keptOffline = new Set<string>();
/** Recent speeds per computer. Kept outside the tab, so the graph survives a visit to another tab. */
const trails = new Map<string, TrailPoint[]>();
const NO_TRAIL: TrailPoint[] = [];

/** Loads a table every 10 seconds while `on`. A new value of `again` loads it right away. */
export function useTable<T>({ name, on, again, load, done, failed }: {
  name: string;
  on: boolean;
  again: unknown;
  load: () => Promise<T>;
  done: (result: T) => void;
  failed: (error: RemoteError) => void;
}) {
  const latest = useRef({ load, done, failed });
  latest.current = { load, done, failed };
  useEffect(() => {
    if (!on) return;
    return startPoll(name, TABLE_MS, () => latest.current.load(),
      result => latest.current.done(result), e => latest.current.failed(toRemoteError(e)));
  }, [name, on, again]);
}

/** Tries again by itself only where that can help. Repeated failed logins could get this PC banned. */
function connectsByItself({ id, status }: RemoteDevice): boolean {
  if (status.state === "error") return status.error.code === "unreachable" || status.error.code === "not_running";
  return status.state === "disconnected" && !keptOffline.has(id);
}

export function useDevices(paused: boolean) {
  const [devices, setDevices] = useState<RemoteDevice[] | null>(null);
  const [error, setError] = useState<RemoteError | null>(null);
  const known = useRef(devices);
  known.current = devices;
  // States that arrive while the list is loading are newer than the list.
  const fresh = useRef(new Map<string, RemoteState>());
  const loads = useRef(0);

  const setStatus = useCallback((id: string, status: RemoteState) => {
    fresh.current.set(id, status);
    setDevices(list => list && list.map(d => (d.id === id ? { ...d, status } : d)));
  }, []);

  const load = useCallback(async () => {
    const turn = ++loads.current;
    fresh.current.clear();
    try {
      const list = await remote.list();
      if (turn !== loads.current) return;
      setDevices(list.map(d => ({ ...d, status: fresh.current.get(d.id) ?? d.status })));
      setError(null);
    } catch (e) {
      if (turn === loads.current) setError(toRemoteError(e));
    }
  }, []);

  const connect = useCallback(async (id: string) => {
    keptOffline.delete(id);
    setStatus(id, { state: "connecting" });
    try {
      await remote.connect(id);
      await load();
    } catch (e) {
      // An event can have told more already, or the user pressed Cancel.
      const now = known.current?.find(d => d.id === id)?.status.state;
      if (now === "connecting") setStatus(id, { state: "error", error: toRemoteError(e) });
    }
  }, [load, setStatus]);

  const disconnect = useCallback(async (id: string) => {
    keptOffline.add(id);
    setStatus(id, { state: "disconnected" });
    await remote.disconnect(id).catch(() => {});
  }, [setStatus]);

  useEffect(() => remote.onState(({ id, status }) => {
    setStatus(id, status);
    if (known.current && !known.current.some(d => d.id === id)) void load();
  }, () => void load()), [load, setStatus]);

  useEffect(() => { if (devices) rememberSystems(devices); }, [devices]);

  const loaded = devices !== null;
  useEffect(() => {
    if (paused || !loaded) return;
    for (const device of known.current ?? []) if (connectsByItself(device)) void connect(device.id);
  }, [paused, loaded, connect]);

  return { devices, error, load, connect, disconnect };
}

/** Speeds of every connected computer, about every 2 seconds. */
export function useLive(devices: RemoteDevice[] | null, paused: boolean) {
  const [rates, setRates] = useState<Record<string, RemoteLive>>({});
  const online = JSON.stringify((devices ?? []).filter(d => d.status.state === "connected").map(d => d.id).sort());
  useEffect(() => {
    if (paused) return;
    const stops = (JSON.parse(online) as string[]).map(id => {
      const known = trails.get(id) ?? NO_TRAIL;
      if (!known.length || Date.now() - known[known.length - 1][0] > MISSED_MS) {
        // Without an answer the graph starts now.
        remote.recent(id).then(recent => trails.set(id, fillTrail(trails.get(id) ?? NO_TRAIL, recent, Date.now())), () => {});
      }
      return startPoll(`${id} live`, LIVE_MS, () => remote.live(id), live => {
        trails.set(id, addPoint(trails.get(id) ?? NO_TRAIL, Date.now(), live.total_down_bps, live.total_up_bps));
        setRates(all => ({ ...all, [id]: live }));
      });
    });
    return () => { for (const stop of stops) stop(); };
  }, [online, paused]);
  return { rates, trail: (id: string) => trails.get(id) ?? NO_TRAIL };
}

interface HostState { host: HostStatus | null; error: RemoteError | null; busy: boolean }

// One state for the tab and for the request window, which can appear on any tab.
let hostState: HostState = { host: null, error: null, busy: false };
const hostWatchers = new Set<() => void>();
let stopHost = () => {};

function setHost(change: Partial<HostState>) {
  hostState = { ...hostState, ...change };
  for (const watcher of hostWatchers) watcher();
}

function watchHost(watcher: () => void) {
  hostWatchers.add(watcher);
  if (hostWatchers.size === 1) {
    let heard = false;
    stopHost = remote.onHost(host => { heard = true; setHost({ host }); }, () => {
      remote.hostStatus().then(host => { if (!heard) setHost({ host, error: null }); }, e => setHost({ error: toRemoteError(e) }));
    });
  }
  return () => {
    hostWatchers.delete(watcher);
    if (!hostWatchers.size) stopHost();
  };
}

export const showHost = (host: HostStatus) => setHost({ host });

async function changeHost(action: () => Promise<HostStatus>) {
  setHost({ busy: true, error: null });
  try {
    setHost({ host: await action(), busy: false });
  } catch (e) {
    setHost({ error: toRemoteError(e), busy: false });
  }
}

/** Remote control of this PC: its settings, the pairing code, requests and paired computers. */
export function useHost() {
  return { ...useSyncExternalStore(watchHost, () => hostState), run: changeHost };
}

const watchVisible = (watcher: () => void) => {
  document.addEventListener("visibilitychange", watcher);
  return () => document.removeEventListener("visibilitychange", watcher);
};

/** False while the window is hidden. Nothing is asked then. */
export const useVisible = () => useSyncExternalStore(watchVisible, () => document.visibilityState === "visible");
