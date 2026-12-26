// SPDX-License-Identifier: GPL-3.0-or-later

import { useSyncExternalStore } from "react";
import { lockApi } from "../remoteApi";
import { messageOf } from "../manage/parts";
import type { LockStatus } from "../remoteTypes";
import { nextChange } from "./logic";

/** The manager can change the lock from another PC, which tells this window nothing. */
const REFRESH_MS = 15_000;

interface LockView { lock: LockStatus | null; error: string; now: number }

// One state for the strip, the unlock dialog and Settings.
let view: LockView = { lock: null, error: "", now: Date.now() / 1000 };
const watchers = new Set<() => void>();
let stop = () => {};
let timer: ReturnType<typeof setTimeout> | undefined;
let turn = 0;

function show(change: Partial<LockView>) {
  view = { ...view, ...change, now: Date.now() / 1000 };
  for (const watcher of watchers) watcher();
}

export async function refreshLock() {
  const mine = ++turn;
  clearTimeout(timer);
  try {
    const lock = await lockApi.status();
    if (mine === turn) show({ lock, error: "" });
  } catch (e) {
    if (mine === turn) show({ error: messageOf(e) });
  }
  if (mine !== turn || !watchers.size) return;
  const next = view.lock && nextChange(view.lock, view.now);
  timer = setTimeout(() => void refreshLock(), Math.min(REFRESH_MS, next ? (next - view.now) * 1000 + 300 : REFRESH_MS));
}

function watch(watcher: () => void) {
  watchers.add(watcher);
  if (watchers.size === 1) stop = lockApi.onChange(() => void refreshLock(), () => void refreshLock());
  return () => {
    watchers.delete(watcher);
    if (watchers.size) return;
    stop();
    clearTimeout(timer);
    turn++;
  };
}

/** The lock of this PC. `now` moves on when the lock opens or closes by itself. */
export const useLock = () => useSyncExternalStore(watch, () => view);
