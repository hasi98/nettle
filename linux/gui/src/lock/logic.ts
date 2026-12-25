// SPDX-License-Identifier: GPL-3.0-or-later

import { formatTime } from "../format";
import type { LockStatus } from "../remoteTypes";

export const MIN_PASSCODE = 6;
export const MAX_PASSCODE = 128;

/** Why a new passcode cannot be used yet, or null. Counts like the service does. */
export function newPasscodeProblem(passcode: string, again: string): string | null {
  const length = [...passcode].length;
  if (length < MIN_PASSCODE) return `Use at least ${MIN_PASSCODE} characters.`;
  if (length > MAX_PASSCODE) return `Use at most ${MAX_PASSCODE} characters.`;
  return passcode === again ? null : "The two passcodes are not the same.";
}

/** Hours and minutes are enough for a time that is minutes away. */
export const clockTime = (ts: number) => formatTime(ts).slice(0, 5);

export type LockState = "off" | "closed" | "open";

/** The times pass while the window is open, so they are compared with the clock here. */
export function lockState(lock: LockStatus, now: number): LockState {
  if (!lock.locked) return "off";
  return lock.open_until !== null && lock.open_until > now ? "open" : "closed";
}

export const mustWait = (lock: LockStatus, now: number) => lock.wait_until !== null && lock.wait_until > now;

/** The next moment at which the lock changes by itself. */
export function nextChange(lock: LockStatus, now: number): number | null {
  const times = [lock.open_until, lock.wait_until].filter((t): t is number => t !== null && t > now);
  return times.length ? Math.min(...times) : null;
}
