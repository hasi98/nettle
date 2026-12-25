// SPDX-License-Identifier: GPL-3.0-or-later
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startPoll } from "./poll";

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

/** A slow computer: counts how many requests run at the same time. */
function slow(ms: number) {
  const seen = { started: 0, now: 0, most: 0 };
  const load = async () => {
    seen.started += 1;
    seen.now += 1;
    seen.most = Math.max(seen.most, seen.now);
    const turn = seen.started;
    await new Promise(resolve => setTimeout(resolve, ms));
    seen.now -= 1;
    return turn;
  };
  return { seen, load };
}

describe("poll", () => {
  it("loads at once and then about every interval", async () => {
    const { seen, load } = slow(100);
    const stop = startPoll("a", 2000, load, () => {});
    await vi.advanceTimersByTimeAsync(6050);
    expect(seen.started).toBe(4);
    stop();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(seen.started).toBe(4);
  });

  it("never overlaps, also when an answer takes longer than the interval", async () => {
    const { seen, load } = slow(5000);
    const stop = startPoll("a", 2000, load, () => {});
    await vi.advanceTimersByTimeAsync(20_000);
    expect(seen.most).toBe(1);
    expect(seen.started).toBe(4);
    stop();
    await vi.advanceTimersByTimeAsync(5000);
  });

  it("waits for the last request after a restart, and drops its late answer", async () => {
    const { seen, load } = slow(3000);
    const old: number[] = [];
    const fresh: number[] = [];
    startPoll("a", 2000, load, n => old.push(n))();
    const middle = startPoll("a", 2000, load, n => old.push(n));
    middle();
    const stop = startPoll("a", 2000, load, n => fresh.push(n));
    await vi.advanceTimersByTimeAsync(6500);
    expect(seen.most).toBe(1);
    expect(old).toEqual([]);
    expect(fresh).toEqual([2]);
    stop();
    await vi.advanceTimersByTimeAsync(5000);
  });

  it("asks different computers at the same time", async () => {
    const { seen, load } = slow(1000);
    const stops = ["a", "b"].map(key => startPoll(key, 2000, load, () => {}));
    await vi.advanceTimersByTimeAsync(10);
    expect(seen.now).toBe(2);
    for (const stop of stops) stop();
    await vi.advanceTimersByTimeAsync(1000);
  });

  it("goes on after an error, also one thrown at once", async () => {
    const errors: unknown[] = [];
    const stop = startPoll("a", 1000, () => { throw new Error("no"); }, () => {}, e => errors.push(e));
    await vi.advanceTimersByTimeAsync(2500);
    expect(errors.length).toBe(3);
    stop();
  });
});
