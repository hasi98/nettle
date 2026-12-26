// SPDX-License-Identifier: GPL-3.0-or-later

const running = new Map<string, Promise<void>>();

/**
 * Loads now, then about every `ms`, until the returned function is called.
 * Requests with the same key never overlap, even when one poll is stopped and another started.
 */
export function startPoll<T>(
  key: string, ms: number, load: () => Promise<T>,
  done: (result: T) => void, failed: (error: unknown) => void = () => {},
): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const once = async () => {
    try {
      const result = await load();
      if (!stopped) done(result);
    } catch (error) {
      if (!stopped) failed(error);
    }
  };
  const turn = async () => {
    while (running.has(key)) await running.get(key);
    if (stopped) return;
    const started = Date.now();
    const request = once();
    running.set(key, request);
    await request;
    running.delete(key);
    // A slow computer still gets a pause between requests.
    if (!stopped) timer = setTimeout(turn, Math.max(ms / 2, ms - (Date.now() - started)));
  };
  void turn();
  return () => { stopped = true; clearTimeout(timer); };
}
