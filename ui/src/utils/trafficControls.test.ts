// SPDX-License-Identifier: GPL-3.0-or-later
import { afterEach, expect, it, vi } from "vitest";
import { dismissFilter, readRange, saveRange, RANGES } from "./trafficControls";

afterEach(() => vi.unstubAllGlobals());

it("restores every graph range and ignores invalid settings", () => {
  const values = new Map<string, string>();
  vi.stubGlobal("localStorage", { getItem: values.get.bind(values), setItem: values.set.bind(values) });
  expect(readRange()).toBe("1h");
  for (const { key } of RANGES) {
    saveRange(key);
    expect(readRange()).toBe(key);
  }
  vi.stubGlobal("localStorage", { getItem: () => "bad" });
  expect(readRange()).toBe("1h");
  vi.stubGlobal("localStorage", undefined);
  saveRange("5m");
  expect(readRange()).toBe("1h");
});

it("ignores inside presses and dismisses on outside press, focus, Escape and window blur", () => {
  const doc = new EventTarget();
  const win = new EventTarget();
  vi.stubGlobal("document", doc);
  vi.stubGlobal("window", win);
  const focus = vi.fn();
  const root = { querySelector: () => ({ focus }) } as unknown as HTMLElement;
  const close = vi.fn();
  const cleanup = dismissFilter(root, close);
  doc.dispatchEvent(Object.assign(new Event("pointerdown"), { composedPath: () => [{}, root] }));
  expect(close).not.toHaveBeenCalled();
  doc.dispatchEvent(new Event("pointerdown"));
  doc.dispatchEvent(new Event("focusin"));
  doc.dispatchEvent(Object.assign(new Event("keydown"), { key: "Escape" }));
  expect(focus).toHaveBeenCalledOnce();
  win.dispatchEvent(new Event("blur"));
  expect(close).toHaveBeenCalledTimes(4);
  cleanup();
  doc.dispatchEvent(new Event("pointerdown"));
  win.dispatchEvent(new Event("blur"));
  expect(close).toHaveBeenCalledTimes(4);
});
