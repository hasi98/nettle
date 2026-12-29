// SPDX-License-Identifier: GPL-3.0-or-later
import { afterEach, expect, it, vi } from "vitest";
import { initialTheme, resolveIsDark } from "./appearance";

afterEach(() => { vi.unstubAllGlobals(); });

it("uses System on a fresh install and falls back to light without a colour query", () => {
  vi.stubGlobal("location", { search: "" });
  vi.stubGlobal("localStorage", { getItem: () => null });
  vi.stubGlobal("window", {});
  expect(initialTheme()).toBe("system");
  expect(resolveIsDark(initialTheme())).toBe(false);
});

it("keeps an explicit preference until the native opening mode overrides it", () => {
  vi.stubGlobal("location", { search: "" });
  vi.stubGlobal("localStorage", { getItem: () => "dark" });
  let matches = false;
  vi.stubGlobal("window", { matchMedia: () => ({ matches }) });
  expect(resolveIsDark(initialTheme())).toBe(true);
  vi.stubGlobal("location", { search: "?openingTheme=system" });
  expect(resolveIsDark(initialTheme())).toBe(false);
  matches = true;
  expect(resolveIsDark(initialTheme())).toBe(true);
  expect(resolveIsDark("light")).toBe(false);
});
