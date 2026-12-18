// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { isWindowVisible } from "./useWindowVisibility";

describe("window visibility", () => {
  it("renders only when both the page and native window are visible", () => {
    expect(isWindowVisible(true, true)).toBe(true);
    expect(isWindowVisible(false, true)).toBe(false);
    expect(isWindowVisible(true, false)).toBe(false);
    expect(isWindowVisible(false, false)).toBe(false);
  });
});
