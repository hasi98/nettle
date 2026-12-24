// SPDX-License-Identifier: GPL-3.0-or-later
import { expect, it } from "vitest";
import { rowsThatFit } from "./useRowsThatFit";

it("shows more rows in a taller box and never fewer than the usual number", () => {
  expect(rowsThatFit(382, 27.5, 37, 12)).toBe(12);
  expect(rowsThatFit(818, 27.5, 37, 12)).toBe(28);
  expect(rowsThatFit(0, 27.5, 37, 12)).toBe(12);
});
