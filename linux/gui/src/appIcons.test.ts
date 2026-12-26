// SPDX-License-Identifier: GPL-3.0-or-later
import { expect, it } from "vitest";
import { isPicture } from "./appIcons";

it("takes only pictures that are inside the answer", () => {
  expect(isPicture("data:image/png;base64,AAAA")).toBe(true);
  expect(isPicture("data:image/svg+xml;base64,AAAA")).toBe(true);
  for (const other of ["https://example.com/a.png", "data:text/html,<b>", "/usr/share/icons/a.png", null, 3]) expect(isPicture(other)).toBe(false);
});
