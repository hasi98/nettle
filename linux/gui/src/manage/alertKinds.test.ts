// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { dayLabel, groupByDay } from "./alertKinds";

const at = (month: number, day: number, hour: number, year = 2026) => new Date(year, month - 1, day, hour).getTime() / 1000;
const now = new Date(2026, 2, 30, 9);

describe("days of alerts", () => {
  it("counts calendar days, not 24 hours", () => {
    expect(dayLabel(at(3, 30, 0), now)).toBe("Today");
    expect(dayLabel(at(3, 29, 23), now)).toBe("Yesterday");
    expect(dayLabel(at(3, 28, 23), now)).toBe("Saturday, March 28");
    expect(dayLabel(at(12, 31, 5, 2025), now)).toBe("Wednesday, December 31, 2025");
  });

  it("keeps the order", () => {
    const items = [at(3, 30, 8), at(3, 30, 7), at(3, 29, 7)].map((created_at) => ({ created_at }));
    expect(groupByDay(items, now).map((g) => [g.label, g.items.length])).toEqual([["Today", 2], ["Yesterday", 1]]);
  });
});
