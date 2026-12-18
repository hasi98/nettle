// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import type { AppSummary } from "../types";
import { connectionTargetKey } from "./connectionTargets";

const app = (id: number): AppSummary => ({
  app_id: id, name: `App ${id}`, exe_path: `C:\\app${id}.exe`,
  today_bytes_down: 0, today_bytes_up: 0, down_bps: 0, up_bps: 0,
});

describe("connection targets", () => {
  it("ignores live rate and usage changes", () => {
    const original = [app(1), app(2)];
    const updated = original.map(a => ({ ...a, down_bps: 500, today_bytes_down: 900 }));
    expect(connectionTargetKey(updated, "all")).toBe(connectionTargetKey(original, "all"));
  });
  it("changes for a different selection and excludes unidentified apps", () => {
    const apps = [app(-1), app(1), app(2)];
    expect(JSON.parse(connectionTargetKey(apps, "all"))).toHaveLength(2);
    expect(connectionTargetKey(apps, 1)).not.toBe(connectionTargetKey(apps, 2));
  });
  it("keeps the existing 25 application scope", () => {
    expect(JSON.parse(connectionTargetKey(Array.from({ length: 30 }, (_, i) => app(i + 1)), "all"))).toHaveLength(25);
  });
});
