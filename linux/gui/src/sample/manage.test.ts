// SPDX-License-Identifier: GPL-3.0-or-later
import { expect, it } from "vitest";
import type { Alerts, Limit, LogEntry, Rule } from "../types";
import { answer } from "./manage";

const app = "/usr/bin/git";

it("replaces a block and a limit in one step", () => {
  const directions = () => (answer("rules", {}) as { rules: Rule[] }).rules.filter((r) => r.exe_path === app).map((r) => r.direction);
  answer("block", { app, directions: ["in", "out"], seconds: null });
  answer("block", { app, directions: ["out"], seconds: 60 });
  expect(directions().sort()).toEqual(["in", "out"]);
  answer("block", { app, directions: ["out"], seconds: 60, replace: true });
  expect(directions()).toEqual(["out"]);

  const limit = () => (answer("limits", {}) as { limits: Limit[] }).limits.find((l) => l.exe_path === app);
  answer("limit", { app, down: 100_000, up: null, off: false });
  answer("limit", { app, down: null, up: 200_000, off: false });
  expect(limit()).toMatchObject({ download_bps: 100_000, upload_bps: 200_000 });
  answer("limit", { app, down: null, up: 200_000, off: false, replace: true });
  expect(limit()).toMatchObject({ download_bps: null, upload_bps: 200_000 });
  expect((answer("log", { limit: 1 }) as { log: LogEntry[] }).log[0].detail).toBe("Speed limit: git (/usr/bin/git) down no limit, up 200.0 KB/s");
});

it("marks alerts as read up to an id", () => {
  const unread = () => (answer("alerts", { after: null, unread: true, limit: 100 }) as Alerts).alerts.map((a) => a.id);
  expect(unread()).toEqual([42, 41, 40, 39]);
  answer("alerts_read", { up_to: 40 });
  expect(unread()).toEqual([42, 41]);
});
