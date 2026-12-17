import { describe, expect, it } from "vitest";
import type { AppSummary } from "../types";
import { getBlockRefusal, isUnidentifiedPath, partitionFirewallApps } from "./firewall";

const app = (id: number, name: string, path: string): AppSummary => ({
  app_id: id, name, exe_path: path, down_bps: 0, up_bps: 0,
  today_bytes_down: 0, today_bytes_up: 0,
});

describe("Firewall sections", () => {
  it("pins managed apps from either traffic group without duplicates", () => {
    const steam = app(1, "Steam", "C:\\Steam\\steam.exe");
    const browser = app(2, "Browser", "C:\\Browser\\browser.exe");
    const other = app(3, "Other", "C:\\Other\\other.exe");
    const exited = app(4, "exited (PID 42)", "exited:pid:42");
    const sections = partitionFirewallApps([steam, other], [browser, exited], new Set([1, 2]));
    expect(sections.managed).toEqual([browser, steam]);
    expect(sections.active).toEqual([other]);
    expect(sections.idle).toEqual([]);
    expect(sections.unidentified).toEqual([exited]);
  });

  it("refuses unidentified paths", () => {
    for (const path of ["", "unknown:pid:1", "exited:pid:2"]) {
      expect(isUnidentifiedPath(path)).toBe(true);
      expect(getBlockRefusal(path)).toBeTruthy();
    }
    expect(isUnidentifiedPath("C:\\Steam\\steam.exe")).toBe(false);
  });
});
