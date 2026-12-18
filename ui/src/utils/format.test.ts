// SPDX-License-Identifier: GPL-3.0-or-later

import { beforeEach, describe, expect, it } from "vitest";
import {
  appColor,
  buildTop5PlusOther,
  formatBytes,
  formatRate,
  MUTED_APP_PALETTE,
  rangeToSeconds,
  setUseBinaryUnits,
} from "./format";
import type { AppUsageSeries } from "../types";

describe("formatters", () => {
  beforeEach(() => {
    setUseBinaryUnits(false);
  });

  it("formats byte rates in decimal mode by default", () => {
    expect(formatRate(0)).toBe("0 B/s");
    expect(formatRate(512)).toBe("512 B/s");
    expect(formatRate(2000)).toBe("2.0 KB/s");
    expect(formatRate(1_000_000)).toBe("1.00 MB/s");
    expect(formatRate(5_000_000)).toBe("5.00 MB/s");
  });

  it("formats byte totals in decimal mode by default", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1500)).toBe("1.5 KB");
    expect(formatBytes(1_000_000)).toBe("1.00 MB");
    expect(formatBytes(10_000_000)).toBe("10.00 MB");
    expect(formatBytes(2_000_000_000)).toBe("2.00 GB");
  });

  it("formats 1,000,000 bytes and rates in both decimal and binary modes", () => {
    expect(formatBytes(1_000_000, false)).toBe("1.00 MB");
    expect(formatBytes(1_000_000, true)).toBe("976.6 KiB");
    expect(formatBytes(1_048_576, true)).toBe("1.00 MiB");
    expect(formatBytes(1_073_741_824, true)).toBe("1.00 GiB");

    setUseBinaryUnits(true);
    expect(formatBytes(1_000_000)).toBe("976.6 KiB");
    expect(formatRate(1_000_000)).toBe("976.6 KiB/s");
    expect(formatRate(1_048_576)).toBe("1.00 MiB/s");
  });

  it("maps time ranges to seconds", () => {
    expect(rangeToSeconds("5m")).toBe(300);
    expect(rangeToSeconds("1h")).toBe(3600);
    expect(rangeToSeconds("24h")).toBe(86400);
    expect(rangeToSeconds("7d")).toBe(604800);
  });
});

describe("appColor", () => {
  it("returns deterministic muted colors for exe paths", () => {
    const c1 = appColor("C:\\Program Files\\Firefox\\firefox.exe");
    const c2 = appColor("C:\\Program Files\\Firefox\\firefox.exe");
    expect(c1).toBe(c2);
    expect(MUTED_APP_PALETTE).toContain(c1);
  });
});

describe("buildTop5PlusOther", () => {
  it("bounds dense chart data while preserving byte totals", () => {
    const series: AppUsageSeries[] = [{
      app_id: 1, name: "App", exe_path: "app.exe",
      points: Array.from({ length: 2000 }, (_, i) => ({
        ts: 1000 + i * 60, bytes_down: 60, bytes_up: 30,
      })),
    }];
    const result = buildTop5PlusOther(series, "down", 60);
    expect(result.timestamps.length).toBeLessThanOrEqual(720);
    expect(result.bands[0].points.length).toBe(result.timestamps.length);
    expect(result.totalDown).toBe(120000);
    expect(result.totalUp).toBe(60000);
    expect(result.bands[0].totalBytes).toBe(120000);
    expect(result.bands[0].points.every(([, rate]) => rate === 1)).toBe(true);
  });
  it("keeps top 5 apps and merges remaining apps into Other", () => {
    const series: AppUsageSeries[] = Array.from({ length: 7 }, (_, i) => ({
      app_id: i + 1,
      name: `App ${i + 1}`,
      exe_path: `C:\\app${i + 1}.exe`,
      points: [
        { ts: 1000, bytes_down: (7 - i) * 100, bytes_up: 10 },
        { ts: 1060, bytes_down: (7 - i) * 100, bytes_up: 10 },
      ],
    }));

    const result = buildTop5PlusOther(series, "down", 60);
    expect(result.timestamps).toEqual([1000, 1060]);
    expect(result.bands.length).toBe(6);
    expect(result.bands[0].name).toBe("App 1");
    expect(result.bands[4].name).toBe("App 5");
    expect(result.bands[5].name).toBe("Other");
    // App 6 (200) + App 7 (100) = 300 bytes / 60s = 5 B/s per timestamp
    expect(result.bands[5].points).toEqual([
      [1000 * 1000, 5],
      [1060 * 1000, 5],
    ]);
    expect(result.bands[5].totalBytes).toBe(600);
  });
});
