// SPDX-License-Identifier: GPL-3.0-or-later
import { resolutionToSeconds } from "./utils/format";

export const sampleApps = ["Firefox", "Steam", "Spotify", "OneDrive"].map((name, i) => ({
  name, app_id: i + 1, exe_path: ["Web/", "Apps/", "Apps/", ""][i] + name + ".exe",
  down_bps: [3920000, 1760000, 320000, 140000][i],
  up_bps: [210000, 53000, 9000, 564000][i],
  today_bytes_down: 0, today_bytes_up: 0,
}));

export function sampleUsage(from: number, to: number, resolution: string, id: number | "all") {
  const step = resolutionToSeconds(resolution);
  const series = sampleApps.filter(a => id === "all" || a.app_id === id).map(app => ({
    ...app,
    points: Array.from({ length: Math.floor((to - from) / step) + 1 }, (_, i) => {
      const x = i + 7 * app.app_id;
      const pulse = (n: number) => Math.pow(Math.max(0, Math.sin(n)), 4);
      const factor = 0.16 + pulse(x * 0.31) + 0.55 * pulse(x * 0.72) + 0.24 * Math.sin(x * 3.1) ** 2;
      return { ts: from + i * step, bytes_down: Math.round(app.down_bps * step * factor),
        bytes_up: Math.round(app.up_bps * step * (0.2 + pulse(x * 0.52))) };
    }),
  }));
  return { from, to, resolution, series };
}
