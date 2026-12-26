// SPDX-License-Identifier: GPL-3.0-or-later
import { useMemo } from "react";
import { usePolled } from "../api";
import type { History } from "../types";
import { SpeedChart } from "./Charts";
import { DOWN, UP, type Band } from "./series";
import { historyTrack } from "./track";

const BEFORE = 1800;
const AFTER = 600;

/** Speeds around an alert. Nothing when the service is older or no longer has the minutes. */
export function SpikeChart({ path, at }: { path: string | null; at: number }) {
  const { data } = usePolled<History>("history", { from: at - BEFORE, to: at + AFTER, resolution: "1m", app: path }, 60_000);
  const bands = useMemo((): Band[] | null => {
    if (!data?.series.length || data.bucket_secs > 300) return null;
    const { apps, starts, step } = historyTrack(data);
    const speeds = (way: "down" | "up") => starts.map((ts, i): [number, number] => [ts * 1000, apps.reduce((sum, app) => sum + app[way][i], 0) / step]);
    return [{ name: "Download", color: DOWN, points: speeds("down") }, { name: "Upload", color: UP, points: speeds("up") }];
  }, [data]);
  if (!bands) return null;
  return <div className="al-chart"><small>Usage around event time</small>
    <div><SpeedChart bands={bands} secs={BEFORE + AFTER} end={at + AFTER} stacked={false} small label="Speed around the time of the alert" /></div></div>;
}
