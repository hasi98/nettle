// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, type CSSProperties, type ReactNode } from "react";
import * as echarts from "../../charts";
import { formatBytes, formatRate } from "../../utils/format";
import { dayLabel, TRAIL_MS, type TrailPoint, type UsageDay } from "./logic";

function colors() {
  const styles = getComputedStyle(document.documentElement);
  const read = (name: string) => styles.getPropertyValue(name).trim();
  return { axis: read("--axis-color"), grid: read("--grid-color"), down: read("--accent"), surface: read("--chart-surface") };
}

/** The orange of uploads in the Traffic tab. */
const UPLOAD = "#fa995d";

type Option = Parameters<echarts.ECharts["setOption"]>[0];

function Chart({ option, label }: { option: () => Option; label: string }) {
  const box = useRef<HTMLDivElement>(null);
  const draw = useRef(() => {});
  const latest = useRef(option);
  latest.current = option;
  useEffect(() => {
    if (!box.current) return;
    const chart = echarts.init(box.current);
    draw.current = () => chart.setOption({ animation: false, ...latest.current() });
    const size = new ResizeObserver(() => chart.resize());
    size.observe(box.current);
    const theme = new MutationObserver(() => draw.current());
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "data-accent"] });
    return () => { size.disconnect(); theme.disconnect(); draw.current = () => {}; chart.dispose(); };
  }, []);
  useEffect(() => draw.current());
  return <div ref={box} role="img" aria-label={label} className="rm-chart" />;
}

export function LiveChart({ trail }: { trail: TrailPoint[] }) {
  return <Chart label="Download and upload speed in the last 5 minutes" option={() => {
    const c = colors();
    const end = trail.length ? trail[trail.length - 1][0] : Date.now();
    const line = (name: string, color: string, at: 1 | 2, dashed: boolean) => ({
      name, type: "line", showSymbol: false, smooth: 0.25,
      lineStyle: { width: 1.8, color, type: dashed ? "dashed" : "solid" }, itemStyle: { color },
      areaStyle: dashed ? undefined : { color, opacity: 0.16 },
      data: trail.map(p => [p[0], p[at]]),
    });
    return {
      tooltip: { trigger: "axis", confine: true, textStyle: { fontSize: 11 }, valueFormatter: (v: unknown) => (v == null ? "—" : formatRate(Number(v))) },
      grid: { left: 8, right: 14, top: 10, bottom: 4, containLabel: true },
      xAxis: {
        type: "time", min: end - TRAIL_MS, max: end, minInterval: 60_000,
        axisLabel: { color: c.axis, fontSize: 11, hideOverlap: true, formatter: "{HH}:{mm}" },
        axisLine: { lineStyle: { color: c.grid } }, axisTick: { show: false }, splitLine: { show: false },
      },
      yAxis: {
        type: "value", min: 0, max: (v: { max: number }) => (v.max < 1000 ? 1000 : null), splitNumber: 2,
        axisLabel: { color: c.axis, fontSize: 11, formatter: (v: number) => formatRate(v) },
        splitLine: { lineStyle: { color: c.grid } },
      },
      series: [line("Download", c.down, 1, false), line("Upload", UPLOAD, 2, true)],
    };
  }} />;
}

export function DaysChart({ days }: { days: UsageDay[] }) {
  const total = days.reduce((sum, d) => sum + d.down + d.up, 0);
  return <Chart label={`Traffic per day in the last ${days.length} days, ${formatBytes(total)} in total`} option={() => {
    const c = colors();
    const bar = (name: string, color: string, data: number[]) => ({
      name, type: "bar", stack: "day", barMaxWidth: 24,
      itemStyle: { color, borderColor: c.surface, borderWidth: days.length > 31 ? 0 : 1 }, data,
    });
    return {
      tooltip: { trigger: "axis", confine: true, textStyle: { fontSize: 11 }, valueFormatter: (v: unknown) => formatBytes(Number(v ?? 0)) },
      grid: { left: 8, right: 14, top: 14, bottom: 4, containLabel: true },
      xAxis: {
        type: "category", data: days.map(d => dayLabel(d.day)),
        axisLabel: { color: c.axis, fontSize: 11, hideOverlap: true }, axisLine: { lineStyle: { color: c.grid } }, axisTick: { show: false },
      },
      yAxis: {
        type: "value", splitNumber: 3, axisLabel: { color: c.axis, fontSize: 11, formatter: (v: number) => formatBytes(v) },
        splitLine: { lineStyle: { color: c.grid } },
      },
      series: [bar("Download", c.down, days.map(d => d.down)), bar("Upload", UPLOAD, days.map(d => d.up))],
    };
  }} />;
}

export function Legend({ children, lines = false }: { children?: ReactNode; lines?: boolean }) {
  return (
    <div className="rm-legend" data-lines={lines || undefined}>
      <span><i style={{ background: "var(--accent)" }} />Download</span>
      <span><i className="rm-up-key" style={{ "--key": UPLOAD } as CSSProperties} />Upload</span>
      {children}
    </div>
  );
}
