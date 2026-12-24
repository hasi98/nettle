// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef } from "react";
import * as echarts from "../charts";
import { formatBytes, formatRate } from "../format";
import { DOWN, UP, type Band, type Bar } from "./series";

type Option = Parameters<echarts.ECharts["setOption"]>[0];

function colors() {
  const styles = getComputedStyle(document.documentElement);
  const read = (name: string) => styles.getPropertyValue(name).trim();
  return { axis: read("--axis-color"), grid: read("--grid-color"), accent: read("--accent"), surface: read("--chart-surface"), text: read("--text-primary") };
}

type Colors = ReturnType<typeof colors>;

function Chart({ option, label }: { option: (c: Colors) => Option; label: string }) {
  const box = useRef<HTMLDivElement>(null);
  const draw = useRef(() => {});
  const latest = useRef(option);
  latest.current = option;
  useEffect(() => {
    if (!box.current) return;
    const chart = echarts.init(box.current);
    draw.current = () => {
      const c = colors();
      const tooltip = { trigger: "axis", confine: true, backgroundColor: c.surface, borderColor: c.grid, textStyle: { fontSize: 11, color: c.text } };
      const next = latest.current(c) as Record<string, unknown>;
      chart.setOption({ animation: false, ...next, tooltip: { ...tooltip, ...(next.tooltip as object) } }, { replaceMerge: ["series"] });
    };
    const size = new ResizeObserver(() => chart.resize());
    size.observe(box.current);
    const theme = new MutationObserver(() => draw.current());
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => { size.disconnect(); theme.disconnect(); draw.current = () => {}; chart.dispose(); };
  }, []);
  useEffect(() => draw.current(), [option]);
  return <div ref={box} role="img" aria-label={label} className="nt-chart" />;
}

const real = (color: string, c: Colors) => (color === DOWN ? c.accent : color);

/** Speeds over time. Stacked bands add up to the total, separate ones are compared. */
export function SpeedChart({ bands, secs, end, stacked, small = false, label }: {
  bands: readonly Band[]; secs: number; end: number; stacked: boolean; small?: boolean; label: string;
}) {
  return <Chart label={label} option={(c) => ({
    tooltip: { valueFormatter: (v: unknown) => (v == null ? "No data" : formatRate(Number(v))) },
    grid: { left: 8, right: 14, top: 10, bottom: 4, containLabel: true },
    xAxis: {
      type: "time", min: (end - secs) * 1000, max: end * 1000,
      axisLabel: { color: c.axis, fontSize: 11, hideOverlap: true, formatter: "{HH}:{mm}" }, minInterval: 60_000,
      axisLine: { lineStyle: { color: c.grid } }, axisTick: { show: false }, splitLine: { show: false },
    },
    yAxis: {
      type: "value", min: 0, max: (v: { max: number }) => (v.max < 1000 ? 1000 : null), splitNumber: small ? 2 : 3,
      axisLabel: { color: c.axis, fontSize: 11, formatter: (v: number) => formatRate(v) }, splitLine: { lineStyle: { color: c.grid } },
    },
    series: bands.map((band, i) => {
      const color = real(band.color, c);
      return {
        id: String(i), name: band.name, type: "line", showSymbol: false, stack: stacked ? "all" : undefined,
        lineStyle: { width: 1.6, color, type: !stacked && i === 1 ? "dashed" : "solid" }, itemStyle: { color },
        areaStyle: stacked ? { color, opacity: 0.45 } : i === 0 ? { color, opacity: 0.16 } : undefined,
        data: band.points,
      };
    }),
  })} />;
}

/** Amounts per hour or day. */
export function AmountChart({ bars, small = false, label }: { bars: readonly Bar[]; small?: boolean; label: string }) {
  return <Chart label={label} option={(c) => {
    const series = (name: string, color: string, data: number[]) => (
      { id: name, name, type: "bar", stack: "all", barMaxWidth: 26, itemStyle: { color: real(color, c) }, data });
    return {
      tooltip: { axisPointer: { type: "shadow" }, valueFormatter: (v: unknown) => formatBytes(Number(v ?? 0)) },
      grid: { left: 8, right: 14, top: 10, bottom: 4, containLabel: true },
      xAxis: {
        type: "category", data: bars.map((b) => b.label), axisLabel: { color: c.axis, fontSize: 11, hideOverlap: true },
        axisLine: { lineStyle: { color: c.grid } }, axisTick: { show: false },
      },
      yAxis: {
        type: "value", min: 0, max: (v: { max: number }) => (v.max < 1000 ? 1000 : null), splitNumber: small ? 2 : 3,
        axisLabel: { color: c.axis, fontSize: 11, formatter: (v: number) => formatBytes(v) }, splitLine: { lineStyle: { color: c.grid } },
      },
      series: [series("Download", DOWN, bars.map((b) => b.down)), series("Upload", UP, bars.map((b) => b.up))],
    };
  }} />;
}

export function Legend({ items, children }: { items: ReadonlyArray<{ name: string; color: string }>; children?: React.ReactNode }) {
  return (
    <div className="nt-legend">
      {items.map((item) => <span key={item.name}><i style={{ background: item.color }} />{item.name}</span>)}
      <b>{children}</b>
    </div>
  );
}
