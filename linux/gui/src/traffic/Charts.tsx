// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef } from "react";
import * as echarts from "../charts";
import { formatBytes, formatRate } from "../format";
import { DOWN, UP, type Band, type Bar } from "./series";
import { OTHER_PATH, type Layer } from "./track";

export type Option = Parameters<echarts.ECharts["setOption"]>[0];

function colors() {
  const styles = getComputedStyle(document.documentElement);
  const read = (name: string) => styles.getPropertyValue(name).trim();
  return { axis: read("--axis-color"), grid: read("--grid-color"), accent: read("--accent"), surface: read("--chart-surface"), text: read("--text-primary") };
}

export type Colors = ReturnType<typeof colors>;

/** `onPick` gets the data of a mark or a shape that someone clicks. */
export function Chart({ option, label, onPick }: { option: (c: Colors) => Option; label: string; onPick?: (data: unknown) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const draw = useRef(() => {});
  const latest = useRef(option);
  latest.current = option;
  const pick = useRef(onPick);
  pick.current = onPick;
  useEffect(() => {
    if (!box.current) return;
    const chart = echarts.chartIn(box.current);
    chart.on("click", (event) => pick.current?.(event.data));
    draw.current = () => {
      const c = colors();
      const tooltip = { trigger: "axis", confine: true, backgroundColor: c.surface, borderColor: c.grid, textStyle: { fontSize: 11, color: c.text } };
      const next = latest.current(c) as Record<string, unknown>;
      chart.setOption({ animation: false, ...next, tooltip: { ...tooltip, ...(next.tooltip as object) } }, { replaceMerge: ["series"] });
    };
    const size = new ResizeObserver(() => chart.resize());
    size.observe(box.current);
    const theme = new MutationObserver(() => draw.current());
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "data-accent"] });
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

/** A mark in the graph: a circle for one sign, a pill for longer texts. */
function pill(text: string) {
  const height = 18;
  const width = Math.max(height, Math.ceil(echarts.format.getTextRect(text, `700 9px ${echarts.FONT}`).width) + 10);
  return { symbol: `path://M9 0H${width - 9}A9 9 0 0 1 ${width - 9} 18H9A9 9 0 0 1 9 0Z`, symbolSize: [width, height] };
}

export interface Mark { ms: number; text: string; title: string; color: string; id: number }

/** 14:05, or 24 Dec when the points are days apart. */
function axisTime(ms: number, daily: boolean): string {
  const date = new Date(ms);
  return daily ? date.toLocaleDateString("en", { day: "numeric", month: "short" })
    : `${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}`;
}

/** The large graph: programs on top of each other, with a slider to look closer. */
export function LayerChart({ layers, from, to, step, marks, onMark, label }: {
  layers: readonly Layer[]; from: number; to: number; step: number; marks: readonly Mark[]; onMark: (id: number) => void; label: string;
}) {
  const daily = step >= 86_400;
  const secs = to - from;
  return <Chart label={label} onPick={(data) => { const id = (data as { mark?: number } | null)?.mark; if (id !== undefined) onMark(id); }} option={(c) => ({
    tooltip: { valueFormatter: (v: unknown) => (v == null ? "No data" : formatRate(Number(v))) },
    grid: { left: 8, right: 14, top: 12, bottom: 24, containLabel: true },
    xAxis: {
      type: "time", min: from * 1000, max: to * 1000, minInterval: daily ? 86_400_000 : secs > 7200 ? 3 * 3_600_000 : 60_000,
      axisLabel: { color: c.axis, fontSize: 11, hideOverlap: true, formatter: (ms: number) => axisTime(ms, daily) },
      axisLine: { lineStyle: { color: c.grid } },
    },
    yAxis: {
      type: "value", min: 0, max: (v: { max: number }) => (v.max < 1000 ? 1000 : null),
      axisLabel: { color: c.axis, fontSize: 11, formatter: (v: number) => formatRate(v) }, splitLine: { lineStyle: { color: c.grid } },
    },
    dataZoom: [{
      id: "slider", type: "slider", height: 12, bottom: 2, borderColor: c.grid, fillerColor: `${c.accent}2b`, handleStyle: { color: c.accent },
      textStyle: { color: c.axis, fontSize: 11 }, labelFormatter: (ms: number) => axisTime(ms, daily),
    }],
    series: layers.map((layer, i) => ({
      id: String(i), name: layer.name, type: "line", smooth: 0.35, smoothMonotone: "x", stack: "total", showSymbol: false,
      lineStyle: { width: 1.8, color: layer.color }, itemStyle: { color: layer.color },
      areaStyle: { opacity: 0.64, color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: layer.color }, { offset: 1, color: `${layer.color}40` }]) },
      emphasis: { focus: "series" }, data: layer.points, z: layer.path === OTHER_PATH ? 1 : 2,
      markPoint: i > 0 ? undefined : {
        symbolOffset: [0, -10], label: { fontSize: 9, fontWeight: 700, color: "#fff" },
        data: marks.map((m) => ({ ...pill(m.text), name: m.title, value: m.text, mark: m.id, coord: [m.ms, 0], itemStyle: { color: m.color } })),
      },
    })),
  })} />;
}

const BLUE = "#2F80ED";

/** Amounts per hour or day. */
export function AmountChart({ bars, small = false, plain = false, label }: {
  bars: readonly Bar[]; small?: boolean; /** The colours of the page Usage. */ plain?: boolean; label: string;
}) {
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
      series: [series("Download", plain ? BLUE : DOWN, bars.map((b) => b.down)), series("Upload", plain ? DOWN : UP, bars.map((b) => b.up))],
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
