// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import type { GeometryCollection, Topology } from "topojson-specification";
import { usePolled } from "../api";
import * as echarts from "../charts";
import { formatBytes } from "../format";
import type { Breakdown } from "../types";
import { countryName, Empty, Flag, Notice } from "../ui";
import { Chart, type Colors } from "./Charts";

/** The map writes these names in its own way. */
const MAP_NAMES: Record<string, string> = {
  US: "United States of America", CD: "Dem. Rep. Congo", CG: "Congo", CF: "Central African Rep.", SS: "S. Sudan", DO: "Dominican Rep.",
  BA: "Bosnia and Herz.", CI: "Côte d'Ivoire", GQ: "Eq. Guinea", EH: "W. Sahara", MK: "Macedonia", SZ: "eSwatini", TR: "Turkey", PS: "Palestine",
  MM: "Myanmar", SB: "Solomon Is.", FK: "Falkland Is.", TF: "Fr. S. Antarctic Lands", TT: "Trinidad and Tobago",
};
const mapName = (code: string) => MAP_NAMES[code.toUpperCase()] ?? countryName(code);

type Ring = number[][];

/** Russia and Fiji cross the edge of the map. Without this their borders run over the whole width. */
function splitAtEdge(ring: Ring): Ring[] {
  if (!ring.some((p, i) => i > 0 && Math.abs(p[0] - ring[i - 1][0]) > 180)) return [ring];
  return [ring.filter((p) => p[0] >= 0), ring.filter((p) => p[0] < 0)].filter((part) => part.length >= 3).map((part) => [...part, part[0]]);
}

let loaded: Promise<void> | null = null;

async function load(): Promise<void> {
  const [{ feature }, { default: atlas }] = await Promise.all([import("topojson-client"), import("world-atlas/countries-110m.json"), import("../chartsMap")]);
  const topology = atlas as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>;
  const world = feature(topology, topology.objects.countries);
  const features = world.features.filter((f) => f.properties.name !== "Antarctica").map((f) => {
    const polygons = f.geometry.type === "Polygon" ? [f.geometry.coordinates] : f.geometry.type === "MultiPolygon" ? f.geometry.coordinates : [];
    return { ...f, geometry: { type: "MultiPolygon", coordinates: polygons.flatMap((polygon) => polygon.flatMap(splitAtEdge).map((ring) => [ring])) } };
  });
  echarts.registerMap("world", { type: "FeatureCollection", features } as unknown as Parameters<typeof echarts.registerMap>[1]);
}

/** `part` of the second colour in the first one. Both are #rrggbb. */
export function mix(first: string, second: string, part: number): string {
  const read = (hex: string) => [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16));
  const [a, b] = [read(first), read(second)];
  if ([...a, ...b].some(Number.isNaN)) return first;
  return `#${a.map((value, i) => Math.round(value * (1 - part) + b[i] * part).toString(16).padStart(2, "0")).join("")}`;
}

function mapOption(rows: Breakdown["rows"], c: Colors) {
  const light = document.documentElement.dataset.theme === "light";
  const data = rows.filter((r) => r.key !== "unknown").map((r) => (
    { name: mapName(String(r.key)), title: countryName(String(r.key)), value: r.bytes_down + r.bytes_up, down: r.bytes_down, up: r.bytes_up }));
  return {
    tooltip: {
      trigger: "item",
      formatter: (item: { name: string; data?: { title?: string; value?: number; down?: number; up?: number } }) => {
        const { title, value, down = 0, up = 0 } = item.data ?? {};
        return value === undefined ? `${echarts.format.encodeHTML(item.name)}: No traffic`
          : `<strong>${echarts.format.encodeHTML(title ?? item.name)}</strong><br/>Total: ${formatBytes(value)}<br/>↓ ${formatBytes(down)} · ↑ ${formatBytes(up)}`;
      },
    },
    visualMap: {
      show: false, min: 0, max: Math.max(1024, ...data.map((d) => d.value)),
      inRange: { color: [light ? mix("#c4dcd0", c.accent, 0.45) : mix("#161d19", c.accent, 0.38), c.accent] },
    },
    series: [{
      id: "world", type: "map", map: "world", roam: true, zoom: 1.15, selectedMode: false, data,
      itemStyle: {
        areaColor: light ? mix("#d7e2dc", c.accent, 0.24) : mix("#161d19", c.accent, 0.14),
        borderColor: light ? mix("#b4c6bc", c.accent, 0.34) : "rgba(255,255,255,0.12)", borderWidth: 0.8,
      },
      emphasis: { label: { show: false }, itemStyle: { areaColor: c.accent, borderColor: c.text } },
    }],
  };
}

export function WorldMap({ app, days, period }: { app: string | null; days: number; period: string }) {
  const { data, error } = usePolled<Breakdown>("breakdown", { by: "country", app, days }, 10_000);
  const [ready, setReady] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let gone = false;
    loaded ??= load();
    loaded.then(() => { if (!gone) setReady(true); }, () => { loaded = null; if (!gone) setFailed(true); });
    return () => { gone = true; };
  }, []);
  if (failed) return <Empty title="The map could not be loaded">Breakdown shows the same countries as a list.</Empty>;
  if (error && !data) return <Notice kind="warning">{error}</Notice>;
  return (
    <div className="tr-map">
      {ready && data ? <Chart label="Map of the traffic by country. The list next to it has the same numbers." option={(c) => mapOption(data.rows, c)} /> : <p className="nt-loading">Loading</p>}
      {data && data.rows.length > 0 && (
        <section className="tr-regions">
          <h2>Top Regions ({period})</h2>
          <ul>
            {data.rows.slice(0, 10).map((r) => (
              <li key={r.key}><Flag globe code={String(r.key)} /><span>{countryName(String(r.key))}</span><b>{formatBytes(r.bytes_down + r.bytes_up)}</b></li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
