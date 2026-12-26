// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, type ReactNode } from "react";
import { usePolled } from "../api";
import { formatBytes } from "../format";
import { nameHints } from "../names";
import { ownerName } from "../hostLabel";
import type { Breakdown, Usage } from "../types";
import { AppMark, countryName, Flag, LabelLine, Notice } from "../ui";
import { useRowsThatFit } from "../useRowsThatFit";
import { AmountChart } from "./Charts";
import { dayBars } from "./series";

/** The service keeps countries and networks this long. */
const DETAIL_DAYS = 30;

interface Row { key: string; label: string; second?: string | null; title?: string; icon?: ReactNode; bytes: number; onClick?: () => void }

function List({ title, rows, error, empty }: { title: string; rows: Row[] | null; error: string | null; empty: string }) {
  const [box, fit] = useRowsThatFit(22.5, 44, 10);
  return (
    <section ref={box}>
      <h2>{title}</h2>
      {error && !rows ? <Notice kind="warning">{error}</Notice> : !rows ? <p>Loading</p> : rows.length === 0 && <p>{empty}</p>}
      <ul>
        {rows?.slice(0, fit).map((r) => {
          const line = <>{r.icon}<LabelLine text={r.label} second={r.second} /><b>{formatBytes(r.bytes)}</b></>;
          return <li key={r.key} title={r.title}>{r.onClick ? <button type="button" onClick={r.onClick}>{line}</button> : line}</li>;
        })}
      </ul>
    </section>
  );
}

export function UsageView({ usage, error, days, app, onApp }: {
  usage: Usage | null; error: string | null; days: number; app: string | null; onApp: (path: string, name: string) => void;
}) {
  const detail = Math.min(days, DETAIL_DAYS);
  const countries = usePolled<Breakdown>("breakdown", { by: "country", app, days: detail }, 30_000);
  const networks = usePolled<Breakdown>("breakdown", { by: "network", app, days: detail }, 30_000);
  const bars = useMemo(() => usage && dayBars(
    { from: usage.from, by: "day", rows: usage.by_day.map((d) => ({ key: d.day, label: "", bytes_down: d.bytes_down, bytes_up: d.bytes_up })) },
    days, Date.now() / 1000), [usage, days]);
  const hints = nameHints(usage?.apps ?? []);
  const of = (answer: Breakdown | null, row: (r: Breakdown["rows"][number]) => Row) => answer && answer.rows.map(row);
  return (
    <div className="tr-usage">
      <div>{error && !bars ? <Notice kind="warning">{error}</Notice> : bars ? <AmountChart bars={bars} plain label={`Traffic per day, last ${days} days`} /> : <p className="nt-loading">Loading</p>}</div>
      <div className="tr-lists">
        <List title={`Top Countries (${detail}d)`} error={countries.error} empty="No country data yet." rows={of(countries.data, (r) => (
          { key: String(r.key), label: countryName(String(r.key)), icon: <Flag globe code={String(r.key)} />, bytes: r.bytes_down + r.bytes_up }))} />
        <List title={`Top Networks (${detail}d)`} error={networks.error} empty="No network data yet." rows={of(networks.data, (r) => (
          { key: String(r.key), label: ownerName(r.label) ?? "Local network or unknown owner", title: r.label, bytes: r.bytes_down + r.bytes_up }))} />
        <List title={`Top Apps (${days}d)`} error={error} empty="No traffic in this period." rows={usage && usage.apps.map((a) => ({
          key: a.exe_path, label: a.name, second: hints.get(a.exe_path), title: a.exe_path, icon: <AppMark name={a.name} exePath={a.exe_path} size={14} />,
          bytes: a.bytes_down + a.bytes_up, onClick: () => onApp(a.exe_path, a.name) }))} />
      </div>
    </div>
  );
}
