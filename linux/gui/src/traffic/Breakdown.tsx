// SPDX-License-Identifier: GPL-3.0-or-later

import { useState, type ReactNode } from "react";
import { usePolled } from "../api";
import { appColor, formatBytes } from "../format";
import { useHostFacts, useLan } from "../hosts";
import { nameHints } from "../names";
import { hostGroupLabel } from "../hostLabel";
import { portLabel } from "../remote/portLabel";
import type { Breakdown as Answer, BreakdownBy } from "../types";
import { AppMark, countryName, Flag, LabelLine, Notice } from "../ui";
import { useRowsThatFit } from "../useRowsThatFit";
import type { AppSum } from "./track";

interface Item {
  key: string; label: string; detail?: string | null; title?: string; bytes: number; color?: string; icon?: ReactNode; onClick?: () => void;
}

function Column({ title, subtitle, items, error, empty }: {
  title: string; subtitle: string | null; items: Item[] | null; error?: string | null; empty: string;
}) {
  const [all, setAll] = useState(false);
  const [box, fit] = useRowsThatFit(30, 6, 6);
  const most = Math.max(1, items?.[0]?.bytes ?? 1);
  const visible = items?.slice(0, all ? undefined : items.length > fit ? fit - 1 : fit) ?? [];
  const more = (items?.length ?? 0) - visible.length;
  return (
    <section className="tr-column">
      <header><h2>{title}</h2>{subtitle && <small title="Destinations are counted per day.">{subtitle}</small>}</header>
      <div ref={box}>
        {error && !items ? <Notice kind="warning">{error}</Notice> : !items ? <p>Loading</p> : items.length === 0 && <p>{empty}</p>}
        <ul>
          {visible.map((item) => {
            const row = (
              <>
                <span className="tr-line" title={item.title}>
                  {item.icon}<LabelLine text={item.label} second={item.detail} /><b>{formatBytes(item.bytes)}</b>
                </span>
                <span className="tr-share" aria-hidden="true"><i style={{ width: `${Math.max(2, (item.bytes / most) * 100)}%`, background: item.color }} /></span>
              </>
            );
            return <li key={item.key}>{item.onClick ? <button type="button" onClick={item.onClick}>{row}</button> : <div>{row}</div>}</li>;
          })}
        </ul>
        {more > 0 && <button type="button" className="tr-more" onClick={() => setAll(true)}>+ {more} more</button>}
      </div>
    </section>
  );
}

const total = (r: { bytes_down: number; bytes_up: number }) => r.bytes_down + r.bytes_up;

function useGroups(by: BreakdownBy, app: string | null, days: number) {
  return usePolled<Answer>("breakdown", { by, app, days }, 10_000);
}

export function Breakdown({ apps, app, days, onApp }: {
  apps: readonly AppSum[] | null; app: string | null; days: number; onApp: (path: string, name: string) => void;
}) {
  const hosts = useGroups("host", app, days);
  const ports = useGroups("port", app, days);
  const countries = useGroups("country", app, days);
  const lan = useLan();
  const facts = useHostFacts(app);
  const hints = nameHints((apps ?? []).map((a) => ({ name: a.name, exe_path: a.path })));
  const subtitle = days === 1 ? "Today" : null;

  return (
    <div className="tr-columns">
      <Column title="Apps" subtitle={null} empty="No app traffic in this window." items={apps && apps.map((a) => ({
        key: a.path, label: a.name, detail: hints.get(a.path), title: `${a.name}\n${a.path}`, bytes: a.down + a.up, color: appColor(a.path || a.name),
        icon: <AppMark name={a.name} exePath={a.path} size={14} />, onClick: a.path ? () => onApp(a.path, a.name) : undefined,
      }))} />
      <Column title="Hosts" subtitle={subtitle} error={hosts.error} empty="No hosts recorded." items={hosts.data && hosts.data.rows.map((r) => {
        const known = facts.get(String(r.key));
        const host = hostGroupLabel(String(r.key), known?.organization, lan);
        return {
          key: String(r.key), label: host.text, detail: host.address, title: `${r.label}\n${known?.likely ? "This name was looked up from the address." : host.note}`,
          bytes: total(r), icon: <Flag globe code={known?.country} />,
        };
      })} />
      <Column title="Traffic Type" subtitle={subtitle} error={ports.error} empty="No ports recorded." items={ports.data && ports.data.rows.map((r) => {
        const key = String(r.key);
        const incoming = key.startsWith("in:");
        const port = portLabel(Number(incoming ? key.slice(3) : key), null, /\((.+)\)/.exec(r.label)?.[1]);
        return {
          key, label: port.text, detail: incoming ? `${port.port ?? ""} in`.trim() : port.port,
          title: `${port.note}${incoming ? "\nOther computers connected to this port on this computer." : ""}`, bytes: total(r), color: "#F97316",
        };
      })} />
      <Column title="Countries" subtitle={subtitle} error={countries.error} empty="No country data." items={countries.data && countries.data.rows.map((r) => ({
        key: String(r.key), label: countryName(String(r.key)), bytes: total(r), color: "#2F80ED", icon: <Flag globe code={String(r.key)} />,
      }))} />
    </div>
  );
}
