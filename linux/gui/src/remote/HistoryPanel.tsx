// SPDX-License-Identifier: GPL-3.0-or-later

import type { RemoteUsage } from "../remoteTypes";
import { formatBytes } from "../format";
import { nameHints } from "../names";
import { DaysChart, Legend } from "./Charts";
import { dayLabel, plain, usageDays } from "./logic";
import { AppMark } from "./ui";

export type HistoryRange = 7 | 30 | 90;
const TOP_APPS = 20;

export function HistoryPanel({ usage, range, iconsFrom }: { usage: RemoteUsage | null; range: HistoryRange; iconsFrom: string | null }) {
  if (!usage) return <div className="rm-scroll"><p className="rm-empty">Loading history…</p></div>;
  if (!usage.apps.length) return <div className="rm-scroll"><p className="rm-empty">No traffic in the last {range} days.</p></div>;
  const days = usageDays(usage, range);
  const down = days.reduce((sum, d) => sum + d.down, 0);
  const up = days.reduce((sum, d) => sum + d.up, 0);
  const top = [...usage.apps].sort((a, b) => b.bytes_down + b.bytes_up - a.bytes_down - a.bytes_up).slice(0, TOP_APPS)
    .map(app => ({ ...app, name: plain(app.name) || plain(app.exe_path) }));
  // Tells programs with the same name apart. Written for the paths of Linux.
  const hints = nameHints(top.filter(app => app.exe_path.startsWith("/")));
  return (
    <div className="rm-scroll">
      <Legend><b>{formatBytes(down + up)} in {range} days</b></Legend>
      <div className="rm-days"><DaysChart days={days} /></div>
      <table className="sr-only">
        <caption>Traffic per day</caption>
        <thead><tr><th>Day</th><th>Download</th><th>Upload</th></tr></thead>
        <tbody>{days.map(d => <tr key={d.day}><td>{dayLabel(d.day)}</td><td>{formatBytes(d.down)}</td><td>{formatBytes(d.up)}</td></tr>)}</tbody>
      </table>
      <table className="rm-table rm-top">
        <thead><tr><th>Top apps</th><th>Download</th><th>Upload</th><th>Total</th></tr></thead>
        <tbody>
          {top.map(app => {
            const hint = hints.get(app.exe_path);
            return (
              <tr key={app.exe_path}>
                <td><div className="rm-app"><AppMark name={app.name} path={app.exe_path} from={iconsFrom} />
                  <span className="rm-names"><strong title={plain(app.exe_path)}>{app.name}</strong>{hint && <small>{plain(hint)}</small>}</span></div></td>
                <td>{formatBytes(app.bytes_down)}</td><td>{formatBytes(app.bytes_up)}</td><td>{formatBytes(app.bytes_down + app.bytes_up)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
