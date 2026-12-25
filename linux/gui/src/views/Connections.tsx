// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, useState } from "react";
import { usePolled } from "../api";
import { LiveList, NewList } from "../connections/FlowLists";
import { TodayList } from "../connections/TodayList";
import { WAYS, type Way } from "../connections/parts";
import { CONNECTION_GROUPS, parseSearch, type ConnectionGroup } from "../flows";
import { fullName, nameHints } from "../names";
import { openedWith } from "../nav";
import type { AppRow } from "../types";
import { Search, Segments } from "../ui";

const LABELS: Record<ConnectionGroup, string> = { host: "Host", country: "Country", network: "Network", port: "Port", protocol: "Protocol" };
type Mode = "all" | ConnectionGroup | "live" | "new";
const MODES: ReadonlyArray<{ value: Mode; label: string; title?: string }> = [
  { value: "all", label: "All", title: "Connections of today" },
  ...CONNECTION_GROUPS.map((value) => ({ value, label: LABELS[value], title: `Connections of today by ${LABELS[value].toLowerCase()}` })),
  { value: "live", label: "Live", title: "Connections that move data right now, with user and service" },
  { value: "new", label: "New", title: "Every connection at the moment it opens" },
];

const HELP = "Search every column, or one: app:node host:example.com port:443 user:root pid:912 service:nginx country:DE proto:udp. Use = for an exact match and - to leave out, as in -user:root";

/** A link that only names a program fills the list of applications instead of the search field. */
function startWith() {
  const { list, way, search = "" } = openedWith("connections");
  const terms = parseSearch(search);
  const [only] = terms;
  const app = terms.length === 1 && only.field === "app" && only.exact && !only.not && only.raw.startsWith("/") ? only.raw : null;
  const mode: Mode = list === "live" || list === "new" ? list : "all";
  return { mode, way: way ?? "all" as Way, app, search: app ? "" : search };
}

export default function Connections() {
  const [start] = useState(startWith);
  const [mode, setMode] = useState<Mode>(start.mode);
  const [way, setWay] = useState<Way>(start.way);
  const [app, setApp] = useState<string | null>(start.app);
  const [search, setSearch] = useState(start.search);
  const [count, setCount] = useState<HTMLElement | null>(null);
  const [tools, setTools] = useState<HTMLElement | null>(null);
  const terms = useMemo(() => parseSearch(search), [search]);
  const { data } = usePolled<{ apps: AppRow[] }>("apps", {}, 10_000);
  const hints = useMemo(() => nameHints(data?.apps ?? []), [data]);
  const apps = useMemo(() => [...data?.apps ?? []].sort((a, b) => a.name.localeCompare(b.name)), [data]);
  const shared = { terms, way, app, apps, hints, onSearch: setSearch, count, tools };

  return (
    <div className="nt-view">
      <div className="nt-tools cn-tools">
        <Segments label="Connections" value={mode} options={MODES} onChange={setMode} />
        <span ref={setCount} className="cn-count" />
        <div>
          <select aria-label="Filter by application" value={app ?? ""} onChange={(e) => setApp(e.target.value || null)}>
            <option value="">All applications</option>
            {app && !apps.some((a) => a.exe_path === app) && <option value={app}>{app.split("/").pop()}</option>}
            {apps.map((a) => <option key={a.exe_path} value={a.exe_path}>{fullName(a, hints)}</option>)}
          </select>
          <Segments label="Direction" value={way} options={WAYS} onChange={setWay} />
          <span ref={setTools} />
        </div>
      </div>
      <div className="cn-search"><Search label={HELP} placeholder="Search, or port:443 user:root" value={search} onChange={setSearch} /></div>
      {mode === "live" ? <LiveList {...shared} /> : mode === "new" ? <NewList {...shared} />
        : <TodayList {...shared} by={mode === "all" ? null : mode} onAll={(wanted) => { setSearch(wanted); setMode("all"); }} />}
    </div>
  );
}
