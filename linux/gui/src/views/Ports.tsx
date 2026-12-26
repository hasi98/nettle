// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, useState } from "react";
import { usePolled } from "../api";
import { CsvButtons } from "../csv";
import { matches, mergePorts, parseSearch, portFields, portKey, term, type PortRow } from "../flows";
import { nameHints } from "../names";
import { openView } from "../nav";
import { Table, type Column, type Sort } from "../table";
import type { OpenPort } from "../types";
import { AppMark, Empty, LabelLine, Notice, Search, Segments } from "../ui";

type Reach = "any" | "outside" | "local";

const REACH: Record<OpenPort["reach"], { order: number; text: (p: PortRow) => string; long: string }> = {
  all: { order: 0, text: () => "Everyone", long: "Every computer that can reach this one can connect, unless a firewall stops it." },
  address: { order: 1, text: (p) => `Via ${p.addresses.join(", ")}`, long: "Other computers can connect, but only through this address of this computer." },
  local: { order: 2, text: () => "Only this computer", long: "Other computers cannot connect." },
};

const columnsWith = (hints: ReadonlyMap<string, string>): Column<PortRow>[] => [
  { id: "port", label: "Port", width: "126px", sort: (p) => p.port, title: (p) => `${p.proto.toUpperCase()} port ${p.port}`,
    cell: (p) => <><b>{p.port}</b> <small>{p.service_name}</small></> },
  { id: "proto", label: "Protocol", width: "72px", from: 560, sort: (p) => p.proto, cell: (p) => p.proto.toUpperCase() },
  { id: "reach", label: "Who can connect", width: "150px", sort: (p) => REACH[p.reach].order, title: (p) => `${REACH[p.reach].long}\nListens on ${p.addresses.join(", ")}`,
    cell: (p) => <span className="nt-reach" data-reach={p.reach}>{REACH[p.reach].text(p)}</span> },
  { id: "app", label: "App", sort: (p) => p.app, title: (p) => p.exe_path,
    cell: (p) => <span className="nt-name"><AppMark name={p.app} exePath={p.exe_path} size={18} /><LabelLine text={p.app} second={hints.get(p.exe_path)} /></span> },
  { id: "pid", label: "PID", width: "64px", right: true, sort: (p) => p.pid, cell: (p) => p.pid },
  { id: "user", label: "User", width: "12%", from: 600, sort: (p) => p.user, title: (p) => p.user, cell: (p) => p.user },
  { id: "service", label: "Service", width: "18%", from: 700, sort: (p) => p.service, title: (p) => p.service, cell: (p) => p.service },
];
const BY_PORT: Sort = { id: "port", desc: false };

const isOutside = (p: OpenPort) => p.reach !== "local";

export default function Ports() {
  const { data, error } = usePolled<{ ports: OpenPort[] }>("ports", {}, 3000);
  const [search, setSearch] = useState("");
  const [reach, setReach] = useState<Reach>("any");
  const all = useMemo(() => mergePorts(data?.ports ?? []), [data]);
  const rows = useMemo(() => {
    const terms = parseSearch(search);
    return all.filter((p) => (reach === "any" || isOutside(p) === (reach === "outside")) && matches({ ...portFields(p), host: p.addresses.join(" ") }, terms));
  }, [all, search, reach]);
  const columns = useMemo(() => columnsWith(nameHints(all.map((p) => ({ name: p.app, exe_path: p.exe_path })))), [all]);
  const outside = all.filter(isOutside).length;

  return (
    <div className="nt-view">
      <div className="nt-tools">
        <Segments label="Who can connect" value={reach} onChange={setReach} options={[
          { value: "any", label: `All (${all.length})` },
          { value: "outside", label: `Reachable from outside (${outside})` },
          { value: "local", label: `Only this computer (${all.length - outside})` },
        ]} />
        <Search label="Search every column, or one: app:nginx port:443 user:root service:docker proto:udp" placeholder="Search, or user:root"
          value={search} onChange={setSearch} />
      </div>
      {error && data && <Notice kind="warning">{error}</Notice>}
      <Table label="Open ports" columns={columns} rows={rows} rowKey={portKey} firstSort={BY_PORT}
        onOpen={(p) => openView("connections", { list: "live", way: "in", search: `${term("port", p.port)} ${term("proto", p.proto)}` })}>
        {!data ? (error ? <Notice kind="error">{error}</Notice> : <Empty title="Loading" />)
          : all.length > 0 ? <Empty title="No port matches">Change the search or show all ports.</Empty>
            : <Empty title="No open ports">No program is waiting for connections.</Empty>}
      </Table>
      <footer className="nt-foot">
        <span>A firewall or router can still stop connections to ports that are open to everyone. Click a port to see who is connected.</span>
        <CsvButtons name="ports" disabled={rows.length === 0} rows={() => [
          ["Port", "Usual use", "Protocol", "Reach", "Addresses", "Application", "Program file", "PID", "User", "Service"],
          ...rows.map((p) => [p.port, p.service_name, p.proto, p.reach, p.addresses.join(" "), p.app, p.exe_path, p.pid, p.user, p.service]),
        ]} />
      </footer>
    </div>
  );
}
