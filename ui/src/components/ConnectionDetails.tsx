// SPDX-License-Identifier: GPL-3.0-or-later

import type { ReactNode } from "react";
import type { ConnectionRow } from "../types";
import { formatBytes, formatDateTime } from "../utils/format";
import { ownerName, type HostLabel } from "../utils/hostLabel";
import { portLabel } from "../utils/portLabel";
import { countryDisplayName } from "./CountryFlag";
import { canBlockSite } from "./protection/logic";

/** Marks a name that was looked up from the address. */
export function LikelyBadge({ label }: { label: HostLabel }) {
  if (!label.likely) return null;
  return <span className="px-1 rounded text-[9px] glass-subtle shrink-0" title={label.note} style={{ color: "var(--text-secondary)" }}>likely</span>;
}

/** A main text with a small second text beside it. */
export function LabelLine({ text, second }: { text: string; second?: string | null }) {
  return (
    <span className="label-line">
      <span className="truncate">{text}</span>
      {second && <span className="quiet truncate" data-short={second.length < 6 || undefined}>{second}</span>}
    </span>
  );
}

export function HostText({ label }: { label: HostLabel }) {
  return (
    <>
      <LabelLine text={label.text} second={label.address} />
      <LikelyBadge label={label} />
    </>
  );
}

/** Everything known about one connection, in the row below it. */
export function ConnectionDetails({ id, connection: c, label, appPath, columns, onBlockSite }: {
  id: string;
  connection: ConnectionRow;
  label: HostLabel;
  appPath: string | undefined;
  columns: number;
  onBlockSite: (host: string) => void;
}) {
  const port = portLabel(c.remote_port, c.proto, c.service);
  const owner = ownerName(c.asn_org);
  const local = label.kind === "local";
  const facts: Array<[string, ReactNode, wide?: boolean]> = [
    ["Full name", c.domain ?? "Not known", true],
    ["IP address", c.remote_addr],
    ["Owner of the address", owner ? <>{owner}{owner !== c.asn_org && <span className="quiet"> {c.asn_org}</span>}</> : local ? "None, it is a local address" : "Not known"],
    ["Country", c.country_code ? countryDisplayName(c.country_code) : local ? "None, it is a local address" : "Not known"],
    ["Used for", <>{port.text}<span className="quiet"> {port.port && `port ${port.port}, `}{c.proto.toUpperCase()}</span></>],
    ["Direction", c.direction === "in" ? `Received, ${formatBytes(c.bytes_down)}` : `Sent, ${formatBytes(c.bytes_up)}`],
    ["First and last seen today", `${formatDateTime(c.first_seen)} to ${formatDateTime(c.last_seen)}`, true],
    ["App file", appPath || "Not known", true],
  ];
  return (
    <tr id={id} className="border-b" style={{ borderColor: "var(--glass-border)", backgroundColor: "var(--glass-subtle-bg)" }}>
      <td colSpan={columns} className="conn-details">
        <p>{label.address && <strong>{label.text}. </strong>}{label.note}</p>
        <dl>
          {facts.map(([name, value, wide]) => (
            <div key={name} data-wide={wide || undefined}><dt>{name}</dt><dd>{value}</dd></div>
          ))}
        </dl>
        {canBlockSite(c.domain, label.likely) && <button type="button" className="glass-subtle rounded px-2.5 py-1 mt-2.5 cursor-pointer" onClick={() => onBlockSite(c.domain!)}>Block this website…</button>}
      </td>
    </tr>
  );
}

/** Received and sent data are separate rows. */
export function Transferred({ connection: c }: { connection: ConnectionRow }) {
  const received = c.direction === "in";
  return (
    <span title={received ? "Received" : "Sent"}>
      <span aria-hidden="true" className="quiet">{received ? "↓" : "↑"} </span><span className="sr-only">{received ? "Received " : "Sent "}</span>
      {formatBytes(c.bytes_down + c.bytes_up)}
    </span>
  );
}
