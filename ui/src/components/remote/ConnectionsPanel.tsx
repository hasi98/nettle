// SPDX-License-Identifier: GPL-3.0-or-later

import type { RemoteConnection } from "../../remoteTypes";
import { formatBytes, formatDateTime } from "../../utils/format";
import { hostLabel } from "../../utils/hostLabel";
import { portLabel } from "../../utils/portLabel";
import { LikelyBadge } from "../ConnectionDetails";
import { CountryFlag, countryDisplayName } from "../CountryFlag";
import { MAX_ROWS } from "./AppsPanel";
import { countryCode, plain, seenText } from "./logic";

const words = (c: RemoteConnection) => ({
  host: hostLabel({ remote_addr: plain(c.remote_addr), domain: c.domain && plain(c.domain), domain_source: c.domain_source, asn_org: c.organization && plain(c.organization) }, null, false),
  port: portLabel(c.remote_port, plain(c.proto), c.service && plain(c.service)),
});

export function ConnectionsPanel({ rows, search }: { rows: RemoteConnection[] | null; search: string }) {
  const query = search.trim().toLowerCase();
  // The search finds the real values and the words on screen.
  const found = (rows ?? []).map(c => ({ c, ...words(c) })).filter(({ c, host, port }) =>
    [c.app, c.domain, c.remote_addr, c.remote_port, c.service, c.proto, c.organization, c.country, host.text, port.text].join("\n").toLowerCase().includes(query));
  const now = Date.now() / 1000;
  return (
    <div className="rm-scroll">
      <table className="rm-table rm-connections">
        <thead><tr><th>App</th><th>Connected to</th><th>Country</th><th>Used for</th><th>Download</th><th>Upload</th><th>Last seen</th></tr></thead>
        <tbody>
          {found.slice(0, MAX_ROWS).map(({ c, host, port }, i) => {
            const country = countryCode(c.country);
            return (
              <tr key={i}>
                <td title={plain(c.app)}>{plain(c.app)}</td>
                <td title={[host.text, plain(c.remote_addr), c.organization && plain(c.organization), host.note].filter(Boolean).join("\n")}>
                  <span className="rm-names">
                    <span>{host.text}</span>
                    <span className="rm-host"><small>{plain(c.remote_addr)}</small><LikelyBadge label={host} /></span>
                  </span>
                </td>
                <td title={country ? countryDisplayName(country) : undefined}>{country ? <CountryFlag code={country} /> : <span className="rm-muted">—</span>}</td>
                <td title={port.note}>
                  <span className="rm-names"><span>{port.text}</span><small>{port.port && `${port.port} `}{plain(c.proto).toUpperCase()}</small></span>
                </td>
                <td>{formatBytes(c.bytes_down)}</td>
                <td>{formatBytes(c.bytes_up)}</td>
                <td title={formatDateTime(c.last_seen)}>{seenText(c.last_seen, now)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {!found.length && <p className="rm-empty">{!rows ? "Loading connections…" : query ? "No connection matches your search." : "No connections today."}</p>}
    </div>
  );
}
