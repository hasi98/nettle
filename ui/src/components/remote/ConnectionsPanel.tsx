// SPDX-License-Identifier: GPL-3.0-or-later

import type { RemoteConnection } from "../../remoteTypes";
import { formatBytes, formatDateTime } from "../../utils/format";
import { CountryFlag, countryDisplayName } from "../CountryFlag";
import { MAX_ROWS } from "./AppsPanel";
import { countryCode, plain, seenText } from "./logic";

export function ConnectionsPanel({ rows, search }: { rows: RemoteConnection[] | null; search: string }) {
  const query = search.trim().toLowerCase();
  const found = (rows ?? []).filter(c =>
    [c.app, c.domain, c.remote_addr, c.remote_port, c.service, c.proto, c.organization, c.country].join("\n").toLowerCase().includes(query));
  const now = Date.now() / 1000;
  return (
    <div className="rm-scroll">
      <table className="rm-table rm-connections">
        <thead><tr><th>App</th><th>Connected to</th><th>Country</th><th>Service</th><th>Download</th><th>Upload</th><th>Last seen</th></tr></thead>
        <tbody>
          {found.slice(0, MAX_ROWS).map((c, i) => {
            const host = plain(c.domain ?? c.remote_addr);
            const country = countryCode(c.country);
            const service = c.service && plain(c.service);
            const proto = plain(c.proto).toUpperCase();
            return (
              <tr key={i}>
                <td title={plain(c.app)}>{plain(c.app)}</td>
                <td title={[host, c.domain && plain(c.remote_addr), c.organization && plain(c.organization)].filter(Boolean).join("\n")}>
                  <span className="rm-host"><span>{host}</span>
                    {c.domain_source === "reverse-dns" && <small title="Nettle looked this name up from the address. It can differ from the site that was opened.">hint</small>}
                  </span>
                </td>
                <td title={country ? countryDisplayName(country) : undefined}>{country ? <CountryFlag code={country} /> : <span className="rm-muted">—</span>}</td>
                <td title={[service, proto, `port ${c.remote_port}`].filter(Boolean).join(", ")}>{service || `Port ${c.remote_port}`} <small>{proto}</small></td>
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
