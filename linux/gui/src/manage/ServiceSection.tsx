// SPDX-License-Identifier: GPL-3.0-or-later
import { usePolled } from "../api";
import { formatBytes, formatDate } from "../format";
import type { Status } from "../types";
import { duration } from "./logic";
import { CopyButton, Failure } from "./parts";

const COMMANDS = "sudoedit /etc/nettle/config.json\nsudo systemctl restart nettled";

export function ServiceSection() {
  const { data, error } = usePolled<Status>("status", {}, 5000);
  const config = data && JSON.stringify({
    reverse_dns: data.reverse_dns, include_loopback: data.include_loopback,
    geoip_auto_download: data.geoip_auto_download, metrics_listen: data.metrics_listen,
  }, null, 2);
  return <section className="mg-section"><h2>Service</h2>
    <Failure error={error} />
    {!data ? !error && <p className="mg-hint" role="status">Asking the service...</p> : <>
      <dl className="mg-facts">
        <dt>Version</dt><dd>{data.version}</dd>
        <dt>Running for</dt><dd>{duration(data.uptime_secs)}</dd>
        <dt>Database</dt><dd>{formatBytes(data.database_bytes)}</dd>
        <dt>Country data</dt><dd>{data.geoip_date ? `From ${formatDate(data.geoip_date)}` : "Not available yet"}{data.geoip_auto_download ? ", updated every month" : ", not updated"}</dd>
        <dt>Reverse DNS</dt><dd>{data.reverse_dns ? "On" : "Off"}</dd>
        <dt>Traffic inside this computer</dt><dd>{data.include_loopback ? "Recorded" : "Not recorded"}</dd>
        <dt>Metrics</dt><dd className="mg-select">{data.metrics_listen ? `http://${data.metrics_listen}/metrics` : "Off"}</dd>
      </dl>
      <details className="mg-details"><summary>Change these settings</summary>
        <p>They are in <code>/etc/nettle/config.json</code>, which only root can change. Edit the file, then restart the service:</p>
        <pre className="mg-select">{COMMANDS}</pre>
        <CopyButton text={COMMANDS}>Copy commands</CopyButton>
        <p>A file with the settings used now. For metrics use an address such as "127.0.0.1:9470": everyone who can reach it can read them.</p>
        <pre className="mg-select">{config}</pre>
        <CopyButton text={config!}>Copy settings</CopyButton>
      </details>
    </>}
  </section>;
}
