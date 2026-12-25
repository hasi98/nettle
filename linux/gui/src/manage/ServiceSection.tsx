// SPDX-License-Identifier: GPL-3.0-or-later
import { usePolled } from "../api";
import { formatBytes, formatDate } from "../format";
import type { Status } from "../types";
import { duration } from "./logic";
import { CopyButton, Failure } from "./parts";

const EDIT = "sudoedit /etc/nettle/config.json\nsudo systemctl restart nettled";
const UPDATE = "sudo apt install ./nettle-monitor_*.deb";
const RELEASES = "https://github.com/hasi98/nettle/releases";

const useStatus = () => usePolled<Status>("status", {}, 5000);

function ConfigHelp({ status }: { status: Status }) {
  const config = JSON.stringify({
    reverse_dns: status.reverse_dns, include_loopback: status.include_loopback,
    geoip_auto_download: status.geoip_auto_download, metrics_listen: status.metrics_listen,
  }, null, 2);
  return <details className="mg-details"><summary>Change these settings</summary>
    <p>They are in <code>/etc/nettle/config.json</code>, which only root can change. Edit the file, then restart the service:</p>
    <pre className="mg-select">{EDIT}</pre>
    <CopyButton text={EDIT}>Copy commands</CopyButton>
    <p>A file with the settings used now. For metrics use an address such as "127.0.0.1:9470": everyone who can reach it can read them.</p>
    <pre className="mg-select">{config}</pre>
    <CopyButton text={config}>Copy settings</CopyButton>
  </details>;
}

function State({ on, title, text }: { on: boolean; title: string; text: string }) {
  return <div className="st-state"><span className="mg-pill" data-off={!on || undefined}>{on ? "On" : "Off"}</span><div><strong>{title}</strong><small>{text}</small></div></div>;
}

export function PrivacySection() {
  const { data, error } = useStatus();
  return <>
    <h2>Privacy &amp; GeoIP</h2>
    <Failure error={error} />
    {data && <>
      <State on={data.reverse_dns} title="Reverse DNS lookups" text="Falls back to your system DNS resolver for IPs without a local DNS query." />
      <State on={data.geoip_auto_download} title="Automatic GeoIP updates"
        text={`Downloads the country and network data from DB-IP every month. ${data.geoip_date ? `Data from ${formatDate(data.geoip_date)}.` : "No data yet."}`} />
      <p className="mg-hint">The traffic history stays on this computer.</p>
      <ConfigHelp status={data} />
    </>}
  </>;
}

export function ServiceSection() {
  const { data, error } = useStatus();
  return <>
    <h2>Service</h2>
    <Failure error={error} />
    {data && <>
      <dl className="mg-facts">
        <dt>Running for</dt><dd>{duration(data.uptime_secs)}</dd>
        <dt>Database</dt><dd>{formatBytes(data.database_bytes)}</dd>
        <dt>Traffic inside this computer</dt><dd>{data.include_loopback ? "Recorded" : "Not recorded"}</dd>
        <dt>Metrics</dt><dd className="mg-select">{data.metrics_listen ? `http://${data.metrics_listen}/metrics` : "Off"}</dd>
      </dl>
      <ConfigHelp status={data} />
    </>}
  </>;
}

export function UpdatesSection() {
  const { data, error } = useStatus();
  return <>
    <h2>Updates</h2>
    <Failure error={error} />
    <div className="st-box"><strong>Nettle {data && `v${data.version}`}</strong>
      <small>Nettle does not look for updates itself. Download the newer package nettle-monitor from {RELEASES}, then install it in the folder of the download. History and settings stay.</small>
      <pre className="mg-select">{UPDATE}</pre>
      <CopyButton text={UPDATE}>Copy command</CopyButton>
    </div>
  </>;
}
