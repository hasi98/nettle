// SPDX-License-Identifier: GPL-3.0-or-later

import type { HostStatus, RemoteDevice, RemoteLive } from "../remoteTypes";
import { formatRate } from "../format";
import { plain } from "./logic";
import { knownOs } from "./systems";
import { Icon } from "../ui";
import { OsMark, StateDot } from "./ui";

/** A PC says what it runs when it connects. Before the first time it is not known. */
export const osOf = (device: RemoteDevice) =>
  device.status.state === "connected" ? device.status.hello.os : device.kind === "server" ? "linux" as const : knownOs(device.id);

export const nameOf = (device: RemoteDevice) => plain(device.name) || plain(device.address) || "Unnamed computer";

export function Speeds({ down, up }: { down: number; up: number }) {
  return (
    <span className="rm-speeds">
      <span><span aria-hidden="true">↓ </span><span className="sr-only">Download </span>{formatRate(down)}</span>
      <span><span aria-hidden="true">↑ </span><span className="sr-only">Upload </span>{formatRate(up)}</span>
    </span>
  );
}

function hostSummary(host: HostStatus | null): string {
  if (!host?.enabled) return "Remote control is off";
  if (host.pairing) return "Showing a code";
  const online = host.controllers.filter(c => c.connected).length;
  return online ? `${online} connected now` : "Remote control is on";
}

export function DeviceList({ devices, loading, rates, host, selected, thisPc, onSelect, onThisPc, onAdd }: {
  devices: RemoteDevice[];
  loading: boolean;
  rates: Record<string, RemoteLive>;
  host: HostStatus | null;
  selected: string | null;
  thisPc: boolean;
  onSelect: (id: string) => void;
  onThisPc: () => void;
  onAdd: () => void;
}) {
  return (
    <aside className="rm-side" aria-label="Computers">
      <div className="rm-side-head">
        <h2>Computers</h2>
        <button type="button" className="rm-btn" onClick={onAdd}><Icon path="M12 5v14M5 12h14" size={13} />Add computer</button>
      </div>
      <ul>
        {devices.map(device => {
          const live = device.status.state === "connected" ? rates[device.id] : undefined;
          return (
            <li key={device.id}>
              <button type="button" className="rm-device" aria-current={selected === device.id || undefined} onClick={() => onSelect(device.id)}>
                <OsMark os={osOf(device)} />
                <span className="rm-names">
                  <strong title={nameOf(device)}>{nameOf(device)}</strong>
                  <small title={plain(device.address)}>{plain(device.address)}</small>
                </span>
                <span className="rm-device-state">
                  <StateDot status={device.status} />
                  {live && <Speeds down={live.total_down_bps} up={live.total_up_bps} />}
                </span>
              </button>
            </li>
          );
        })}
        {!devices.length && <li className="rm-none">{loading ? "Loading…" : "No computers yet."}</li>}
      </ul>
      <button type="button" className="rm-device rm-this" aria-current={thisPc || undefined} onClick={onThisPc}>
        <OsMark os={null} />
        <span className="rm-names"><strong>This PC</strong><small>{hostSummary(host)}</small></span>
      </button>
    </aside>
  );
}
