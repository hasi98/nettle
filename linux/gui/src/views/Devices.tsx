// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react";
import { request, usePolled } from "../api";
import { formatDate, formatDateTime } from "../format";
import { compareAddresses } from "../manage/logic";
import { Failure, SortHeader, useAction, useAnswer, type Sort } from "../manage/parts";
import type { Device, Devices as DeviceList } from "../types";
import { Icon, Modal, Notice, Segments } from "../ui";

type DeviceSort = Sort<"online" | "name" | "address" | "mac" | "maker">;
const INTERFACE = "nettle.devices.interface";
const ROUTER = "M4 14h16v6H4zM8 17v.01M12 17h5M12 14v-4M8.5 7.5a5 5 0 0 1 7 0M6 5a8.5 8.5 0 0 1 12 0";
const DEVICE = "M9 3h6v6H9zM3 15h6v6H3zM15 15h6v6h-6zM12 9v3M6 15v-3h12v3";
const PENCIL = "M4 16L17 3l4 4L8 20l-5 1zM14 6l4 4";
const LENS = "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6";
const AGAIN = "M20 10a8 8 0 1 0-2 7M20 4v6h-6";

const nameOf = (device: Device) => device.name ?? device.manufacturer ?? device.address;

function sorted(devices: Device[], { by, down }: DeviceSort): Device[] {
  const text = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true, sensitivity: "base" });
  const compare: Record<DeviceSort["by"], (a: Device, b: Device) => number> = {
    online: (a, b) => Number(b.online) - Number(a.online),
    name: (a, b) => text(nameOf(a), nameOf(b)),
    address: (a, b) => compareAddresses(a.address, b.address),
    mac: (a, b) => text(a.mac ?? "\uffff", b.mac ?? "\uffff"),
    maker: (a, b) => text(a.manufacturer ?? "\uffff", b.manufacturer ?? "\uffff"),
  };
  return [...devices].sort((a, b) => (down ? -1 : 1) * compare[by](a, b) || compareAddresses(a.address, b.address));
}

function Rename({ device, onClose, onDone }: { device: Device; onClose: () => void; onDone: (name: string) => void }) {
  const [name, setName] = useState(device.name ?? "");
  const { busy, error, run } = useAction();
  const save = async () => {
    if (await run("rename", () => request("device_rename", { device: device.mac || device.address, name: name.trim() }))) onDone(name.trim());
  };
  return <Modal title="Rename device" onClose={onClose}>
    <form className="mg-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <p className="mg-hint">{[device.address, device.mac, device.manufacturer].filter(Boolean).join(" · ")}</p>
      <label className="mg-field"><span>Device name</span>
        <input className="mg-input" data-focus maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
        <small>Leave blank to restore the detected name.</small>
      </label>
      <Failure error={error} />
      <div className="mg-actions">
        <button type="button" className="mg-button" onClick={onClose}>Cancel</button>
        <button type="submit" className="mg-button mg-primary" disabled={busy !== null}>{busy ? "Saving..." : "Save"}</button>
      </div>
    </form>
  </Modal>;
}

export default function Devices() {
  const [scanning, setScanning] = useState(false);
  const polled = usePolled<DeviceList>("devices", {}, scanning ? 700 : 5000);
  const [data, setAnswer] = useAnswer(polled);
  const [search, setSearch] = useState("");
  const [show, setShow] = useState<"all" | "online" | "offline">("all");
  const [sort, setSort] = useState<DeviceSort>({ by: "address", down: false });
  const [renaming, setRenaming] = useState<Device | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [name, setName] = useState(() => localStorage.getItem(INTERFACE) ?? "");
  const [minutes, setMinutes] = useState<string | null>(null);
  const [askInterface, setAskInterface] = useState(name !== "");
  const { busy, error, setError, run } = useAction();

  useEffect(() => setScanning(data?.scanning ?? false), [data?.scanning]);
  const scanError = data && !data.scanning ? data.error : null;
  useEffect(() => {
    if (!message) return;
    const timer = setTimeout(() => setMessage(null), 6000);
    return () => clearTimeout(timer);
  }, [message]);

  if (!data) return <div className="mg">{polled.error ? <Failure error={polled.error} /> : <p className="mg-none" role="status">Loading devices...</p>}</div>;

  const scan = async () => {
    const wanted = name.trim();
    const started = await run("scan", async () => setAnswer(await request<DeviceList>("device_scan", { interface: wanted || null })));
    if (!started) return setAskInterface(true);
    if (wanted) localStorage.setItem(INTERFACE, wanted);
    else localStorage.removeItem(INTERFACE);
  };
  const watch = (on: boolean, minutes: number | null) => run("watch", async () =>
    setAnswer(await request<DeviceList>("device_watch", { on, every_minutes: minutes })));

  const scanButton = <button type="button" className="dv-primary" disabled={data.scanning || busy !== null} onClick={() => void scan()}>
    <Icon path={AGAIN} />{data.scanning || busy === "scan" ? "Scanning..." : data.network ? "Scan now" : "Scan this network"}</button>;
  const interfaceField = askInterface && <label>Interface
    <input className="dv-interface" placeholder="Automatic" spellCheck={false} value={name} disabled={data.scanning}
      onChange={(e) => setName(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !data.scanning) void scan(); }} />
  </label>;
  const failures = <>
    <Failure error={polled.error} />
    <Failure error={error} onClose={() => setError(null)} />
    <Failure error={scanError} />
    {error && askInterface && busy === null && !data.scanning && <p className="mg-none">
      If this computer has several networks, enter the name of one interface, such as eth0 or wlan0, and scan again. The command <code>ip -brief address</code> lists them.</p>}
  </>;

  if (!data.network && data.devices.length === 0) return <div className="mg devices-page">
    <div className="mg-scroll mg-first-scan">
      <h2>Find the devices on your network</h2>
      <Notice kind="warning">
        A scan contacts every address of the local network this computer is connected to. A company or school network may not allow this. Scan only a network where you may do so.
      </Notice>
      <p>Nettle lists what answers, with its name, address and manufacturer. The results stay on this computer.</p>
      {failures}
      <div className="mg-row">{interfaceField}{scanButton}</div>
      {data.scanning && <div className="mg-progress" role="status"><progress max={100} value={data.progress} aria-label="Scan progress" />
        <span>Scanning the network, {Math.round(data.progress)}%. This takes about 15 seconds.</span></div>}
    </div>
  </div>;

  const online = data.devices.filter((d) => d.online).length;
  const wanted = search.trim().toLowerCase();
  const rows = sorted(data.devices.filter((d) => (show === "all" || d.online === (show === "online"))
    && `${d.name ?? ""} ${d.address} ${d.mac ?? ""} ${d.manufacturer ?? ""} ${d.router ? "router" : ""}`.toLowerCase().includes(wanted)), sort);
  const every = data.every_minutes;
  const count = data.devices.length;
  const saveMinutes = () => {
    const wantedMinutes = Number(minutes ?? every);
    setMinutes(null);
    if (!Number.isInteger(wantedMinutes) || wantedMinutes < 5 || wantedMinutes > 1440) setError("Choose 5 to 1440 minutes.");
    else if (wantedMinutes !== every) void watch(true, wantedMinutes);
  };

  return <div className="mg devices-page">
    <div className="dv-tools">
      {data.network && !askInterface && <button type="button" title={`${data.network.range}. Choose another network`} onClick={() => setAskInterface(true)}>{data.network.interface}</button>}
      {interfaceField}
      <label className="dv-search"><Icon path={LENS} /><input type="search" aria-label="Search devices" placeholder="Search devices, IP or MAC" value={search} onChange={(e) => setSearch(e.target.value)} /></label>
      <label className="dv-switch"><input type="checkbox" role="switch" checked={data.auto_scan} disabled={busy !== null || !data.network} onChange={(e) => void watch(e.target.checked, null)} />Auto-scan</label>
      {data.auto_scan && <label>Every <input type="number" aria-label="Scan interval in minutes" min={5} max={1440} value={minutes ?? every} disabled={busy !== null}
        onChange={(e) => setMinutes(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") e.currentTarget.blur(); }} onBlur={saveMinutes} /> min</label>}
      {scanButton}
    </div>
    <div className="dv-summary">
      <strong>{rows.length < count ? `${rows.length} of ` : ""}{count} {count === 1 ? "device" : "devices"}</strong>
      <span>{online} seen in last scan</span>
      <div className="mg-chips"><Segments value={show} onChange={setShow} label="Show"
        options={[{ value: "all", label: "All" }, { value: "online", label: "Seen" }, { value: "offline", label: "Previous" }]} /></div>
      <span className="dv-last" role="status">{data.scanning ? `Scanning, ${Math.round(data.progress)}%` : data.last_scan ? `Last scan · ${formatDateTime(data.last_scan)}` : "No completed scan"}</span>
      {data.scanning && <progress max={100} value={data.progress} aria-label="Scan progress" />}
    </div>
    <div className="mg-toast" role="status">{message && <Notice kind="info">{message}</Notice>}</div>
    {failures}
    <div className="dv-scroll">
      <table>
        <thead><tr>
          <SortHeader by="name" sort={sort} onSort={setSort}>Device</SortHeader>
          <SortHeader by="address" sort={sort} onSort={setSort}>IP address</SortHeader>
          <SortHeader by="mac" sort={sort} onSort={setSort}>MAC address</SortHeader>
          <SortHeader by="maker" sort={sort} onSort={setSort}>Manufacturer</SortHeader>
          <SortHeader by="online" sort={sort} onSort={setSort}>Status</SortHeader>
          <th aria-label="Actions" />
        </tr></thead>
        <tbody>{rows.map((d) => <tr key={d.mac || d.address}>
          <td><div className="dv-name"><i><Icon path={d.router ? ROUTER : DEVICE} /></i>
            <div><strong title={nameOf(d)}>{d.name ?? d.address}</strong>{d.router && <small>Router</small>}</div></div></td>
          <td className="mg-select">{d.address}</td>
          <td className="mg-select">{d.mac ?? <span className="mg-quiet">Unknown</span>}</td>
          <td>{d.manufacturer ?? <span className="mg-quiet">Unknown</span>}</td>
          <td title={`First seen ${formatDateTime(d.first_seen)}\nLast seen ${formatDateTime(d.last_seen)}`}>
            <span className={d.online ? "dv-seen" : "dv-old"}>{d.online ? "Seen" : "Previous"}</span>{!d.online && <small>{formatDate(d.last_seen)}</small>}</td>
          <td>{d.mac && <button type="button" title="Rename device" aria-label={`Rename ${nameOf(d)}`} onClick={() => setRenaming(d)}><Icon path={PENCIL} /></button>}</td>
        </tr>)}</tbody>
      </table>
      {rows.length === 0 && <p className="dv-message">{count ? "No matching devices." : data.scanning ? "Looking for devices..." : "No devices found. Try Scan now."}</p>}
    </div>
    <footer><span>{data.auto_scan ? `Every ${every} min · Alerts follow Settings` : "Manual scans only"}</span>{data.network && <span>{data.network.interface} · {data.network.range}</span>}</footer>
    {renaming && <Rename device={renaming} onClose={() => setRenaming(null)} onDone={(given) => {
      setRenaming(null);
      setMessage(given ? `Renamed the device to ${given}.` : "Restored the detected name.");
      polled.refresh();
    }} />}
  </div>;
}
