// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react";
import { request, usePolled } from "../api";
import { formatAgo, formatDateTime } from "../format";
import { compareAddresses } from "../manage/logic";
import { Failure, SortHeader, Switch, useAction, useAnswer, type Sort } from "../manage/parts";
import type { Device, Devices as DeviceList } from "../types";
import { Empty, Icon, Modal, Notice, Search, Segments } from "../ui";

type DeviceSort = Sort<"online" | "name" | "address" | "mac" | "maker" | "first" | "last">;
const INTERFACE = "nettle.devices.interface";
const INTERVALS = [5, 10, 15, 30, 60, 180, 360, 720, 1440];
const ROUTER = "M4 14h16v6H4zM8 17v.01M12 17h5M12 14v-4M8.5 7.5a5 5 0 0 1 7 0M6 5a8.5 8.5 0 0 1 12 0";
const PENCIL = "M4 16L17 3l4 4L8 20l-5 1zM14 6l4 4";
const COMPUTER = "M4 5h16v11H4zM9 20h6M12 16v4";

const nameOf = (device: Device) => device.name ?? device.manufacturer ?? device.address;
const interval = (minutes: number) => minutes < 60 ? `${minutes} minutes` : minutes === 60 ? "1 hour" : `${+(minutes / 60).toFixed(1)} hours`;

function sorted(devices: Device[], { by, down }: DeviceSort): Device[] {
  const text = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true, sensitivity: "base" });
  const compare: Record<DeviceSort["by"], (a: Device, b: Device) => number> = {
    online: (a, b) => Number(b.online) - Number(a.online),
    name: (a, b) => text(nameOf(a), nameOf(b)),
    address: (a, b) => compareAddresses(a.address, b.address),
    mac: (a, b) => text(a.mac ?? "\uffff", b.mac ?? "\uffff"),
    maker: (a, b) => text(a.manufacturer ?? "\uffff", b.manufacturer ?? "\uffff"),
    first: (a, b) => a.first_seen - b.first_seen,
    last: (a, b) => a.last_seen - b.last_seen,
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
      <label className="mg-field"><span>Name</span>
        <input className="mg-input" data-focus maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
        <small>Leave it empty to remove the name you gave.</small>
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

  const scanButton = <button type="button" className="mg-button mg-primary" disabled={data.scanning || busy !== null} onClick={() => void scan()}>
    {data.scanning || busy === "scan" ? "Scanning..." : data.network ? "Scan now" : "Scan this network"}</button>;
  const interfaceField = askInterface && <label className="mg-inline">Interface
    <input className="mg-input mg-interface" placeholder="Automatic" spellCheck={false} value={name} disabled={data.scanning}
      onChange={(e) => setName(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !data.scanning) void scan(); }} />
  </label>;
  const progress = data.scanning && <div className="mg-progress" role="status">
    <progress max={100} value={data.progress} aria-label="Scan progress" />
    <span>Scanning the network, {Math.round(data.progress)}%. This takes about 15 seconds.</span>
  </div>;
  const failures = <>
    <Failure error={polled.error} />
    <Failure error={error} onClose={() => setError(null)} />
    <Failure error={scanError} />
    {error && askInterface && busy === null && !data.scanning && <p className="mg-none">
      If this computer has several networks, enter the name of one interface, such as eth0 or wlan0, and scan again. The command <code>ip -brief address</code> lists them.</p>}
  </>;

  if (!data.network && data.devices.length === 0) return <div className="mg">
    <div className="mg-scroll mg-first-scan">
      <h1>Find the devices on your network</h1>
      <Notice kind="warning">
        A scan contacts every address of the local network this computer is connected to. A company or school network may not allow this. Scan only a network where you may do so.
      </Notice>
      <p>Nettle lists what answers, with its name, address and maker. The results stay on this computer.</p>
      {failures}
      <div className="mg-row">{interfaceField}{scanButton}</div>
      {progress}
    </div>
  </div>;

  const online = data.devices.filter((d) => d.online).length;
  const wanted = search.trim().toLowerCase();
  const rows = sorted(data.devices.filter((d) => (show === "all" || d.online === (show === "online"))
    && `${d.name ?? ""} ${d.address} ${d.mac ?? ""} ${d.manufacturer ?? ""} ${d.router ? "router" : ""}`.toLowerCase().includes(wanted)), sort);
  const every = data.every_minutes;

  return <div className="mg">
    <div className="mg-tools">
      <Segments value={show} onChange={setShow} label="Show"
        options={[{ value: "all", label: `All ${data.devices.length}` }, { value: "online", label: `Online ${online}` }, { value: "offline", label: `Offline ${data.devices.length - online}` }]} />
      <Search value={search} onChange={setSearch} label="Search devices" />
      <div className="mg-right">{interfaceField}{scanButton}</div>
    </div>
    <div className="mg-tools mg-filters">
      {data.network && <span className="mg-quiet">
        Interface <strong>{data.network.interface}</strong>, {data.network.range}
        {!askInterface && <button type="button" className="mg-link" onClick={() => setAskInterface(true)}>Change</button>}
      </span>}
      <span className="mg-quiet" title={data.last_scan ? formatDateTime(data.last_scan) : undefined}>
        {data.last_scan ? `Last scan ${formatAgo(data.last_scan)}` : "Not scanned yet"}</span>
      <div className="mg-right">
        <Switch on={data.auto_scan} disabled={busy !== null || !data.network} onChange={(on) => void watch(on, null)}>Watch this network</Switch>
        <label className="mg-inline">every
          <select className="mg-input" aria-label="Time between scans" value={every} disabled={!data.auto_scan || busy !== null} onChange={(e) => void watch(true, Number(e.target.value))}>
            {[...new Set([...INTERVALS, every])].sort((a, b) => a - b).map((m) => <option key={m} value={m}>{interval(m)}</option>)}
          </select>
        </label>
      </div>
    </div>
    {progress}
    <div className="mg-toast" role="status">{message && <Notice kind="info">{message}</Notice>}</div>
    {failures}
    <div className="mg-scroll">
      {rows.length === 0 ? <Empty title={data.devices.length ? "No devices match" : "No devices found"}>
        {data.devices.length ? <button type="button" className="mg-link" onClick={() => { setSearch(""); setShow("all"); }}>Show all devices</button> : "Scan again, or choose another interface."}</Empty>
        : <table className="mg-table mg-devices">
          <thead><tr>
            <SortHeader by="name" sort={sort} onSort={setSort}>Name</SortHeader>
            <SortHeader by="online" sort={sort} onSort={setSort}>State</SortHeader>
            <SortHeader by="address" sort={sort} onSort={setSort}>Address</SortHeader>
            <SortHeader by="mac" sort={sort} onSort={setSort}>MAC</SortHeader>
            <SortHeader by="maker" sort={sort} onSort={setSort}>Maker</SortHeader>
            <SortHeader by="first" sort={sort} onSort={setSort}>First seen</SortHeader>
            <SortHeader by="last" sort={sort} onSort={setSort}>Last seen</SortHeader>
            <th><span className="mg-hidden">Actions</span></th>
          </tr></thead>
          <tbody>{rows.map((d) => <tr key={d.mac || d.address} className={d.online ? undefined : "mg-offline"}>
            <td><div className="mg-app"><span className="mg-deviceicon"><Icon path={d.router ? ROUTER : COMPUTER} /></span>
              <div><strong title={d.name ?? undefined}>{d.name ?? <span className="mg-quiet">No name</span>}</strong>{d.router && <small>Router</small>}</div></div></td>
            <td><span className={d.online ? "mg-online" : "mg-online mg-off"}>{d.online ? "Online" : "Offline"}</span></td>
            <td className="mg-select" title={d.address}>{d.address}</td>
            <td className="mg-select" title={d.mac ?? undefined}>{d.mac ?? <span className="mg-quiet">Unknown</span>}</td>
            <td title={d.manufacturer ?? undefined}>{d.manufacturer ?? <span className="mg-quiet">Unknown</span>}</td>
            <td title={formatDateTime(d.first_seen)}>{formatAgo(d.first_seen)}</td>
            <td title={formatDateTime(d.last_seen)}>{formatAgo(d.last_seen)}</td>
            <td><div className="mg-rowactions"><button type="button" className="mg-button" title="Rename" aria-label={`Rename ${nameOf(d)}`} disabled={!d.mac} onClick={() => setRenaming(d)}><Icon path={PENCIL} size={13} /></button></div></td>
          </tr>)}</tbody>
        </table>}
    </div>
    {renaming && <Rename device={renaming} onClose={() => setRenaming(null)} onDone={(given) => {
      setRenaming(null);
      setMessage(given ? `Renamed the device to ${given}.` : "Removed the name.");
      polled.refresh();
    }} />}
  </div>;
}
