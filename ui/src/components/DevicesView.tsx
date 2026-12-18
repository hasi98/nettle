// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useRef, useState } from "react";

interface Network { id: string; name: string; local_mac?: string; subnets: { address: string; prefix: number }[] }
interface Observation { ip: string; mac: string | null; name: string | null; online: boolean }
interface Device { key: string; mac: string | null; alias: string | null; name: string | null; manufacturer: string | null; addresses: string[]; first_seen: number; last_seen: number }
interface Snapshot {
  preview_mode?: boolean;
  preview_alerts?: Array<{ id: number; title: string; body: string }>;
  manufacturers?: Record<string, string>;
  networks: Network[]; selected: string | null;
  preferences: { auto_scan: boolean; interval_minutes: number; last_scan: number | null; baseline: boolean };
  scan: { phase: string; completed: number; total: number; error: string | null };
  records: Device[]; observations: Observation[];
}
function request<T>(action: string, body: object = {}): Promise<T> {
  return invoke<T>("device_request", { action, body });
}
function date(seconds: number | null) {
  return seconds ? new Date(seconds * 1000).toLocaleString() : "Never";
}
function rowsFor(s: Snapshot): Device[] {
  const rows = new Map(s.records.map(r => [r.key, { ...r, addresses: [...r.addresses] }]));
  for (const o of s.observations) {
    const key = o.mac ? `mac:${o.mac}` : `ip:${o.ip}`;
    const existing = rows.get(key);
    if (existing) {
      if (!existing.addresses.includes(o.ip)) existing.addresses.unshift(o.ip);
      if (o.name) existing.name = o.name;
    } else {
      rows.set(key, { key, mac: o.mac, alias: null, name: o.name, manufacturer: null,
        addresses: [o.ip], first_seen: 0, last_seen: 0 });
    }
  }
  for (const row of rows.values()) {
    if (!row.manufacturer && row.mac) row.manufacturer = s.manufacturers?.[row.mac] ?? null;
  }
  return [...rows.values()].sort((a,b) => (a.alias || a.name || a.addresses[0] || "").localeCompare(b.alias || b.name || b.addresses[0] || "", undefined, { numeric: true }));
}
function manufacturerLabel(device: Device) {
  if (device.manufacturer) return device.manufacturer;
  const first = Number.parseInt(device.mac?.slice(0, 2) ?? "", 16);
  return Number.isFinite(first) && (first & 2) !== 0 ? "Private address" : "Unknown";
}
export function DevicesView({ paused }: { paused: boolean }) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [alias, setAlias] = useState("");
  const [search, setSearch] = useState("");
  const [minutes, setMinutes] = useState("10");
  const generation = useRef(0);
  const refreshing = useRef(false);
  const refreshQueued = useRef(false);
  const initialSelection = useRef(false);
  const refresh = useCallback(async () => {
    if (refreshing.current) { refreshQueued.current = true; return; }
    refreshing.current = true;
    const gen = generation.current;
    try {
      let s = await request<Snapshot>("snapshot");
      if (!s.selected && s.networks.length === 1 && !initialSelection.current) {
        initialSelection.current = true;
        await request("select", { network: s.networks[0].id });
        s = await request<Snapshot>("snapshot");
      }
      if (s.selected || s.networks.length > 1) initialSelection.current = true;
      if (gen === generation.current) { setSnapshot(s); setError(null); }
    } catch (e) {
      if (gen === generation.current) setError(String(e));
    } finally {
      refreshing.current = false;
      if (refreshQueued.current) {
        refreshQueued.current = false;
        window.setTimeout(() => void refresh(), 0);
      }
    }
  }, []);
  useEffect(() => {
    generation.current++;
    if (paused) return;
    void refresh();
    const timer = window.setInterval(() => void refresh(), snapshot?.scan.phase === "scanning" ? 800 : 8000);
    return () => { generation.current++; window.clearInterval(timer); };
  }, [paused, refresh, snapshot?.scan.phase]);
  useEffect(() => { setMinutes(String(snapshot?.preferences.interval_minutes ?? 10)); }, [snapshot?.selected, snapshot?.preferences.interval_minutes]);
  async function act(action: string, body: object) {
    setBusy(true); setError(null); generation.current++;
    try { await request(action, body); setEditing(null); if (action === "select") setSearch(""); await refresh(); }
    catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }
  if (!snapshot) return <div className="devices-page"><div className="dv-message" role="status">{error || "Scanning…"}</div></div>;
  const s = snapshot;
  const selected = s.selected;
  const network = s.networks.find(n => n.id === selected);
  const scanning = s.scan.phase === "scanning";
  const { auto_scan: auto, interval_minutes: interval, last_scan: last } = s.preferences;
  const seen = new Set(s.observations.filter(o => o.online).map(o => "mac:" + o.mac));
  const rows = rowsFor(s);
  const filtered = rows.filter(r => [r.name,r.alias,r.mac,manufacturerLabel(r),...r.addresses].join(" ").toLowerCase().includes(search.trim().toLowerCase()));
  const current = rows.find(r => r.key === editing);
  const prefs = (enabled: boolean, n: number) => void act("preferences", {network:selected, auto_scan:enabled, interval_minutes:n});
  const icon = (path: string) => <svg aria-hidden="true" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d={path}/></svg>;
  return <div className="devices-page">
    <div className="dv-tools">
      <select aria-label="Network" disabled={busy || !s.networks.length} value={selected ?? ""} onChange={e => void act("select",{network:e.target.value})}>
        {!selected && <option value="">Select network</option>}
        {s.networks.map(n => <option key={n.id} value={n.id}>{n.name}</option>)}
      </select>
      <label className="dv-search">{icon("M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6")}<input type="search" aria-label="Search devices" placeholder="Search devices, IP or MAC" value={search} onChange={e=>setSearch(e.target.value)}/></label>
      <label className="dv-switch"><input type="checkbox" role="switch" checked={auto} disabled={busy || !selected} onChange={e=>prefs(e.target.checked,interval)}/>Auto-scan</label>
      {auto && <label>Every <input type="number" aria-label="Scan interval in minutes" min={5} max={1440} value={minutes} disabled={busy} onChange={e=>setMinutes(e.target.value)} onKeyDown={e=>{if(e.key==="Enter") e.currentTarget.blur();}} onBlur={()=>{
        const n=Number(minutes);
        if (!Number.isInteger(n)||n<5||n>1440) {setMinutes(String(interval)); setError("Choose 5–1440 minutes.");}
        else if(n!==interval) prefs(true,n);
      }}/> min</label>}
      <button className="dv-primary" disabled={!selected||busy||scanning} onClick={()=>void act("scan",{})}>{icon("M20 10a8 8 0 1 0-2 7M20 4v6h-6")}{scanning?"Scanning…":"Scan now"}</button>
    </div>
    {selected && <div className="dv-summary" role="status">
      <strong>{search ? filtered.length+" of " : ""}{rows.length} {rows.length===1?"device":"devices"}</strong>
      <span>{seen.size} seen {scanning?"so far":"in last scan"}</span>
      <span style={{marginLeft:"auto"}}>{scanning ? (s.scan.total ? s.scan.completed+" / "+s.scan.total+" addresses" : "Reading neighbors…") : last ? "Last scan · "+date(last) : "No completed scan"}</span>
      {scanning && <progress max={s.scan.total||1} value={s.scan.total?s.scan.completed:undefined}/>}
    </div>}
    {(error || s.scan.error) && <div role="alert" className="dv-message">{error || s.scan.error}</div>}
    {!!s.preview_alerts?.length && <div className="dv-message">{s.preview_alerts[0].body}</div>}
    <div className="dv-scroll">
      {selected && <table><thead><tr><th>Device</th><th>IP address</th><th>MAC address</th><th title="Registered MAC prefix holder">Manufacturer</th><th>Status</th><th aria-label="Actions"/></tr></thead>
      <tbody>{filtered.map(r=>{
        const local=!!r.mac && r.mac===network?.local_mac;
        const ips=[...r.addresses].sort((a,b)=>Number(a.includes(":"))-Number(b.includes(":")) || a.localeCompare(b,undefined,{numeric:true}));
        const name=r.alias || (r.name?.toLowerCase()!=="none.local" && r.name) || ips[0];
        return <tr key={r.key}>
          <td><div className="dv-name"><i>{icon(local?"M3 4h18v13H3zM12 17v4M8 21h8":"M9 3h6v6H9zM3 15h6v6H3zM15 15h6v6h-6zM12 9v3M6 15v-3h12v3")}</i><div><strong title={name}>{name}</strong>{local && <small>This computer</small>}</div></div></td>
          <td>{ips[0]}{ips.length>1 && <details><summary>+{ips.length-1} more</summary>{ips.slice(1).map(ip=><div key={ip}>{ip}</div>)}</details>}</td>
          <td>{r.mac}</td><td>{manufacturerLabel(r)}</td>
          <td title={r.last_seen ? "Last seen "+date(r.last_seen):undefined}><span className={seen.has(r.key)?"dv-seen":"dv-old"}>{seen.has(r.key)?"Seen":r.last_seen?"Previous":"Cached"}</span>{!seen.has(r.key)&&!!r.last_seen&&<small>{new Date(r.last_seen*1000).toLocaleDateString()}</small>}</td>
          <td>{r.mac && !!r.last_seen && <button title="Rename device" aria-label={"Rename "+name} onClick={()=>{setAlias(r.alias||"");setEditing(r.key);}}>{icon("M4 16L17 3l4 4L8 20l-5 1zM14 6l4 4")}</button>}</td>
        </tr>;
      })}</tbody></table>}
      {!filtered.length && <div className="dv-message">{!selected ? s.networks.length?"Select a network to begin.":"No supported LAN connected." : search?"No matching devices.":scanning?"Looking for devices…":"No devices found. Try Scan now."}</div>}
    </div>
    <footer>{auto ? "Every "+interval+" min · "+(s.preview_mode?"Latest alert appears here":"Alerts follow Settings") : "Manual scans only"}{s.preview_mode && <span>Test build · Separate history · Scans while open</span>}</footer>
    {current && <dialog ref={el=>{if(el&&!el.open)el.showModal();}} onCancel={()=>setEditing(null)}>
      <form onSubmit={e=>{e.preventDefault();void act("rename",{network:selected,key:current.key,alias});}}>
        <strong>Rename device</strong><small>{current.mac} · {manufacturerLabel(current)}</small>
        <input autoFocus aria-label="Device name" maxLength={80} placeholder="Device name" value={alias} onChange={e=>setAlias(e.target.value)}/>
        <small>Leave blank to restore the detected name.</small>
        {error && <span role="alert">{error}</span>}
        <div><button type="button" onClick={()=>setEditing(null)}>Cancel</button><button className="dv-primary" disabled={busy}>Save</button></div>
      </form>
    </dialog>}
  </div>;
}
