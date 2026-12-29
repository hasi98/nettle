// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useMemo, useState, type ReactNode } from "react";
import { remote, remoteProtection, remoteRules } from "../../remoteApi";
import type { RemoteConnection, RemoteDevice, RemoteHello, RemoteLive, RemoteLockStatus, RemoteStatusInfo, RemoteUsage } from "../../remoteTypes";
import { formatBytes, formatRate } from "../../utils/format";
import { AppsPanel, BlockDialog, LimitDialog, loadApps, type AppsData } from "./AppsPanel";
import { Legend, LiveChart } from "./Charts";
import { ConnectionsPanel } from "./ConnectionsPanel";
import { nameOf, osOf } from "./DeviceList";
import { HistoryPanel, type HistoryRange } from "./HistoryPanel";
import { appMarks, pathKey, stillBlocked, type RuleRow } from "../rules/logic";
import { RulesView } from "../rules/RulesView";
import { useRules } from "../rules/useRules";
import { BlockSiteDialog } from "../protection/BlockSiteDialog";
import { askMarks, type PartId } from "../protection/logic";
import { ProtectionView } from "../protection/ProtectionView";
import { useProtection } from "../protection/useProtection";
import { asksForLock, changeRefusal, plain, problemHelp, toRemoteError, viewOnlyReason, type AppRow, type TrailPoint } from "./logic";
import { Problem } from "./Problem";
import { RemoteLock } from "./RemoteLock";
import { AppMark, Choice, Confirm, Icon, Menu, OsMark, StateDot, stateText, type MenuItem } from "./ui";
import { useTable } from "./useRemote";

export interface DeviceActions {
  onConnect: () => void;
  onDisconnect: () => void;
  onRename: () => void;
  onEdit: () => void;
  onRemove: () => void;
}

export function DevicePane({ device, live, trail, paused, ...actions }: {
  device: RemoteDevice; live: RemoteLive | undefined; trail: TrailPoint[]; paused: boolean;
} & DeviceActions) {
  const { status } = device;
  const hello = status.state === "connected" ? status.hello : null;
  const { onConnect, onDisconnect, onRename, onEdit, onRemove } = actions;
  const items: MenuItem[] = [
    { label: "Rename", run: onRename },
    ...(device.kind === "server" ? [{ label: "Edit", run: onEdit }] : []),
    status.state === "connected" || status.state === "connecting"
      ? { label: "Disconnect", run: onDisconnect } : { label: "Connect", run: onConnect },
    { label: "Remove", danger: true, run: onRemove },
  ];
  return (
    <section className="rm-main" aria-label={nameOf(device)}>
      <header className="rm-head">
        <OsMark os={osOf(device)} />
        <div className="rm-names"><h2 title={nameOf(device)}>{nameOf(device)}</h2><small title={plain(device.address)}>{plain(device.address)}</small></div>
        <StateDot status={status} />
        <span className="sr-only" role="status">
          {nameOf(device)}: {stateText(status)} {status.state === "error" && problemHelp(status.error.code, device).title}
        </span>
        {hello && <>
          <span className="rm-muted">Nettle {plain(hello.version)}</span>
          <span className="rm-badge" data-on={hello.can_control || undefined}
            title={hello.can_control ? "You can block and limit apps on this computer." : viewOnlyReason(device)}>
            {hello.can_control ? "Can change" : "View only"}
          </span>
        </>}
        <Menu label="More actions" items={items} />
      </header>
      {hello ? <Connected device={device} hello={hello} live={live} trail={trail} paused={paused} />
        : status.state === "error" ? <Problem key={status.error.code} device={device} error={status.error} onRetry={onConnect} onCancel={onDisconnect} onEdit={onEdit} onRemove={onRemove} />
          : status.state === "connecting"
            ? <Waiting text={`Connecting to ${nameOf(device)}…`} busy><button type="button" className="rm-btn" onClick={onDisconnect}>Cancel</button></Waiting>
            : <Waiting text="Not connected"><button type="button" className="rm-btn rm-primary" onClick={onConnect}>Connect</button></Waiting>}
    </section>
  );
}

export function Waiting({ text, busy = false, children }: { text: string; busy?: boolean; children?: ReactNode }) {
  return <div className="rm-waiting">{busy && <i className="rm-spinner" aria-hidden="true" />}<strong>{text}</strong>{children}</div>;
}

type Tab = "apps" | "connections" | "history" | "limits" | "protection";
const NO_RULES: RuleRow[] = [];
type Open = { kind: "block" | "limit"; app: AppRow } | { kind: "panic" | "lock" } | { kind: "site"; host: string } | null;
const CONNECTIONS = 200;

function Connected({ device, hello, live, trail, paused }: {
  device: RemoteDevice; hello: RemoteHello; live: RemoteLive | undefined; trail: TrailPoint[]; paused: boolean;
}) {
  const { id } = device;
  const [tab, setTab] = useState<Tab>("apps");
  const [range, setRange] = useState<HistoryRange>(7);
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<Open>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ text: string; bad?: boolean } | null>(null);
  const [changes, setChanges] = useState(0);
  const [totals, setTotals] = useState<RemoteStatusInfo | null>(null);
  const [apps, setApps] = useState<AppsData | null>(null);
  const [lock, setLock] = useState<RemoteLockStatus | null>(null);
  const [connections, setConnections] = useState<RemoteConnection[] | null>(null);
  const [usage, setUsage] = useState<{ range: HistoryRange; data: RemoteUsage } | null>(null);
  const [loadError, setLoadError] = useState("");
  const failed = (e: { message: string }) => setLoadError(plain(e.message));
  /** Tabs on which something can be changed. */
  const changing = tab === "apps" || tab === "limits" || tab === "protection";
  const show = <T,>(set: (value: T) => void) => (value: T) => { set(value); setLoadError(""); };

  useTable({ name: `${id} status`, on: !paused, again: changes, load: () => remote.status(id), done: setTotals, failed });
  // A server sends no icons.
  const iconsFrom = device.kind === "pc" ? id : null;
  // An older Nettle has no lock and answers with an error. A portable one says that the lock is not available.
  const mayLock = asksForLock(device, hello);
  const canLock = mayLock && lock?.available === true;
  useTable({ name: `${id} lock`, on: !paused && mayLock, again: changes, load: () => remote.lockStatus(id), done: setLock, failed: () => setLock(null) });
  useTable({ name: `${id} apps`, on: !paused && changing, again: changes, load: () => loadApps(id), done: show(setApps), failed });
  useTable({
    name: `${id} connections`, on: !paused && tab === "connections", again: 0,
    load: () => remote.connections(id, CONNECTIONS), done: show(setConnections), failed,
  });
  useTable({
    name: `${id} usage`, on: !paused && tab === "history", again: range,
    load: () => remote.usage(id, range).then(data => ({ range, data })), done: show(setUsage), failed,
  });

  const pickable = useMemo(() => (apps?.apps ?? []).filter(a => !changeRefusal(a.exe_path, hello.os))
    .map(a => ({ path: a.exe_path, name: plain(a.name) || plain(a.exe_path) })), [apps, hello.os]);
  const api = remoteRules(id, hello.os, pickable);
  const autoRules = useRules(id, api, !paused && (tab === "apps" || tab === "limits"), changes);
  const auto = autoRules.data?.rules ?? NO_RULES;
  const marks = useMemo(() => appMarks(auto, hello.os), [auto, hello.os]);
  const protectionApi = remoteProtection(id);
  const protection = useProtection(id, protectionApi, { ask: !paused && tab === "apps", all: !paused && tab === "protection" }, changes);
  const asking = useMemo(() => askMarks(protection.ask.data, hello.os), [protection.ask.data, hello.os]);
  const known = useMemo(() => (apps?.apps ?? []).filter(a => /[\\/]/.test(a.exe_path)).map(a => ({ path: a.exe_path, name: plain(a.name) || plain(a.exe_path) })), [apps]);
  const [shownPart, setShownPart] = useState<{ part: PartId | null }>({ part: null });
  const [shownRule, setShownRule] = useState<{ id: number; turn: number } | null>(null);

  useEffect(() => {
    if (!notice || notice.bad) return;
    const timer = setTimeout(() => setNotice(null), 6000);
    return () => clearTimeout(timer);
  }, [notice]);

  const changed = (text: string) => { setOpen(null); setNotice({ text }); setChanges(n => n + 1); };
  const unblock = async (app: AppRow) => {
    setBusy(true);
    try {
      await remote.unblock(id, app.path);
      changed(stillBlocked(app.name, marks.get(pathKey(app.path, hello.os)), auto) ?? `${app.name} can use the network again.`);
    } catch (e) {
      setNotice({ text: plain(toRemoteError(e).message), bad: true });
    } finally {
      setBusy(false);
    }
  };

  const computer = nameOf(device);
  const canChange = hello.can_control;
  const blocked = totals?.blocked_apps ?? 0;
  const limited = totals?.limited_apps ?? 0;
  const reading = (label: string, value: string, kind?: string) => <div data-kind={kind}><small>{label}</small><strong>{value}</strong></div>;

  return <>
    <div className="rm-band">
      <div className="rm-readings">
        {reading("Download", live ? formatRate(live.total_down_bps) : "—", "down")}
        {reading("Upload", live ? formatRate(live.total_up_bps) : "—", "up")}
        {reading("Today", totals ? formatBytes(totals.today_bytes_down + totals.today_bytes_up) : "—")}
        {reading("Apps", totals ? `${blocked} blocked, ${limited} limited` : "—", "rules")}
      </div>
      <div className="rm-live"><Legend lines /><LiveChart trail={trail} /></div>
    </div>
    <div className="rm-tools">
      <Choice<Tab> tabs label="What to show" value={tab} onChange={next => { setTab(next); setSearch(""); setLoadError(""); setShownRule(null); setShownPart({ part: null }); }} options={[
        { id: "apps", label: "Apps" }, { id: "connections", label: "Connections" }, { id: "history", label: "History" },
        { id: "limits", label: "Limits & schedules" }, { id: "protection", label: "Protection" },
      ]} />
      {tab === "history"
        ? <Choice<HistoryRange> label="Period" value={range} onChange={setRange} options={([7, 30, 90] as const).map(days => ({ id: days, label: `${days} days` }))} />
        : tab !== "limits" && tab !== "protection" && <label className="rm-search"><Icon path="M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6" size={13} />
          <input type="search" aria-label={`Search ${tab}`} placeholder={tab === "apps" ? "Search apps…" : "Search connections…"} autoComplete="off" spellCheck={false}
            value={search} onChange={e => setSearch(e.target.value)} /></label>}
    </div>
    {!canChange && changing && <p className="rm-strip"><b>View only.</b> {viewOnlyReason(device)}</p>}
    {changing && lock?.locked && !lock.mine && <p className="rm-strip"><b>Locked.</b> {lock.owner ? `Only ${plain(lock.owner.name)} can change this computer.` : "Changes have to be allowed on that computer."}</p>}
    {tab === "apps" && apps?.limitsError && <p className="rm-strip" data-bad>Speed limits do not work on this computer now: {plain(apps.limitsError)}</p>}
    {loadError && <p className="rm-strip" data-bad role="status">Could not refresh. {loadError}</p>}
    <div role="status">
      {notice && <p className="rm-strip" data-bad={notice.bad || undefined} data-good={!notice.bad || undefined}>{notice.text}
        <button type="button" aria-label="Close message" onClick={() => setNotice(null)}>✕</button></p>}
    </div>
    <div role="tabpanel" aria-label={tab} className="rm-panel">
      {tab === "apps" && <AppsPanel iconsFrom={iconsFrom} data={apps} live={live} os={hello.os} canChange={canChange} search={search} busy={busy} marks={marks} asking={asking} onAsk={() => { setShownPart({ part: "ask" }); setTab("protection"); setSearch(""); }}
        onRule={rule => { setShownRule(old => ({ id: rule, turn: (old?.turn ?? 0) + 1 })); setTab("limits"); setSearch(""); }}
        onBlock={app => setOpen({ kind: "block", app })} onLimit={app => setOpen({ kind: "limit", app })} onUnblock={app => void unblock(app)} />}
      {tab === "connections" && <ConnectionsPanel rows={connections} search={search} onBlockSite={canChange ? host => setOpen({ kind: "site", host }) : null} />}
      {tab === "history" && <HistoryPanel usage={usage?.range === range ? usage.data : null} range={range} iconsFrom={iconsFrom} />}
      {tab === "protection" && (
        <div className="rm-scroll">
          <ProtectionView protection={protection} show={shownPart} place={{
            api: protectionApi, computer, os: hello.os, canChange, apps: known, icon: (name, path) => <AppMark name={name} path={path} from={iconsFrom} />,
          }} />
        </div>
      )}
      {tab === "limits" && (
        <div className="rm-scroll">
          <RulesView rules={autoRules} show={shownRule} place={{
            api, computer, os: hello.os, canChange, apps: pickable, icon: (name, path) => <AppMark name={name} path={path} from={iconsFrom} />,
          }} />
        </div>
      )}
    </div>
    {tab === "apps" && canChange && (blocked + limited > 0 || canLock) && (
      <footer className="rm-foot">
        {canLock && <button type="button" className="rm-btn rm-first" onClick={() => setOpen({ kind: "lock" })}>{lock.locked && lock.mine ? "Lock is on…" : "Lock changes…"}</button>}
        {blocked + limited > 0 && <button type="button" className="rm-btn rm-red" onClick={() => setOpen({ kind: "panic" })}>Remove all blocks and limits</button>}
      </footer>
    )}
    {open?.kind === "lock" && <RemoteLock id={id} computer={computer} os={hello.os} onClose={() => { setOpen(null); setChanges(n => n + 1); }} onDone={changed} />}
    {open?.kind === "site" && <BlockSiteDialog host={open.host} place={{ api: protectionApi, computer, os: hello.os }} onClose={() => setOpen(null)} />}
    {open?.kind === "block" && <BlockDialog id={id} computer={computer} app={open.app} onClose={() => setOpen(null)} onDone={changed} />}
    {open?.kind === "limit" && <LimitDialog id={id} computer={computer} app={open.app} onClose={() => setOpen(null)} onDone={changed} />}
    {open?.kind === "panic" && (
      <Confirm title={`Remove all blocks and limits on ${computer}?`} action="Remove all" onClose={() => setOpen(null)}
        onConfirm={() => remote.panic(id)} onDone={() => changed(`All blocks and limits on ${computer} are removed.`)}>
        Every app on that computer can use the network again, at full speed.{autoRules.data && " The whole computer limit and all automatic rules there are turned off too. Automatic rules stay in the list."}
        {protection.ask.data && " Everything in Protection is turned off, and its settings are kept."}
      </Confirm>
    )}
  </>;
}
