// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react";
import { request, usePolled } from "../api";
import { useLive } from "../live";
import { BlockDialog } from "../manage/BlockDialog";
import { AppsTable, RulesView, sortApps, type Actions, type AppSort, type Target } from "../manage/FirewallTables";
import { LimitDialog } from "../manage/LimitDialog";
import { allowRequest, mergeApps, type Direction, type FirewallApp } from "../manage/logic";
import { Failure, useAction } from "../manage/parts";
import { openedWith } from "../nav";
import { AppPanel } from "../traffic/AppPanel";
import type { AppRow, Limit, Rule } from "../types";
import { Empty, Modal, Notice, Search, Segments } from "../ui";

const OPEN_APP = "nettle.firewall.app";
const fileName = (path: string) => path.split("/").pop() || path;

type Tab = "apps" | "rules";
type Dialog = { kind: "block"; app: Target; way?: Direction } | { kind: "limit"; app: Target } | { kind: "all" };
type Filter = "all" | "active" | "blocked" | "limited";
const FILTERS: Record<Filter, (app: FirewallApp) => boolean> = {
  all: () => true,
  active: (app) => app.down_bps + app.up_bps > 0,
  blocked: (app) => app.blocked.length > 0,
  limited: (app) => app.limit !== null,
};
const FILTER_NAMES: Record<Filter, string> = { all: "All", active: "Active", blocked: "Blocked", limited: "Limited" };

function RemoveAll({ onClose, onDone }: { onClose: () => void; onDone: (text: string) => void }) {
  const { busy, error, run } = useAction();
  const remove = async () => {
    if (await run("panic", () => request("panic"))) onDone("Removed all blocks and limits.");
  };
  return <Modal title="Clear all rules?" onClose={onClose}>
    <div className="mg-form">
      <p className="mg-hint">This removes every block and speed limit. Every app can use the network again at full speed. This cannot be undone.</p>
      <Failure error={error} />
      <div className="mg-actions">
        <button type="button" className="mg-button" data-focus onClick={onClose}>Cancel</button>
        <button type="button" className="mg-button mg-danger" disabled={busy !== null} onClick={() => void remove()}>{busy ? "Clearing..." : "Clear all rules"}</button>
      </div>
    </div>
  </Modal>;
}

export default function Firewall() {
  const [opened] = useState(() => {
    const { app, action } = openedWith("firewall");
    return { path: app ?? sessionStorage.getItem(OPEN_APP) ?? "", action };
  });
  const [search, setSearch] = useState(opened.path);
  useEffect(() => sessionStorage.removeItem(OPEN_APP), []);
  const [tab, setTab] = useState<Tab>("apps");
  const [filter, setFilter] = useState<Filter>("all");
  const [sort, setSort] = useState<AppSort>({ by: "down", down: true });
  const [dialog, setDialog] = useState<Dialog | null>(
    opened.path && opened.action ? { kind: opened.action, app: { name: fileName(opened.path), exe_path: opened.path } } : null);
  const [details, setDetails] = useState<Target | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const { busy, error, setError, run } = useAction();

  const known = usePolled<{ apps: AppRow[] }>("apps", {}, 5000);
  const live = useLive();
  const rules = usePolled<{ rules: Rule[] }>("rules", {}, 3000);
  const limits = usePolled<{ limits: Limit[]; error: string | null }>("limits", {}, 3000);

  useEffect(() => {
    if (!message) return;
    const timer = setTimeout(() => setMessage(null), 6000);
    return () => clearTimeout(timer);
  }, [message]);

  const refresh = () => { rules.refresh(); limits.refresh(); known.refresh(); };
  const done = (text: string) => { setDialog(null); setMessage(text); refresh(); };
  const change = async (name: string, app: Target, make: () => Promise<unknown>, text: string) => {
    setMessage(null);
    if (await run(`${name} ${app.exe_path}`, make)) setMessage(text);
    refresh();
  };
  const allow = async (app: Target, way: Direction) => {
    // Asked again, because the list on screen can be seconds old and the other direction may have changed.
    const { rules: now } = await request<{ rules: Rule[] }>("rules");
    const { cmd, params } = allowRequest(now, app.exe_path, way, Date.now() / 1000);
    return request(cmd, params);
  };
  const actions: Actions = {
    busy,
    onBlock: (app, way) => setDialog({ kind: "block", app, way }),
    onChange: (app) => setDialog({ kind: "block", app }),
    onLimit: (app) => setDialog({ kind: "limit", app }),
    onAllow: (app, way) => void change("allow", app, () => allow(app, way), `${app.name}: ${way === "in" ? "inbound" : "outbound"} traffic is allowed.`),
    onUnlimit: (app) => void change("unlimit", app, () => request("limit", { app: app.exe_path, down: null, up: null, off: true }), `Removed the limit of ${app.name}.`),
  };

  const loadError = known.error ?? rules.error ?? limits.error;
  const ready = Boolean(known.data && rules.data && limits.data);
  const all = ready ? mergeApps(known.data!.apps, live.error ? null : live.now, rules.data!.rules, limits.data!.limits) : [];
  const wanted = search.trim().toLowerCase();
  const found = all.filter((app) => `${app.name} ${app.exe_path}`.toLowerCase().includes(wanted));
  const shown = sortApps(found.filter(FILTERS[filter]), sort);
  const ruleRows = rules.data?.rules.filter((r) => `${r.app_name} ${r.exe_path}`.toLowerCase().includes(wanted)) ?? [];
  const limitRows = limits.data?.limits.filter((l) => `${l.app} ${l.exe_path}`.toLowerCase().includes(wanted)) ?? [];
  const ruleCount = (rules.data?.rules.length ?? 0) + (limits.data?.limits.length ?? 0);
  const target = dialog && dialog.kind !== "all" ? all.find((app) => app.exe_path === dialog.app.exe_path) : undefined;
  const path = search.trim();

  return <div className="mg">
    <div className="mg-tools">
      <Segments value={tab} onChange={setTab} label="Firewall"
        options={[{ value: "apps", label: `Apps (${all.length})` }, { value: "rules", label: `Rules & Log (${ruleCount})` }]} />
      {tab === "apps" && <div className="mg-chips"><Segments value={filter} onChange={setFilter} label="Show"
        options={(["all", "active", "blocked", "limited"] as const).map((value) => ({ value, label: `${FILTER_NAMES[value]} (${found.filter(FILTERS[value]).length})` }))} /></div>}
      <div className="mg-right">
        <Search value={search} onChange={setSearch} label="Search applications" placeholder="Search apps..." />
        {tab === "rules" && <button type="button" className="mg-button mg-dangertext" disabled={!ruleCount} onClick={() => setDialog({ kind: "all" })}>Clear all rules</button>}
      </div>
    </div>
    <div className="mg-toast" role="status">{message && <Notice kind="info">{message}</Notice>}</div>
    <Failure error={error} onClose={() => setError(null)} />
    <Failure error={loadError} />
    <div className="nt-split mg-split"><div className="mg-scroll">
      {!ready ? !loadError && <p className="mg-none" role="status">Loading apps...</p>
          : tab === "rules" ? <RulesView rules={ruleRows} limits={limitRows} limitError={limits.data!.error} actions={actions} />
            : shown.length ? <AppsTable apps={shown} sort={sort} onSort={setSort} orderKey={`${sort.by} ${sort.down} ${filter} ${search}`} actions={actions}
              selected={details?.exe_path ?? null} onOpen={(app) => setDetails((before) => (before?.exe_path === app.exe_path ? null : { name: app.name, exe_path: app.exe_path }))} />
              : all.length && !(found.length === 0 && path.startsWith("/")) ? <Empty title="No applications match the current filter">
                <button type="button" className="mg-link" onClick={() => { setSearch(""); setFilter("all"); }}>Show all apps</button></Empty>
                : path.startsWith("/") ? <Empty title="Nettle has not seen this program yet">
                  <p>You can already set a rule for the program file <code className="mg-path">{path}</code></p>
                  <div className="mg-row mg-center">
                    <button type="button" className="mg-button" onClick={() => actions.onChange({ name: fileName(path), exe_path: path })}>Block</button>
                    <button type="button" className="mg-button" onClick={() => actions.onLimit({ name: fileName(path), exe_path: path })}>Limit</button>
                  </div></Empty>
                  : <Empty title="No apps yet">Applications will appear here after their first network activity.</Empty>}
    </div>
      {tab === "apps" && details && <AppPanel key={details.exe_path} path={details.exe_path} name={details.name} days={1} onClose={() => setDetails(null)}
        onBlock={() => actions.onChange(details)} onLimit={() => actions.onLimit(details)} />}
    </div>
    {dialog?.kind === "block" && <BlockDialog key={String(ready)} app={{ ...dialog.app, name: target?.name ?? dialog.app.name }} blocked={target?.blocked ?? []} way={dialog.way} onClose={() => { setDialog(null); refresh(); }} onDone={done} />}
    {dialog?.kind === "limit" && <LimitDialog key={String(ready)} app={{ ...dialog.app, name: target?.name ?? dialog.app.name }} limit={target?.limit ?? null} onClose={() => { setDialog(null); refresh(); }} onDone={done} />}
    {dialog?.kind === "all" && <RemoveAll onClose={() => { setDialog(null); refresh(); }} onDone={done} />}
  </div>;
}
