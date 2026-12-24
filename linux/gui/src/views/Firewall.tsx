// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react";
import { request, usePolled } from "../api";
import { useLive } from "../live";
import { BlockDialog } from "../manage/BlockDialog";
import { AppsTable, HistoryView, RulesView, sortApps, type Actions, type AppSort, type Target } from "../manage/FirewallTables";
import { LimitDialog } from "../manage/LimitDialog";
import { mergeApps, type FirewallApp } from "../manage/logic";
import { Failure, useAction } from "../manage/parts";
import { openedWith } from "../nav";
import type { AppRow, Limit, Rule } from "../types";
import { Empty, Modal, Notice, Search, Segments } from "../ui";

const OPEN_APP = "nettle.firewall.app";
const fileName = (path: string) => path.split("/").pop() || path;

type Tab = "apps" | "rules" | "history";
type Filter = "all" | "active" | "blocked" | "limited";
const FILTERS: Record<Filter, (app: FirewallApp) => boolean> = {
  all: () => true,
  active: (app) => app.down_bps + app.up_bps > 0,
  blocked: (app) => app.blocked.length > 0,
  limited: (app) => app.limit !== null,
};

function RemoveAll({ onClose, onDone }: { onClose: () => void; onDone: (text: string) => void }) {
  const { busy, error, run } = useAction();
  const remove = async () => {
    if (await run("panic", () => request("panic"))) onDone("Removed all blocks and limits.");
  };
  return <Modal title="Remove all blocks and limits?" onClose={onClose}>
    <div className="mg-form">
      <p className="mg-hint">Every app can use the network again at full speed. This cannot be undone: you would have to set each block and limit again.</p>
      <Failure error={error} />
      <div className="mg-actions">
        <button type="button" className="mg-button" data-focus onClick={onClose}>Cancel</button>
        <button type="button" className="mg-button mg-danger" disabled={busy !== null} onClick={() => void remove()}>{busy ? "Removing..." : "Remove all"}</button>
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
  const [sort, setSort] = useState<AppSort>({ by: "today", down: true });
  const [dialog, setDialog] = useState<{ kind: "block" | "limit"; app: Target } | { kind: "all" } | null>(
    opened.path && opened.action ? { kind: opened.action, app: { name: fileName(opened.path), exe_path: opened.path } } : null);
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
  const change = async (name: string, app: Target, params: Record<string, unknown>, cmd: string, text: string) => {
    setMessage(null);
    if (await run(`${name} ${app.exe_path}`, () => request(cmd, { app: app.exe_path, ...params }))) setMessage(text);
    refresh();
  };
  const actions: Actions = {
    busy,
    onBlock: (app) => setDialog({ kind: "block", app }),
    onLimit: (app) => setDialog({ kind: "limit", app }),
    onUnblock: (app) => void change("unblock", app, {}, "unblock", `Unblocked ${app.name}.`),
    onUnlimit: (app) => void change("unlimit", app, { down: null, up: null, off: true }, "limit", `Removed the limit of ${app.name}.`),
  };

  const loadError = known.error ?? rules.error ?? limits.error;
  const ready = Boolean(known.data && rules.data && limits.data);
  const all = ready ? mergeApps(known.data!.apps, live.error ? null : live.now, rules.data!.rules, limits.data!.limits) : [];
  const wanted = search.trim().toLowerCase();
  const found = all.filter((app) => `${app.name} ${app.exe_path}`.toLowerCase().includes(wanted));
  const shown = sortApps(found.filter(FILTERS[filter]), sort);
  const ruleRows = rules.data?.rules.filter((r) => `${r.app_name} ${r.exe_path}`.toLowerCase().includes(wanted)) ?? [];
  const limitRows = limits.data?.limits.filter((l) => `${l.app} ${l.exe_path}`.toLowerCase().includes(wanted)) ?? [];
  const managed = new Set(all.filter((app) => app.blocked.length || app.limit).map((app) => app.exe_path)).size;
  const target = dialog && dialog.kind !== "all" ? all.find((app) => app.exe_path === dialog.app.exe_path) : undefined;
  const path = search.trim();

  return <div className="mg">
    <div className="mg-tools">
      <Segments value={tab} onChange={setTab} label="Firewall"
        options={[{ value: "apps", label: "Apps" }, { value: "rules", label: managed ? `Blocks and limits (${managed})` : "Blocks and limits" }, { value: "history", label: "History" }]} />
      <div className="mg-right">
        <Search value={search} onChange={setSearch} label={tab === "history" ? "Search changes" : "Search apps"} />
        <button type="button" className="mg-button mg-dangertext" disabled={!managed} onClick={() => setDialog({ kind: "all" })}>Remove all blocks and limits</button>
      </div>
    </div>
    {tab === "apps" && <div className="mg-tools mg-filters">
      <Segments value={filter} onChange={setFilter} label="Show"
        options={(["all", "active", "blocked", "limited"] as const).map((value) => ({
          value, label: `${{ all: "All", active: "Active now", blocked: "Blocked", limited: "Limited" }[value]} ${found.filter(FILTERS[value]).length}`,
        }))} />
    </div>}
    <div className="mg-toast" role="status">{message && <Notice kind="info">{message}</Notice>}</div>
    <Failure error={error} onClose={() => setError(null)} />
    <Failure error={loadError} />
    <div className="mg-scroll">
      {tab === "history" ? <HistoryView search={search} />
        : !ready ? !loadError && <p className="mg-none" role="status">Loading apps...</p>
          : tab === "rules" ? <RulesView rules={ruleRows} limits={limitRows} limitError={limits.data!.error} actions={actions} />
            : shown.length ? <AppsTable apps={shown} sort={sort} onSort={setSort} orderKey={`${sort.by} ${sort.down} ${filter} ${search}`} actions={actions} />
              : all.length && !(found.length === 0 && path.startsWith("/")) ? <Empty title="No apps match">
                <button type="button" className="mg-link" onClick={() => { setSearch(""); setFilter("all"); }}>Show all apps</button></Empty>
                : path.startsWith("/") ? <Empty title="Nettle has not seen this program yet">
                  <p>You can already set a rule for the program file <code className="mg-path">{path}</code></p>
                  <div className="mg-row mg-center">
                    <button type="button" className="mg-button" onClick={() => actions.onBlock({ name: fileName(path), exe_path: path })}>Block</button>
                    <button type="button" className="mg-button" onClick={() => actions.onLimit({ name: fileName(path), exe_path: path })}>Limit</button>
                  </div></Empty>
                  : <Empty title="No apps yet">Apps are listed here after they first use the network.</Empty>}
    </div>
    {dialog?.kind === "block" && <BlockDialog key={String(ready)} app={{ ...dialog.app, name: target?.name ?? dialog.app.name }} blocked={target?.blocked ?? []} onClose={() => { setDialog(null); refresh(); }} onDone={done} />}
    {dialog?.kind === "limit" && <LimitDialog key={String(ready)} app={{ ...dialog.app, name: target?.name ?? dialog.app.name }} limit={target?.limit ?? null} onClose={() => { setDialog(null); refresh(); }} onDone={done} />}
    {dialog?.kind === "all" && <RemoveAll onClose={() => { setDialog(null); refresh(); }} onDone={done} />}
  </div>;
}
