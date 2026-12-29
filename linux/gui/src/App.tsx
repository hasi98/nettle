// SPDX-License-Identifier: GPL-3.0-or-later

import { isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { lazy, Suspense, useEffect } from "react";
import { preview, usePolled } from "./api";
import icon from "./assets/nettle-icon.png";
import { useLive, useLiveRecorder } from "./live";
import { isView, openView, useNavigation, type View } from "./nav";
import { useSystemTheme } from "./theme";
import type { Status } from "./types";
import { Icon, Notice } from "./ui";

const PAGES: Record<View, ReturnType<typeof lazy>> = {
  traffic: lazy(() => import("./views/Traffic")),
  firewall: lazy(() => import("./views/Firewall")),
  connections: lazy(() => import("./views/Connections")),
  ports: lazy(() => import("./views/Ports")),
  devices: lazy(() => import("./views/Devices")),
  remote: lazy(() => import("./views/Remote")),
  alerts: lazy(() => import("./views/Alerts")),
  settings: lazy(() => import("./views/Settings")),
};
/** Other computers that ask to connect. On every page, also without the local service. */
const Requests = lazy(() => import("./remote/Requests"));

/** Asks for permission when a change is refused, and shows which PC wants to manage this one. */
const LockRequest = lazy(() => import("./lock/LockRequest").then((m) => ({ default: m.LockRequest })));
const UnlockPrompt = lazy(() => import("./lock/LockDialog").then((m) => ({ default: m.UnlockPrompt })));
/** Asks about a new program after a click on its notification. */
const AskDialog = lazy(() => import("./protection/AskDialog").then((m) => ({ default: m.AskDialog })));
const LockStrip = lazy(() => import("./lock/LockStrip").then((m) => ({ default: m.LockStrip })));

const TABS: ReadonlyArray<{ view: View; label: string; icon: string }> = [
  { view: "traffic", label: "Traffic", icon: "M3 17l5-7 4 4 4-8 5 11H3z" },
  { view: "firewall", label: "Firewall", icon: "M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" },
  { view: "connections", label: "Connections", icon: "M8.3 10.9l7.4-3.8M8.3 13.1l7.4 3.8M6 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5ZM18 3.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5ZM18 15.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5Z" },
  { view: "ports", label: "Ports", icon: "M4 5h16v14H4zM8 19v-5h8v5M8.5 9v.01M12 9v.01M15.5 9v.01" },
  { view: "devices", label: "Devices", icon: "M5 4h10a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2ZM7 19h7M10 15v4M18 10h3a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-3a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1Z" },
  { view: "remote", label: "Remote", icon: "M5 4h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2ZM8 20h8M12 16v4M10.5 7.5L8 10l2.5 2.5M13.5 7.5L16 10l-2.5 2.5" },
  { view: "alerts", label: "Alerts", icon: "M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0" },
];

/** Traffic starts with its speeds instead of a heading. */
const HEADINGS: Record<Exclude<View, "traffic">, [title: string, text: string]> = {
  firewall: ["Firewall", "Manage network access by application"],
  connections: ["Connections", "Explore destinations and services"],
  ports: ["Ports", "Programs that wait for connections"],
  devices: ["Devices", "Local network inventory"],
  remote: ["Remote", "Other computers running Nettle"],
  alerts: ["Alerts", "Review changes in network activity"],
  settings: ["Settings", "This app, alerts and the service"],
};

const GEAR = "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1.02 1.41 1.11H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z";

/** Ctrl+1 to Ctrl+7 open the tabs, Ctrl+comma the settings, Ctrl+F the search field of the view. */
function onShortcut(e: KeyboardEvent): void {
  if (!e.ctrlKey || e.altKey || e.shiftKey || e.metaKey || document.querySelector("dialog[open]")) return;
  const tab = /^[1-9]$/.test(e.key) ? TABS[Number(e.key) - 1] : undefined;
  if (tab) openView(tab.view);
  else if (e.key === ",") openView("settings");
  else if (e.key === "f") {
    const search = document.querySelector<HTMLInputElement>("main input[type=search]");
    if (!search) return;
    search.focus();
    search.select();
  } else return;
  e.preventDefault();
}

function useOpenFromTray(): void {
  useEffect(() => {
    if (!isTauri()) return;
    const heard = listen<string>("nettle:open", (event) => { if (isView(event.payload)) openView(event.payload); });
    return () => { void heard.then((stop) => stop(), () => {}); };
  }, []);
}

function ServiceState({ error, ready }: { error: string | null; ready: boolean }) {
  const [state, text] = error ? ["off", "Offline"] : !ready ? ["wait", "Connecting"] : preview ? ["on", "Demo"] : ["on", "Active"];
  return <span className="nt-service" data-state={state} role="status" title={error ?? "State of the Nettle service"}>{text}</span>;
}

function Offline({ error }: { error: string }) {
  return (
    <div className="nt-offline">
      <h2>Nettle has no connection to its service</h2>
      <Notice kind="error"><p>{error}</p></Notice>
      <p>The app tries again every second and continues by itself when the service answers. Remote and the settings work without it.</p>
    </div>
  );
}

export default function App() {
  useSystemTheme();
  useLiveRecorder();
  useOpenFromTray();
  useEffect(() => {
    document.addEventListener("keydown", onShortcut);
    return () => document.removeEventListener("keydown", onShortcut);
  }, []);
  const { view } = useNavigation();
  const live = useLive();
  const status = usePolled<Status>("status", {}, 3000);
  const unread = status.data?.unread_alerts ?? 0;
  const waiting = status.data?.waiting_programs ?? 0;
  const Page = PAGES[view];
  // Without any answer yet there is nothing to show, except on the pages that do not need the service.
  const unreachable = live.error !== null && live.now === null && view !== "settings" && view !== "remote";

  return (
    <div className="studio nt-app">
      <header className="mast glass-strip nt-mast">
        <div className="nt-brand">
          <img src={icon} alt="" width={26} height={26} draggable={false} />
          <strong>Nettle</strong>
          <ServiceState error={live.error} ready={live.now !== null} />
        </div>
        <nav aria-label="Primary navigation">
          {TABS.map((tab, i) => (
            <button key={tab.view} type="button" title={`${tab.label} (Ctrl+${i + 1})`} aria-current={view === tab.view ? "page" : undefined}
              onClick={() => openView(tab.view)}>
              <Icon path={tab.icon} /><span>{tab.label}</span>
              {tab.view === "firewall" && waiting > 0 && (
                <b className="nt-badge" aria-label={waiting === 1 ? "1 program waits for an answer" : `${waiting} programs wait for an answer`}>{waiting}</b>
              )}
              {tab.view === "alerts" && unread > 0 && (
                <b className="nt-badge" aria-label={`${unread} unread`}>{unread > 99 ? "99+" : unread}</b>
              )}
            </button>
          ))}
        </nav>
        <button type="button" className="nt-gear" aria-label="Settings" title="Settings (Ctrl+comma)"
          aria-current={view === "settings" ? "page" : undefined} onClick={() => openView("settings")}>
          <Icon path={GEAR} />
        </button>
      </header>
      {preview && <div className="preview-label">Design preview &nbsp; / &nbsp; Sample traffic only · Nettle service disconnected</div>}
      {live.error && !unreachable && view !== "remote" && (
        <div role="status" className="nt-strip"><strong>Monitoring offline.</strong> <span title={live.error}>{live.error}</span></div>
      )}
      {(view === "firewall" || view === "remote") && !unreachable && <Suspense fallback={null}><LockStrip /></Suspense>}
      <main data-view={view}>
        {view !== "traffic" && <div className="section-heading"><h1>{HEADINGS[view][0]}</h1><span>{HEADINGS[view][1]}</span></div>}
        {unreachable ? <Offline error={live.error ?? ""} />
          : <Suspense fallback={<p className="nt-loading" role="status">Loading</p>}><Page key={view} /></Suspense>}
      </main>
      <Suspense fallback={null}><Requests /><LockRequest /><AskDialog /><UnlockPrompt /></Suspense>
    </div>
  );
}
