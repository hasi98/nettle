// SPDX-License-Identifier: GPL-3.0-or-later
// Which view is open, and what it was opened with.

import { useSyncExternalStore } from "react";

export const VIEWS = ["traffic", "firewall", "connections", "ports", "devices", "remote", "alerts", "settings"] as const;
export type View = (typeof VIEWS)[number];

/** What a link asks the next view to show. */
export interface Opening {
  /** Connections: text for the search field, the list to start with, and only incoming or outgoing. */
  search?: string;
  list?: "live" | "new" | "today";
  way?: "in" | "out";
  /** Firewall: path of a program, and what the user wants to do with it. */
  app?: string;
  action?: "block" | "limit";
  /** Firewall: the tab to start with. */
  tab?: "limits" | "protection";
  /** Alerts: the alert to open. */
  alert?: number;
  /** Settings: the section to start with. */
  section?: "plan" | "alerts";
}

const KEY = "nettle:view";

export const isView = (name: unknown): name is View => VIEWS.includes(name as View);

function lastView(): View {
  try {
    const name = localStorage.getItem(KEY);
    if (isView(name)) return name;
  } catch { /* Storage unavailable */ }
  return "traffic";
}

let state: { view: View; opening: Opening } = { view: lastView(), opening: {} };
const listeners = new Set<() => void>();

export function openView(view: View, opening: Opening = {}): void {
  state = { view, opening };
  try { localStorage.setItem(KEY, view); } catch { /* Storage unavailable */ }
  listeners.forEach((tell) => tell());
}

/** What this view was opened with. Read it once, in the initial state of the view. */
export const openedWith = (view: View): Opening => (state.view === view ? state.opening : {});

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
};

export const useNavigation = () => useSyncExternalStore(subscribe, () => state);
