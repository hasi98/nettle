// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke, isTauri } from "@tauri-apps/api/core";

export type Level = "high" | "low";
export interface PrioritySettings {
  enabled: boolean;
  download_bps: number | null;
  upload_bps: number | null;
  apps: { path: string; level: Level | "normal" }[];
}
export interface Priorities extends PrioritySettings {
  available: boolean;
  error: string | null;
  active: boolean;
  high_active: boolean;
  low_download_bps: number | null;
  low_upload_bps: number | null;
}
export type ModeId = "gaming" | "work" | "hotspot";
export interface Mode {
  id: ModeId;
  auto: boolean;
  programs: string[];
  schedule: { days: number[]; from: string; to: string } | null;
  high: string[];
  low: string[];
  blocked: string[];
  websites: string[];
  quiet: boolean;
}
export interface Modes {
  active: {
    id: ModeId;
    since: number;
    until: number | null;
    by: "hand" | "program" | "schedule" | "network";
    app: string | null;
    used_bytes: number;
  } | null;
  metered: boolean | null;
  note: string | null;
  error: string | null;
  modes: Mode[];
  available: boolean;
}

const preview = import.meta.env.DEV && !isTauri() && new URLSearchParams(globalThis.location?.search).has("preview")
  ? import("./components/protection/modesPreview") : null;

export async function getModes(): Promise<Modes> {
  const result = preview ? (await preview).modes : await invoke<Modes>("get_modes");
  if (!Array.isArray(result?.modes) || result.modes.length !== 3) throw new Error("Modes need Nettle 1.6 or newer.");
  return { ...result, available: result.available ?? true };
}
export async function getPriorities(): Promise<Priorities> {
  const result = preview ? (await preview).priorities : await invoke<Priorities>("get_priorities");
  if (!Array.isArray(result?.apps)) throw new Error("Priorities need Nettle 1.6 or newer.");
  return result;
}
export const setPriorities = async (body: PrioritySettings) =>
  preview ? (await preview).setPriorities(body) : invoke("set_priorities", { body });
async function changed(action: Promise<unknown>) {
  const result = await action;
  window.dispatchEvent(new Event("nettle:mode-action"));
  return result;
}
export const saveMode = (body: Mode) => changed(preview
  ? preview.then(p => p.saveMode(body)) : invoke("save_mode", { body }));
export const startMode = (body: { id: ModeId; minutes: number | null }) => changed(preview
  ? preview.then(p => p.startMode(body)) : invoke("start_mode", { body }));
export const stopMode = () => changed(preview ? preview.then(p => p.stopMode()) : invoke("stop_mode"));
export const normalMode = () => changed(preview ? preview.then(p => p.stopMode()) : invoke("normal_mode"));
