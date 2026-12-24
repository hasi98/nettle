// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke, isTauri } from "@tauri-apps/api/core";

export const preview = import.meta.env.DEV && !isTauri() && new URLSearchParams(globalThis.location?.search).has("preview");

/** Asks the app, or the sample data in the browser preview. Production builds leave the sample data out. */
export async function ask<T>(command: string, args: Record<string, unknown>): Promise<T> {
  return import.meta.env.DEV && preview
    ? ((await import("../sampleConnections")).answer(command, args) as T)
    : invoke<T>(command, args);
}
