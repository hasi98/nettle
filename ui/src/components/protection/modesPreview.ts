// SPDX-License-Identifier: GPL-3.0-or-later

// In-memory answers for the browser preview only.
import type { Mode, ModeId, Modes, Priorities, PrioritySettings } from "../../modesApi";

export let priorities: Priorities = {
  available: true, error: null, active: false, high_active: false, low_download_bps: null, low_upload_bps: null,
  enabled: false, download_bps: null, upload_bps: null, apps: [],
};
export let modes: Modes = {
  available: true, active: null, metered: false, note: null, error: null,
  modes: (["gaming", "work", "hotspot"] as const).map(id => ({
    id, auto: false, programs: [], schedule: null, high: [], low: [], blocked: [], websites: [], quiet: id === "gaming",
  })),
};

export function setPriorities(settings: PrioritySettings) {
  priorities = { ...priorities, ...settings };
}
export function saveMode(mode: Mode) {
  modes = { ...modes, modes: modes.modes.map(m => m.id === mode.id ? mode : m) };
}
export function startMode({ id, minutes }: { id: ModeId; minutes: number | null }) {
  const since = Math.floor(Date.now() / 1000);
  modes = { ...modes, active: { id, by: "hand", since, until: minutes && since + minutes * 60, used_bytes: 0, app: null } };
}
export function stopMode() {
  modes = { ...modes, active: null };
}
