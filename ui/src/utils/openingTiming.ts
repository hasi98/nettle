// SPDX-License-Identifier: GPL-3.0-or-later
declare global {
  interface Window {
    __nettleOpeningTrace?: Promise<boolean>;
  }
}

const reported = new Set<string>();

export function reportOpening(stage: "react_frame" | "traffic_data_ready" | "traffic_data_error") {
  const enabled = window.__nettleOpeningTrace;
  if (!enabled || reported.has(stage)) return;
  reported.add(stage);
  void enabled.then(trace => {
    if (trace) void (window as unknown as { __TAURI_INTERNALS__?: { invoke: (command: string, args: Record<string, unknown>) => Promise<unknown> } }).__TAURI_INTERNALS__?.invoke("opening_milestone", {
      stage, webMs: performance.now(),
    }).catch(() => {});
  });
}
