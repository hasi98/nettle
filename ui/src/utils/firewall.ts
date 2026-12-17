// SPDX-License-Identifier: GPL-3.0-or-later
import type { AppSummary } from "../types";

const PROTECTED_EXE_NAMES = new Set([
  "nettle-service.exe",
  "nettle-ui.exe",
  "ui.exe",
  "nettle-spike.exe",
  "system",
  "ntoskrnl.exe",
  "lsass.exe",
  "services.exe",
  "wininit.exe",
  "csrss.exe",
  "dnscache",
  "dhcp",
]);

export function getBlockRefusal(exePath: string): string | null {
  const trimmed = exePath.trim();
  if (isUnidentifiedPath(trimmed)) {
    return "Cannot block an app with an unknown executable path.";
  }
  const lower = trimmed.toLowerCase();
  if (lower.includes("\\windowsapps\\") || lower.includes("/windowsapps/")) {
    return "Microsoft Store (UWP) apps are not supported yet.";
  }
  const file = lower.split(/[\\/]/).pop() ?? lower;
  if (file === "svchost.exe") {
    return "svchost.exe is shared by multiple Windows services; per-service control is a later layer.";
  }
  if (PROTECTED_EXE_NAMES.has(file)) {
    return `${file} is a protected system/Nettle process and cannot be blocked.`;
  }
  return null;
}

export function isUnidentifiedPath(exePath: string): boolean {
  const path = exePath.trim().toLowerCase();
  return !path || path.startsWith("unknown:") || path.startsWith("exited:");
}

export function partitionFirewallApps(activeRows: AppSummary[], idleRows: AppSummary[], managedIds: ReadonlySet<number>) {
  const managed: AppSummary[] = [];
  const unidentified: AppSummary[] = [];
  const split = (rows: AppSummary[]) => rows.filter((app) => {
    if (isUnidentifiedPath(app.exe_path)) { unidentified.push(app); return false; }
    if (managedIds.has(app.app_id)) { managed.push(app); return false; }
    return true;
  });
  const active = split(activeRows);
  const idle = split(idleRows);
  managed.sort((a, b) => a.name.localeCompare(b.name) || a.exe_path.localeCompare(b.exe_path));
  return { managed, active, idle, unidentified };
}

export function secondsUntilTomorrow(): number {
  const now = new Date();
  const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 0, 0, 0);
  return Math.max(60, Math.floor((tomorrow.getTime() - now.getTime()) / 1000));
}
