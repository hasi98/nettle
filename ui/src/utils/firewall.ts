// SPDX-License-Identifier: GPL-3.0-or-later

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
  if (!trimmed || trimmed.startsWith("unknown:")) {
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

export function secondsUntilTomorrow(): number {
  const now = new Date();
  const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 0, 0, 0);
  return Math.max(60, Math.floor((tomorrow.getTime() - now.getTime()) / 1000));
}
