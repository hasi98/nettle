// SPDX-License-Identifier: GPL-3.0-or-later
// Numbers and times as people read them. Same units and rounding as the `nettle` command.

const UNITS = ["KB", "MB", "GB", "TB"];

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1000) return `${Math.round(bytes)} B`;
  let value = bytes / 1000;
  let unit = 0;
  while (value >= 1000 && unit < UNITS.length - 1) { value /= 1000; unit += 1; }
  return `${value.toFixed(unit === 0 ? 1 : 2)} ${UNITS[unit]}`;
}

/** Bytes per second. */
export function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

const two = (n: number) => String(n).padStart(2, "0");

/** 14:03:09 */
export function formatTime(ts: number): string {
  const d = new Date(ts * 1000);
  return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

/** 2026-12-24 */
export function formatDate(ts: number): string {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

export function formatDateTime(ts: number): string {
  return `${formatDate(ts)} ${formatTime(ts)}`;
}

/** How long ago, in the largest unit that fits: `5 min ago`. */
export function formatAgo(ts: number, now = Date.now() / 1000): string {
  const secs = Math.max(0, Math.floor(now - ts));
  if (secs < 5) return "just now";
  if (secs < 60) return `${secs} s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)} min ago`;
  if (secs < 86_400) return `${Math.floor(secs / 3600)} h ago`;
  const days = Math.floor(secs / 86_400);
  return days === 1 ? "1 day ago" : `${days} days ago`;
}

const PALETTE = ["#2F80ED", "#10B981", "#F97316", "#8B5CF6", "#06B6D4", "#EC4899", "#EAB308", "#14B8A6"];

/** The same name always gets the same colour. */
export function appColor(name: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < name.length; i += 1) hash = Math.imul(hash ^ name.charCodeAt(i), 0x01000193);
  return PALETTE[(hash >>> 0) % PALETTE.length];
}
