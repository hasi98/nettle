// SPDX-License-Identifier: GPL-3.0-or-later
// Tells programs with the same name apart. Names that occur once stay as they are.

export interface Named { name: string; exe_path: string }

const folder = (path: string) => path.slice(0, path.lastIndexOf("/")) || "/";
const file = (path: string) => path.slice(path.lastIndexOf("/") + 1);
const snapVersion = (path: string) => /\/snap\/[^/]+\/([^/]+)\//.exec(path)?.[1];

function packaging(path: string): string {
  if (/^(\/var\/lib\/snapd)?\/snap\//.test(path)) return "snap";
  if (/^\/(app|newroot\/app|var\/lib\/flatpak)\//.test(path) || path.includes("/.local/share/flatpak/")) return "Flatpak";
  return folder(path);
}

/** From the shortest text to the one that always differs. */
const HINTS = [packaging, file, (path: string) => (snapVersion(path) ? `snap ${snapVersion(path)}` : folder(path)), (path: string) => path];

/** Path of the program: a short text such as `snap` or its folder, only for names that several programs share. */
export function nameHints(apps: readonly Named[]): ReadonlyMap<string, string> {
  const paths = new Map<string, Set<string>>();
  for (const app of apps) {
    const same = paths.get(app.name);
    if (same) same.add(app.exe_path);
    else paths.set(app.name, new Set([app.exe_path]));
  }
  const hints = new Map<string, string>();
  for (const same of paths.values()) {
    if (same.size < 2) continue;
    const hint = HINTS.find((of) => new Set([...same].map(of)).size === same.size) ?? HINTS[3];
    for (const path of same) hints.set(path, hint(path));
  }
  return hints;
}

/** For places with one line of text, such as a list to choose from. */
export function fullName(app: Named, hints: ReadonlyMap<string, string>): string {
  const hint = hints.get(app.exe_path);
  return hint ? `${app.name} (${hint})` : app.name;
}
