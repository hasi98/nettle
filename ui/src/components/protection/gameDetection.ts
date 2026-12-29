// SPDX-License-Identifier: GPL-3.0-or-later
import type { Mode } from "../../modesApi";

const titles: Record<string, string> = {
  "valorant-win64-shipping": "VALORANT", "league of legends": "League of Legends",
  cs2: "Counter-Strike 2", dota2: "Dota 2", r5apex: "Apex Legends", r5apex_dx12: "Apex Legends (DX12)",
  tslgame: "PUBG", rainbowsix: "Rainbow Six Siege", rustclient: "Rust", gta5: "Grand Theft Auto V",
  gta5_enhanced: "Grand Theft Auto V Enhanced", rocketleague: "Rocket League",
  "fortniteclient-win64-shipping": "Fortnite", overwatch: "Overwatch", cod: "Call of Duty",
  destiny2: "Destiny 2", "deadbydaylight-win64-shipping": "Dead by Daylight",
  robloxplayerbeta: "Roblox", helldivers2: "Helldivers 2", minecraft_windows: "Minecraft",
  "minecraft.windows": "Minecraft", warframe: "Warframe", "warframe.x64": "Warframe",
};
const chat: Record<string, string> = {
  discord: "Discord", discordptb: "Discord PTB", discordcanary: "Discord Canary",
  ts3client_win32: "TeamSpeak 3 (32-bit)", ts3client_win64: "TeamSpeak 3", teamspeak: "TeamSpeak",
};
export const key = (path: string) => path.replace(/\//g, "\\").toLowerCase();
export function suggestions(paths: string[], mode: Mode) {
  const seen = new Set(mode.blocked.map(key));
  const selected = new Set(mode.programs.map(key));
  const results: { path: string; label: string; voice: boolean }[] = [];
  for (const path of [...mode.programs, ...paths]) {
    const id = key(path);
    if (seen.has(id) || !/^[a-z]:\\[^:*?"<>|\x00-\x1f]+\.exe$/.test(id)) continue;
    const name = id.slice(id.lastIndexOf("\\") + 1, -4);
    const voice = Object.prototype.hasOwnProperty.call(chat, name);
    if (!voice && !Object.prototype.hasOwnProperty.call(titles, name) && !selected.has(id)) continue;
    seen.add(id);
    results.push({ path, voice, label: voice ? chat[name] : Object.prototype.hasOwnProperty.call(titles, name) ? titles[name] : path.split(/[\\/]/).pop()! });
  }
  return results.sort((a,b) => a.label.localeCompare(b.label));
}

export function applyChoices(mode: Mode, games: string[], voices: string[], auto: boolean): Mode {
  const promoted = new Set([...games, ...voices].map(key));
  const existing = new Set(mode.high.map(key));
  return {
    ...mode, auto, programs: games,
    high: [...mode.high, ...voices.filter(path => !existing.has(key(path)))],
    low: mode.low.filter(path => !promoted.has(key(path))),
  };
}
