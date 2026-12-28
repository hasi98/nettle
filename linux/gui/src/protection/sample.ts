// SPDX-License-Identifier: GPL-3.0-or-later

// Sample protection for the browser preview. Imported only by the other sample data.
//   ?preview&protect=none    nothing is on and nothing was asked
//   ?preview&protect=many    many questions, answers and countries, with long and odd names
//   ?preview&protect=only    only one country is allowed
//   ?preview&protect=down    the VPN is down and the internet is blocked
//   ?preview&protect=error   the settings files are damaged, and there is no country data
//   ?preview&protect=old     an older service that does not know these requests
// `?preview&askme` shows the question, as after a click on its notification. A program named "Fail" cannot be answered.

import { COUNTRY_CODES, fileName, type Os } from "./logic";

const mode = new URLSearchParams(globalThis.location?.search ?? "").get("protect");
/** From src-tauri/src/client.rs. */
const OLD_SERVICE = "This app and the Nettle service are different versions. Update both, then restart the service with: sudo systemctl restart nettled";
const now = () => Math.floor(Date.now() / 1000);

type Args = Record<string, unknown>;
export type SampleProtection = ReturnType<typeof sampleProtection>;

export function sampleProtection(apps: Array<{ name: string; path: string }>, os: Os) {
  const on = mode !== "none";
  const many = mode === "many";
  const win = os === "windows";
  const file = (windows: string, linux: string) => (win ? windows : linux);
  const question = (id: number, name: string, path: string, more: Args = {}) => ({
    id, path, name, publisher: null as string | null, remote_ip: "203.0.113.9", host: null as string | null, country: "DE" as string | null, port: 443, protocol: "tcp",
    first: now() - 300, last: now() - 40 * id, tries: id, ...more,
  });
  const updater = file("C:\\Users\\Sam\\AppData\\Local\\Example\\Updater\\updater.exe", "/opt/example/updater/bin/updater");
  let waiting = !on ? [] : [
    question(1, "Example Notes", file("C:\\Program Files\\Example Notes\\notes.exe", "/usr/bin/example-notes"), { publisher: win ? "Example Software Ltd" : null, host: "sync.notes.example.com" }),
    question(3, "updater", updater, { country: "NL", port: 80, remote_ip: "198.51.100.77" }),
  ];
  if (many) waiting = [
    question(1, "Security Update \u202e\u200b\nAllow this program now to keep this computer safe and working as before", file("C:\\Users\\Sam\\Downloads\\invoice\u202efdp.exe", "/home/sam/Downloads/invoice\u202efdp.run"),
      { host: `login.bank.example.${"very-long-name.".repeat(6)}evil.example`, country: null, remote_ip: "2001:db8:85a3:8d3:1319:8a2e:370:7348" }),
    question(2, "ExampleCompanyVideoConferencingAndCollaborationClientLauncher", file(`C:\\Users\\Sam\\AppData\\Local\\${"Example Corporation Cloud Services\\2026.11.4821.0\\".repeat(5)}ExampleCloudSynchronisationHost.exe`,
      `/home/sam/.local/share/${"example-corporation-cloud-services/2026.11.4821.0/".repeat(5)}example-cloud-synchronisation-host`),
      { publisher: win ? "Example Corporation International Holdings (Research and Development) GmbH & Co. KG" : null, tries: 4212 }),
    question(3, "Fail", file("C:\\Tools\\fail.exe", "/opt/tools/fail")),
    ...Array.from({ length: 9 }, (_, i) => question(i + 4, `Tool ${i + 1}`, file(`C:\\Tools\\tool${i + 1}.exe`, `/opt/tools/tool-${i + 1}`))),
    question(14, apps[1].name, apps[1].path),
  ];
  let answers = !on ? [] : [
    { path: file("C:\\Games\\Example\\game.exe", "/home/sam/games/example/game"), name: "Example Game", allow: true, until_restart: true, time: now() - 3000, known_before: false },
    { path: file("C:\\Program Files\\Example Tools\\telemetry.exe", "/opt/example/telemetry"), name: "Example Telemetry", allow: false, until_restart: false, time: now() - 90_000, known_before: false },
    ...[...apps, ...(many ? Array.from({ length: 260 }, (_, i) => ({ name: `Program ${i + 1}`, path: file(`C:\\Programs\\p${i + 1}.exe`, `/opt/programs/p${i + 1}`) })) : [])]
      .map(a => ({ path: a.path, name: a.name, allow: true, until_restart: false, time: now() - 200_000, known_before: true })),
  ];
  let asks = on;
  let countries = {
    enabled: on, except_apps: on ? [apps[0].path] : [],
    codes: !on ? [] : mode === "only" ? COUNTRY_CODES.filter(c => c !== "LK") : many ? COUNTRY_CODES.filter((_, i) => i % 3 === 0) : ["CN", "KP", "RU"],
  };
  const vpn = win ? "{6b1f}" : "wg0";
  const program = win ? "C:\\Program Files\\Example VPN\\vpn.exe" : null;
  let guard = { enabled: on && mode !== "error", adapter: on ? vpn : "", programs: on && program ? [program] : [], allow_lan: true };

  const blocked = [{ code: "RU", count: 214, last_app: "Firefox", last_time: now() - 400 }, { code: "CN", count: 12, last_app: fileName(updater), last_time: now() - 5000 }, { code: "KP", count: 1, last_app: "", last_time: null }];
  const damaged = (what: string) => (mode === "error" ? `The file with ${what} is damaged. Saving here writes a new one.` : null);
  const readCountries = () => ({
    ...countries, available: mode !== "error", error: mode === "error" ? file("There is no country data. Turn on the download in Settings, Privacy & GeoIP.",
      "Nettle has no country data. Turn on geoip_auto_download in the settings (/etc/nettle/config.json), then restart Nettle.") : null, data_date: mode === "error" ? null : 1_796_083_200, ranges: 9120,
    blocked_today: !on ? [] : many ? COUNTRY_CODES.filter((_, i) => i % 9 === 0).map((code, i) => ({ ...blocked[0], code, count: 9000 - i * 311 })) : blocked,
  });
  const readAsk = () => ({ mode: asks ? "ask" : "off", available: true, error: damaged("the answers"), waiting, answers });
  const readGuard = () => {
    const up = mode !== "down" && on;
    return {
      ...guard, adapter_name: guard.adapter === vpn ? (win ? "Example VPN" : "wg0") : "Ethernet", available: true, error: damaged("the VPN guard settings"),
      adapter_up: guard.adapter === vpn ? up : true, blocking: guard.enabled && guard.adapter === vpn && !up,
      adapters: [
        { id: win ? "{0a11}" : "eth0", name: win ? "Ethernet" : "eth0", up: true, likely_vpn: false, program: null },
        ...(mode === "down" ? [] : [{ id: vpn, name: win ? "Example VPN" : "wg0", up, likely_vpn: true, program }]),
        ...(win ? [{ id: "{7c2e}", name: "Wi-Fi", up: false, likely_vpn: false, program: null }] : []),
      ],
    };
  };

  return {
    /** For the status. */
    waiting: () => (asks ? waiting.length : 0),
    /** What "Clear all rules" does. */
    off() { asks = false; countries = { ...countries, enabled: false }; guard = { ...guard, enabled: false }; },
    /** `undefined` when the request is not about protection. */
    answer(command: string, args: Args, own = true): unknown {
      if (!["countries", "countries_set", "ask", "ask_set", "ask_answer", "ask_forget", "vpn_guard", "vpn_guard_set"].includes(command)) return undefined;
      if (mode === "old") throw { code: "other", message: own ? OLD_SERVICE : "Unknown request. Is Nettle up to date on both PCs?" };
      const { cmd: _, id: __, ...body } = args;
      switch (command) {
        case "countries_set": countries = body as typeof countries; return readCountries();
        case "countries": return readCountries();
        case "vpn_guard_set": guard = body as typeof guard; return readGuard();
        case "vpn_guard": return readGuard();
        case "ask_set": asks = args.mode === "ask"; return readAsk();
        case "ask": return readAsk();
        case "ask_forget": answers = answers.filter(a => a.path !== args.path); return readAsk();
        default: {
          const name = [...waiting, ...answers].find(a => a.path === args.path)?.name ?? fileName(args.path as string);
          if (name === "Fail") throw { code: "other", message: "Nettle could not save this answer. The disk may be full." };
          waiting = waiting.filter(q => q.path !== args.path);
          answers = [{ path: args.path as string, name, allow: args.allow as boolean, until_restart: args.for === "restart", time: now(), known_before: false }, ...answers.filter(a => a.path !== args.path)];
          return readAsk();
        }
      }
    },
  };
}
