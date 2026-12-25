// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import type { RemoteErrorCode, RemoteRule, ServerInput } from "../remoteTypes";
import {
  addPoint, calendarDay, changeRefusal, codeDigits, countdown, countryCode, fillTrail, formatCode, hostKeyCommand, keepOrder, limitRequests,
  mergeApps, newPasscodeProblem, parseSpeed, plain, problemHelp, readServerFields, serverFields, sortApps, speedField, splitCommand, timeLeft, toRemoteError, usageDays, type AppRow,
} from "./logic";

const input: ServerInput = { name: "Web", host: "web.example.com", user: "admin", port: null, identity_file: null, view_only: false };
const server = { kind: "server" as const, server: input };
const pc = { kind: "pc" as const, server: null };
const CODES: RemoteErrorCode[] = [
  "ssh_missing", "host_key_unknown", "host_key_changed", "auth_failed", "unreachable", "not_installed",
  "outdated", "not_running", "no_permission", "not_paired", "other",
];

describe("problem help", () => {
  it.each(CODES)("explains %s for a server and a PC", code => {
    for (const device of [server, pc]) {
      const help = problemHelp(code, device);
      expect(help.title).toBeTruthy();
      expect(help.text).toBeTruthy();
      // A command always says where to run it.
      expect(Boolean(help.command)).toBe(Boolean(help.where));
    }
  });

  it("shows the exact command to run on a server", () => {
    expect(problemHelp("no_permission", server).command).toBe("sudo usermod -aG nettle admin");
    expect(problemHelp("not_running", server).command).toBe("sudo systemctl enable --now nettled");
    expect(problemHelp("not_installed", server).command).toContain("sudo ./install.sh");
    expect(problemHelp("outdated", server).command).toContain("sudo ./install.sh");
  });

  it("never shows Linux commands for a PC", () => {
    for (const code of ["not_installed", "outdated", "not_running", "no_permission"] as const) {
      expect(problemHelp(code, pc).command).toBeUndefined();
    }
  });

  it("never puts odd text into a command", () => {
    const odd = { kind: "server" as const, server: { ...input, user: "a; rm -rf /", host: "$(reboot)", identity_file: "~/x\" & calc \"" } };
    expect(problemHelp("no_permission", odd).command).toBe("sudo usermod -aG nettle $USER");
    expect(problemHelp("auth_failed", odd).command).not.toMatch(/reboot|calc|rm -rf/);
  });

  it("uses the chosen key and port to add a key", () => {
    const command = (change: Partial<ServerInput>) => problemHelp("auth_failed", { kind: "server", server: { ...input, ...change } }).command;
    expect(command({})).toBe("ssh-copy-id admin@web.example.com");
    expect(command({ port: 2222, identity_file: "/home/me/my keys/web" })).toBe('ssh-copy-id -i "/home/me/my keys/web.pub" -p 2222 admin@web.example.com');
    expect(command({ identity_file: "~/.ssh/web" })).toContain('-i "$HOME/.ssh/web.pub" ');
  });

  it("offers no command to get past a changed key", () => {
    expect(problemHelp("host_key_changed", server).command).toBeUndefined();
  });

  it("names the key file that matches the shown keys", () => {
    expect(hostKeyCommand([{ key_type: "ssh-ed25519", fingerprint: "x" }, { key_type: "RSA", fingerprint: "y" }]))
      .toBe("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
    expect(hostKeyCommand([{ key_type: "RSA", fingerprint: "y" }])).toContain("ssh_host_rsa_key.pub");
  });

  it("finds the command at the end of a message", () => {
    expect(splitCommand("The firewall (ufw) is on. If needed, run in a terminal: sudo ufw allow 23456/udp"))
      .toEqual({ message: "The firewall (ufw) is on. If needed, run in a terminal:", command: "sudo ufw allow 23456/udp" });
    expect(splitCommand("No network port: all taken.")).toEqual({ message: "No network port: all taken.", command: null });
  });

  it("reads any rejected value", () => {
    expect(toRemoteError({ code: "auth_failed", message: "denied" })).toEqual({ code: "auth_failed", message: "denied" });
    expect(toRemoteError({ code: "brand_new", message: "?" })).toEqual({ code: "other", message: "?" });
    expect(toRemoteError("plain text")).toEqual({ code: "other", message: "plain text" });
    expect(toRemoteError(new Error("broken")).message).toBe("broken");
  });
});

describe("text from other computers", () => {
  it("drops characters that hide or reorder text, and keeps real scripts", () => {
    expect(plain("invoice\u202Efdp.exe\u0007\n")).toBe("invoice fdp.exe");
    expect(plain("ශ්‍රී ලංකා")).toBe("ශ්‍රී ලංකා");
  });
  it("accepts only two letters as a country", () => {
    expect(countryCode("LK")).toBe("LK");
    for (const bad of [null, "", "L", "LKA", "a b", "x\" onload"]) expect(countryCode(bad)).toBeNull();
  });
});

describe("pairing code", () => {
  it("accepts digits in any usual form", () => {
    for (const typed of ["12345678", "1234 5678", " 1234-5678 ", "１２３４５６７８", "123456789"]) expect(codeDigits(typed)).toBe("12345678");
    expect(codeDigits("abc")).toBe("");
  });
  it("groups the digits", () => {
    expect(["1", "1234", "12345", "12345678"].map(formatCode)).toEqual(["1", "1234", "1234 5", "1234 5678"]);
  });
  it("counts down", () => {
    expect([countdown(700, 100), countdown(165, 100), countdown(90, 100)]).toEqual(["10:00", "1:05", "0:00"]);
  });
});

describe("server form", () => {
  const form = { ...serverFields(null), host: "web.example.com" };
  const read = (change: Partial<typeof form>) => readServerFields({ ...form, ...change });
  it("fills in what may stay empty", () => {
    expect(read({})).toEqual({ input: { ...input, name: "web.example.com", user: "" } });
    expect(read({ host: "admin@web.example.com", port: "2222", key: "'/home/me/keys/web'" }))
      .toEqual({ input: { ...input, name: "web.example.com", port: 2222, identity_file: "/home/me/keys/web" } });
  });
  it("names the field that is wrong", () => {
    const field = (change: Partial<typeof form>) => { const r = read(change); return "field" in r ? r.field : null; };
    expect(field({ host: " " })).toBe("host");
    expect(field({ host: "-oProxyCommand=calc" })).toBe("host");
    expect(field({ host: "two words" })).toBe("host");
    expect(field({ user: "-l root" })).toBe("user");
    for (const port of ["0", "65536", "22a", "-1"]) expect(field({ port })).toBe("port");
    expect(field({ key: "~/.ssh/web.pub" })).toBe("key");
  });
  it("survives an edit without changes", () => {
    const saved = { ...input, port: 2222, identity_file: "/home/me/keys/web", view_only: true };
    expect(readServerFields(serverFields(saved))).toEqual({ input: saved });
  });
});

describe("lock of a Windows PC", () => {
  it("checks a new passcode", () => {
    expect(newPasscodeProblem("12345", "12345")).toContain("at least 6");
    // Three characters, although JavaScript counts six.
    expect(newPasscodeProblem("🔒🔒🔒", "🔒🔒🔒")).toContain("at least 6");
    expect(newPasscodeProblem("a".repeat(129), "a".repeat(129))).toContain("at most 128");
    expect(newPasscodeProblem("secret1", "secret2")).toContain("not the same");
    expect(newPasscodeProblem("secret1", "secret1")).toBeNull();
  });
});

describe("speed limits", () => {
  it("reads speeds in both unit systems", () => {
    expect(parseSpeed("500", "K", false)).toBe(500_000);
    expect(parseSpeed(" 1.5 ", "M", false)).toBe(1_500_000);
    expect(parseSpeed("1,5", "M", true)).toBe(1_572_864);
    expect(parseSpeed("64", "K", true)).toBe(65_536);
    expect(parseSpeed("", "K", false)).toBeNull();
  });
  it("explains what is wrong", () => {
    for (const bad of ["fast", "-5", "1e9", "1.234", "1 000"]) expect(() => parseSpeed(bad, "K", false)).toThrow("Write a number");
    expect(() => parseSpeed("0", "K", false)).toThrow("lowest limit is 66 KB/s");
    expect(() => parseSpeed("63", "K", true)).toThrow("lowest limit is 64 KiB/s");
    expect(() => parseSpeed("5000", "M", false)).toThrow("highest limit is 1073 MB/s");
  });
  it("accepts the limits it names", () => {
    expect(parseSpeed("66", "K", false)).toBeGreaterThanOrEqual(65_536);
    expect(parseSpeed("1073", "M", false)).toBeLessThanOrEqual(1024 ** 3);
    expect(parseSpeed("1024", "M", true)).toBe(1024 ** 3);
  });
  it("shows a saved limit in the best unit", () => {
    expect(speedField(null, false)).toEqual({ text: "", unit: "K" });
    expect(speedField(500_000, false)).toEqual({ text: "500", unit: "K" });
    expect(speedField(2_500_000, false)).toEqual({ text: "2.5", unit: "M" });
  });
  it("sends only what changes", () => {
    const off = { down: null, up: null, off: true };
    expect(limitRequests({ down: 1, up: 2 }, { down: 1, up: 2 })).toEqual([]);
    expect(limitRequests({ down: null, up: null }, { down: 5, up: null })).toEqual([{ down: 5, up: null, off: false }]);
    expect(limitRequests({ down: 1, up: 2 }, { down: 1, up: 3 })).toEqual([{ down: null, up: 3, off: false }]);
    expect(limitRequests({ down: 1, up: 2 }, { down: null, up: null })).toEqual([off]);
    // One direction cannot be cleared alone.
    expect(limitRequests({ down: 1, up: 2 }, { down: null, up: 2 })).toEqual([off, { down: null, up: 2, off: false }]);
  });
});

describe("app list", () => {
  const app = (path: string, today = 0) => ({ app_id: 1, name: path.slice(1), exe_path: path, today_bytes_down: today, today_bytes_up: 0 });
  const rule = (exe_path: string, direction: "in" | "out", more: Partial<RemoteRule> = {}): RemoteRule =>
    ({ app_name: exe_path.slice(1), exe_path, direction, action: "block", expires_at: null, enabled: true, ...more });

  it("joins totals, live speeds, blocks and limits by path", () => {
    const rows = mergeApps([app("/a", 10), app("/b", 20)],
      [{ exe_path: "/a", name: "a", down_bps: 5, up_bps: 6 }, { exe_path: "/new", name: "new", down_bps: 1, up_bps: 0 }],
      [rule("/a", "in"), rule("/a", "out"), rule("/quiet", "out")],
      [{ app: "b", exe_path: "/b", download_bps: null, upload_bps: 99 }]);
    expect(rows.map(r => r.path)).toEqual(["/a", "/b", "/new", "/quiet"]);
    expect(rows[0]).toMatchObject({ down: 5, up: 6, todayDown: 10, block: { in: true, out: true, until: null } });
    expect(rows[1]).toMatchObject({ down: 0, limit: { down: null, up: 99 } });
    expect(rows[3].block).toEqual({ in: false, out: true, until: null });
  });
  it("keeps two programs with the same name apart", () => {
    const rows = mergeApps([{ ...app("/old/node"), name: "node" }, { ...app("/new/node"), name: "node" }],
      [{ exe_path: "/new/node", name: "node", down_bps: 7, up_bps: 0 }], [], []);
    expect(rows.map(r => r.down)).toEqual([0, 7]);
  });
  it("does not add speeds up when live data repeats", () => {
    const live = [{ exe_path: "/a", name: "a", down_bps: 5, up_bps: 0 }];
    mergeApps([app("/a")], live, [], []);
    expect(mergeApps([app("/a")], live, [], [])[0].down).toBe(5);
  });
  it("ignores rules that do not block", () => {
    const rows = mergeApps([app("/a")], [], [rule("/a", "out", { enabled: false }), rule("/a", "in", { action: "allow" })], []);
    expect(rows[0].block).toBeNull();
  });
  it("shows an end time only when it is the same for all directions", () => {
    const until = (a: number | null, b: number | null) =>
      mergeApps([], [], [rule("/a", "in", { expires_at: a }), rule("/a", "out", { expires_at: b })], [])[0].block?.until;
    expect([until(100, 100), until(100, 200), until(null, 100), until(null, null)]).toEqual([100, null, null, null]);
  });
  it("says how long a block still lasts", () => {
    expect([10, 2820, 5400, 86_400, 3 * 86_400].map(s => timeLeft(1000 + s, 1000).replace(/\u00a0/g, " "))).toEqual(["1 min left", "47 min left", "2 h left", "24 h left", "3 days left"]);
  });
  it("sorts, and keeps the order while asked to", () => {
    const row = (path: string, down: number, today: number): AppRow =>
      ({ path, name: path, down, up: 0, todayDown: today, todayUp: 0, block: null, limit: null });
    const rows = [row("c", 0, 1), row("a", 0, 5), row("b", 9, 0)];
    expect(sortApps(rows, "down", false).map(r => r.path)).toEqual(["b", "a", "c"]);
    expect(sortApps(rows, "name", true).map(r => r.path)).toEqual(["a", "b", "c"]);
    expect(keepOrder([...rows, row("d", 99, 0)], ["b", "c", "a"]).map(r => r.path)).toEqual(["b", "c", "a", "d"]);
  });
  it("knows what cannot be blocked", () => {
    expect(changeRefusal("/usr/sbin/sshd", "linux")).toContain("reachable");
    expect(changeRefusal("kernel", "linux")).toBeTruthy();
    expect(changeRefusal("/usr/bin/curl", "linux")).toBeNull();
    expect(changeRefusal("C:\\Apps\\tool.exe", "windows")).toBeNull();
    for (const path of ["C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\lsass.exe", "C:\\Program Files\\WindowsApps\\a\\b.exe", "System"]) {
      expect(changeRefusal(path, "windows")).toBeTruthy();
    }
    for (const path of ["", "unknown:pid:1", "exited:pid:2"]) expect(changeRefusal(path, "linux")).toBeTruthy();
  });
});

describe("graph and history", () => {
  it("keeps five minutes and leaves a gap for a pause", () => {
    let trail = addPoint([], 0, 1, 1);
    trail = addPoint(trail, 2000, 2, 2);
    trail = addPoint(trail, 60_000, 3, 3);
    expect(trail).toEqual([[0, 1, 1], [2000, 2, 2], [2001, null, null], [60_000, 3, 3]]);
    expect(addPoint(trail, 400_000, 4, 4)[0][0]).toBe(400_000);
  });
  it("fills the graph with what the other computer remembers", () => {
    const tick = (ts: number) => ({ ts, total_down_bps: ts, total_up_bps: 0, apps: [] });
    // Its clock is wrong. The newest reading counts as now.
    expect(fillTrail([], [tick(7000), tick(7001)], 100_000)).toEqual([[99_000, 7000, 0], [100_000, 7001, 0]]);
    expect(fillTrail([[90_000, 1, 1], [99_500, 2, 2], [101_000, 3, 3]], [tick(7000), tick(7001)], 100_000).map(p => p[0])).toEqual([90_000, 99_000, 100_000, 101_000]);
    expect(fillTrail([[90_000, 1, 1]], [], 100_000)).toEqual([[90_000, 1, 1]]);
    expect(fillTrail([], [tick(9000), tick(0), tick(7001)], 100_000)).toEqual([[100_000, 7001, 0]]);
  });
  const utc = (y: number, m: number, d: number, h = 0, min = 0) => Date.UTC(y, m - 1, d, h, min) / 1000;
  it("finds the day of a midnight in another time zone", () => {
    // Sri Lanka (+5:30), New York (-5), New Zealand (+13): each time its own 2 March.
    for (const midnight of [utc(2026, 3, 1, 18, 30), utc(2026, 3, 2, 5), utc(2026, 3, 1, 11)]) {
      expect(calendarDay(midnight)).toBe(utc(2026, 3, 2));
    }
  });
  it("fills days without traffic", () => {
    const from = utc(2026, 3, 1, 5);
    const usage = { from, apps: [], by_day: [{ day: from, bytes_down: 1, bytes_up: 2 }, { day: from + 2 * 86_400, bytes_down: 3, bytes_up: 4 }] };
    expect(usageDays(usage, 4).map(d => [d.day, d.down, d.up])).toEqual([
      [utc(2026, 3, 1), 1, 2], [utc(2026, 3, 2), 0, 0], [utc(2026, 3, 3), 3, 4], [utc(2026, 3, 4), 0, 0],
    ]);
  });
});
