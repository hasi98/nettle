// SPDX-License-Identifier: GPL-3.0-or-later
// Made-up data for the ?preview page in a browser. Imported only in development builds.
import type { FirewallPreset, PolicyCheck, PolicyCheckItem } from "./types";

const programs = (names: string[]) => names.flatMap((name) => ["System32", "SysWOW64"].map((folder) => (
  { path: `C:\\Windows\\${folder}\\${name}`, status: "open" as const })));

export const samplePresets: FirewallPreset[] = [
  { id: "windows-tools", state: "off", programs: programs(["mshta.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"]) },
  { id: "script-hosts", state: "partial", programs: [
    { path: "C:\\Windows\\System32\\wscript.exe", status: "blocked" },
    { path: "C:\\Windows\\SysWOW64\\wscript.exe", status: "conflict" },
  ] },
];

const item = (
  id: string, profile: PolicyCheckItem["profile"], title: string, status: PolicyCheckItem["status"],
  current: string | null, expected: string, note: string | null = null, fix: PolicyCheckItem["fix"] = null,
): PolicyCheckItem => ({ id: `WNFWA-${id}`, profile, title, status, current, expected, note, fix });

const noDomain = "This PC has not joined a company domain.";

export const samplePolicyCheck: PolicyCheck = {
  standard: "Microsoft Windows Defender Firewall with Advanced Security STIG, Version 2 Release 2",
  items: [
    item("000001", "domain", "Windows Firewall is on", "not_applicable", "On", "On", noDomain),
    item("000002", "private", "Windows Firewall is on", "pass", "On", "On"),
    item("000018", "private", "Blocked connections are written to the firewall log", "fail", "Off (Windows default)", "On", null,
      { command: "Set-NetFirewallProfile -Profile Private -LogBlocked True", effect: "Writes every blocked connection to the firewall log file on this PC." }),
    item("000003", "public", "Windows Firewall is on", "pass", "On", "On"),
    item("000027", "public", "The firewall log can grow to at least 16,384 KB", "fail", "4,096 KB", "16,384 KB or more", null,
      { command: "Set-NetFirewallProfile -Profile Public -LogMaxSizeKilobytes 16384", effect: "Lets the firewall log file use up to 16 MB of disk space, so it goes back further." }),
    item("000020", "public", "Incoming connections are blocked unless a rule allows them", "unknown", null, "Block",
      "Nettle could not read this setting: Access is denied."),
    item("000100", "domain", "Incoming exceptions on domain workstations are only for approved remote management computers", "manual", null, "Only approved computers", `${noDomain} You can skip this.`),
  ],
};
