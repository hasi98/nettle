// SPDX-License-Identifier: GPL-3.0-or-later
import { expect, it } from "vitest";
import type { AppSummary, ConnectionRow } from "../types";
import { connectionsTable, groupsTable, localTime, usageTable } from "./exportTables";

const noon = new Date(2026, 11, 4, 12, 5, 9).getTime() / 1000;

it("writes dates in local time", () => {
  expect(localTime(noon)).toBe("2026-12-04 12:05:09");
  expect(localTime(noon, true)).toBe("2026-12-04");
});

it("lists usage per app and time step without empty steps", () => {
  const table = usageTable({ resolution: "1d", from: 0, to: 0, series: [{ app_id: 1, name: "A", exe_path: "C:\\a.exe",
    points: [{ ts: noon, bytes_down: 10, bytes_up: 2 }, { ts: noon + 1, bytes_down: 0, bytes_up: 0 }] }] });
  expect(table.rows).toEqual([["2026-12-04", "A", "C:\\a.exe", 10, 2]]);
  expect(table.header).toHaveLength(5);
});

it("keeps every column in line with its header", () => {
  const row = { id: 1, app_id: 7, direction: "out", proto: "tcp", remote_addr: "::1", remote_port: 443, first_seen: noon, last_seen: noon,
    bytes_down: 5, bytes_up: 6, domain: null, domain_is_hint: false, country_code: null, asn: null, asn_org: null, service: "https", appName: "B" } as ConnectionRow & { appName: string };
  const table = connectionsTable([row], [{ app_id: 7, exe_path: "C:\\b.exe" } as AppSummary]);
  expect(table.rows[0]).toHaveLength(table.header.length);
  const named = Object.fromEntries(table.header.map((h, i) => [h, table.rows[0][i]]));
  expect(named).toMatchObject({ "Program file": "C:\\b.exe", Domain: null, "Remote port": 443, Protocol: "TCP", "Uploaded (bytes)": 6, "IP address": "::1", "Shown as": "This PC" });
  const group = { key: "DE", label: "DE", country_code: "DE", bytes_down: 1, bytes_up: 2, connection_count: 3 };
  for (const title of ["Country", "Host"]) {
    const groups = groupsTable(title, [group]);
    expect(groups.rows[0]).toHaveLength(groups.header.length);
  }
});
