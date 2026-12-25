// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { addFeed, connectionFields, flowFields, flowKey, groupConnections, groupFlows, matches, mergePorts, parseSearch, sentence, settle, term } from "./flows";
import type { Connection, FeedItem, LiveFlow, OpenPort } from "./types";

const flow = (over: Partial<LiveFlow> = {}): LiveFlow => ({
  app: "nginx", exe_path: "/usr/sbin/nginx", pid: 912, user: "www-data", service: "nginx.service", proto: "tcp", incoming: true,
  remote_addr: "2001:db8::7", domain: null, country: "DE", port: 443, service_name: "https", down_bps: 10, up_bps: 20, ...over,
});
const finds = (search: string, row = flow()) => matches(flowFields(row), parseSearch(search));

describe("search", () => {
  it("looks in every column, and in one column", () => {
    for (const text of ["", "NGINX", "2001:db8::7", "germany", "912", "port:443", "port:https", "country:de", "user:www", "nginx port:443", "-user:root", "app:/usr/sbin", "service=nginx.service"]) {
      expect(finds(text), text).toBe(true);
    }
    for (const text of ["port:44", "app=ngin", "user=www", "-nginx", "nginx user:root", "country:xq"]) expect(finds(text), text).toBe(false);
    expect(finds("country:d", flow({ country: "SE" }))).toBe(true); // Sweden
  });

  it("links find exactly what they came from", () => {
    const row = flow({ service: "user session", exe_path: "/opt/My App/run" });
    expect(finds(term("service", row.service), row)).toBe(true);
    expect(finds(term("app", row.exe_path), row)).toBe(true);
    expect(finds(term("app", "/opt/My App/run"), flow({ exe_path: "/opt/My App/run2" }))).toBe(false);
    expect(parseSearch(term("app", "/opt/My App/run"))[0].raw).toBe("/opt/My App/run");
    for (const by of ["service", "user", "process", "host", "country", "port"] as const) {
      const unknown = flow({ country: null });
      expect(finds(groupFlows([unknown], by)[0].search, unknown), by).toBe(true);
    }
  });

  it("does not match a column that the list does not have", () => {
    const row: Connection = { app: "nginx", proto: "tcp", incoming: true, remote_addr: "192.0.2.1", remote_port: 443, domain: null, domain_source: null,
      country: null, organization: null, service: "https", first_seen: 0, last_seen: 0, bytes_down: 0, bytes_up: 0 };
    expect(matches(connectionFields(row), parseSearch("user:root"))).toBe(false);
    expect(matches(connectionFields(row), parseSearch("port:https"))).toBe(true);
  });
});

it("groups by port, incoming and outgoing apart", () => {
  const groups = groupFlows([flow(), flow({ pid: 913 }), flow({ incoming: false })], "port");
  expect(groups.map((g) => [g.way, g.count, g.down, g.up])).toEqual([["in", 2, 20, 40], ["out", 1, 10, 20]]);
});

it("keeps quiet rows for a moment and adds up double ones", () => {
  const memory = new Map<string, { row: LiveFlow; ts: number }>();
  expect(settle(memory, [flow(), flow()], 100, flowKey).map((f) => f.up_bps)).toEqual([40]);
  expect(settle(memory, [], 105, flowKey).map((f) => f.up_bps)).toEqual([0]);
  expect(settle(memory, [], 106, flowKey)).toEqual([]);
});

describe("feed", () => {
  const item = (seq: number): FeedItem => ({ ...flow(), seq, ts: 1000 + seq });
  it("puts new connections first and continues after the last one", () => {
    const one = addFeed({ after: 0, rows: [] }, { last: 2, connections: [item(1), item(2)] });
    const two = addFeed(one, { last: 3, connections: [item(3)] });
    expect(two.rows.map((r) => r.seq)).toEqual([3, 2, 1]);
    expect(two.after).toBe(3);
    expect(addFeed(two, { last: 3, connections: [] }).rows).toBe(two.rows);
  });
  it("starts from now after a restart, keeps its rows and never repeats an id", () => {
    const old = addFeed({ after: 49, rows: [] }, { last: 50, connections: [item(50)] });
    const restart = addFeed(old, { last: 4, connections: [item(4)] });
    expect(restart).toEqual({ after: null, rows: old.rows });
    const now = addFeed(restart, { last: 49, connections: [] });
    const next = addFeed(now, { last: 50, connections: [item(50)] });
    expect(next.rows.map((r) => [r.seq, r.id])).toEqual([[50, 2], [50, 1]]);
  });
});

it("joins the addresses of a port that is open twice", () => {
  const port: OpenPort = { proto: "tcp", address: "0.0.0.0", port: 22, reach: "all", app: "sshd", exe_path: "/usr/sbin/sshd", pid: 1, user: "root", service: "ssh.service", service_name: "ssh" };
  expect(mergePorts([port, { ...port, address: "::" }, { ...port, address: "127.0.0.1", reach: "local" }]).map((p) => p.addresses)).toEqual([["0.0.0.0", "::"], ["127.0.0.1"]]);
});

it("says who contacted whom", () => {
  expect(sentence({ app: "nginx", incoming: true, host: "192.0.2.1", port: "443", proto: "tcp" })).toBe("192.0.2.1 connected to nginx on this computer, TCP port 443.");
  expect(sentence({ app: "curl", incoming: false, host: "example.com", port: "443", proto: "tcp" })).toBe("curl on this computer connected to example.com, TCP port 443.");
});

describe("groups of today", () => {
  const row = (over: Partial<Connection>): Connection => ({
    app: "curl", proto: "tcp", incoming: false, remote_addr: "192.0.2.1", remote_port: 443, domain: null, domain_source: null, country: null,
    organization: null, service: "https", first_seen: 1, last_seen: 2, bytes_down: 1, bytes_up: 1, ...over });
  const rows = [row({ domain: "a.example" }), row({ domain: "a.example", remote_addr: "192.0.2.2", bytes_down: 9 }), row({ organization: "Example, Inc", country: "DE", remote_addr: "192.0.2.3", bytes_up: 99, remote_port: 80 })];

  it("puts the biggest first and counts every connection once", () => {
    expect(groupConnections(rows, "host").map((g) => [g.key, g.rows.length, g.bytes])).toEqual([["192.0.2.3", 1, 100], ["a.example", 2, 12]]);
  });

  it("makes a search that finds the same connections", () => {
    for (const by of ["host", "country", "network", "port", "protocol"] as const) {
      for (const group of groupConnections(rows, by)) {
        if (group.search === null) continue;
        expect(rows.filter((r) => matches(connectionFields(r), parseSearch(group.search ?? "")))).toEqual(group.rows);
      }
    }
  });
});
