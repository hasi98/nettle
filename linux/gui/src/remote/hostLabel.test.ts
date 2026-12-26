// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { hostLabel, ownerName, parseIp } from "./hostLabel";

const text = (remote_addr: string, asn_org: string | null = null) => hostLabel({ remote_addr, domain: null, asn_org }).text;

describe("addresses", () => {
  it("reads IPv4, IPv6 and IPv4 inside IPv6", () => {
    expect(parseIp("192.168.1.9")).toEqual([192, 168, 1, 9]);
    expect(parseIp("::ffff:192.168.1.9")).toEqual([192, 168, 1, 9]);
    expect(parseIp("fe80::1%12")).toEqual([0xfe, 0x80, ...Array(13).fill(0), 1]);
    expect(parseIp("2001:DB8:0:0:0:0:0:1")).toEqual(parseIp("2001:db8::1"));
    expect(parseIp("1:2:3:4:5:6:7::")).toHaveLength(16);
  });
  it.each(["", "example.com", "1.2.3", "1.2.3.256", "1:2", "1::2::3", "1:2:3:4:5:6:7:8:9", ":::", "1:2:3:4:5:6:7:8::", "12345::"])("refuses %j", bad => {
    expect(parseIp(bad)).toBeNull();
  });
});

describe("owner names", () => {
  it.each([
    ["GOOGLE", "Google"], ["Google LLC", "Google"], ["Google Fiber Inc.", "Google Fiber"], ["GOOGLE-FIBER", "Google Fiber"],
    ["AMAZON-02", "Amazon"], ["Amazon.com, Inc.", "Amazon"], ["CLOUDFLARENET", "Cloudflare"],
    ["MICROSOFT-CORP-MSN-AS-BLOCK", "Microsoft"], ["Facebook, Inc.", "Meta (Facebook)"], ["Apple Inc.", "Apple"], ["Applied Example Inc.", "Applied Example"],
    ["Hetzner Online GmbH", "Hetzner Online"], ["OVH SAS", "OVH"], ["Dialog Axiata PLC.", "Dialog Axiata"], ["COMCAST-7922", "Comcast"],
    ["Example Telecom (Pvt) Ltd.", "Example Telecom"], ["Foo Bar GmbH & Co. KG", "Foo Bar"], ["Foo Bar S.p.A.", "Foo Bar"], ["Foo sp. z o.o.", "Foo"],
    ["JSC \"Example\"", "Example"], ["EXAMPLE-AS-AP", "Example"], ["AS64500 Example B.V.", "Example"], ["HOSTER-AS, DE", "Hoster"],
    ["Rolls-Royce plc", "Rolls-Royce"], ["LLC", "LLC"], ["AS-1", "AS-1"], ["M247 Europe SRL", "M247 Europe"], ["Yandex.Cloud LLC", "Yandex.Cloud"],
  ])("cleans %s", (raw, clean) => expect(ownerName(raw)).toBe(clean));
  it("knows when there is none", () => {
    for (const none of [null, undefined, "", "  ", "unknown"]) expect(ownerName(none)).toBeNull();
  });
});

describe("host labels", () => {
  it("shows a name when there is one, and says when it is only likely", () => {
    const named = hostLabel({ remote_addr: "203.0.113.5", domain: "news.example.org", domain_source: "dns-query", asn_org: "Google LLC" });
    expect(named).toMatchObject({ text: "news.example.org", likely: false });
    expect(hostLabel({ remote_addr: "203.0.113.5", domain: "a.example", domain_source: "reverse-dns" }).likely).toBe(true);
  });
  it("shows the owner of an unnamed address and does not call it the website", () => {
    const owned = hostLabel({ remote_addr: "203.0.113.5", domain: null, asn_org: "GOOGLE" });
    expect(owned).toMatchObject({ text: "Google server", likely: false });
    expect(owned.note).toBe("Google owns this address, but the website or app behind it is not known.");
    expect(text("203.0.113.5", "Example Servers")).toBe("Example Servers");
    expect(text("203.0.113.5")).toBe("Unknown server");
  });
  it.each([
    ["127.0.0.1", "That computer itself"], ["::1", "That computer itself"], ["0.0.0.0", "No address"], ["::", "No address"],
    ["224.0.0.251", "Local device discovery"], ["ff02::fb", "Local device discovery"], ["239.255.255.250", "Local device discovery"],
    ["ff02::c", "Local device discovery"], ["224.0.0.252", "Local device discovery"], ["ff02::1:3", "Local device discovery"],
    ["224.0.0.22", "Group of devices"], ["ff02::16", "Group of devices"], ["255.255.255.255", "All devices on its network"], ["ff02::1", "All devices on its network"],
    ["192.168.1.7", "Device on its network"], ["10.1.2.3", "Device on its network"], ["172.31.0.1", "Device on its network"], ["169.254.3.4", "Device on its network"],
    ["fe80::1", "Device on its network"], ["fd12::1", "Device on its network"], ["100.100.1.1", "Device on a private network"],
    ["172.32.0.1", "Unknown server"], ["192.169.0.1", "Unknown server"], ["fec0::1", "Unknown server"], ["100.128.0.1", "Unknown server"],
  ])("explains %s", (address, expected) => {
    expect(text(address)).toBe(expected);
    if (!address.includes(":")) expect(text(`::ffff:${address}`)).toBe(expected);
  });
});
