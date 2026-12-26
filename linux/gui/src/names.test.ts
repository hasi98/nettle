// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { addressKey, hostGroupLabel, hostLabel, ownerName } from "./hostLabel";
import { lanOf } from "./hosts";
import { fullName, nameHints } from "./names";
import type { Devices } from "./types";

const app = (exe_path: string, name = exe_path.slice(exe_path.lastIndexOf("/") + 1)) => ({ name, exe_path });
const hintsOf = (...apps: Array<{ name: string; exe_path: string }>) => { const found = nameHints(apps); return apps.map((a) => found.get(a.exe_path)); };

describe("programs with the same name", () => {
  it("says nothing when a name occurs once, also when one program is listed twice", () => {
    expect(hintsOf(app("/usr/bin/git"), app("/usr/bin/git"), app("/usr/bin/node"))).toEqual([undefined, undefined, undefined]);
  });
  it("names the snap, the Flatpak or the folder", () => {
    expect(hintsOf(app("/snap/snapd/21759/usr/lib/snapd/snapd"), app("/usr/lib/snapd/snapd"))).toEqual(["snap", "/usr/lib/snapd"]);
    expect(hintsOf(app("/app/lib/firefox/firefox"), app("/usr/lib/firefox/firefox"), app("/snap/firefox/1/usr/lib/firefox/firefox"))).toEqual(["Flatpak", "/usr/lib/firefox", "snap"]);
  });
  it("goes on until the texts differ", () => {
    expect(hintsOf(app("/usr/lib/apt/methods/http", "apt"), app("/usr/lib/apt/methods/https", "apt"))).toEqual(["http", "https"]);
    expect(hintsOf(app("/snap/snapd/1/usr/lib/snapd/snapd"), app("/snap/snapd/2/usr/lib/snapd/snapd"))).toEqual(["snap 1", "snap 2"]);
  });
  it("puts the hint behind the name in one line", () => {
    const apps = [app("/opt/a/node"), app("/usr/bin/node"), app("/usr/bin/git")];
    expect(apps.map((a) => fullName(a, nameHints(apps)))).toEqual(["node (/opt/a)", "node (/usr/bin)", "git"]);
  });
});

describe("addresses in words", () => {
  const text = (remote_addr: string, asn_org: string | null = null, lan?: Parameters<typeof hostLabel>[1]) => hostLabel({ remote_addr, asn_org }, lan).text;
  it("shows a name, and says when it is only likely", () => {
    expect(hostLabel({ remote_addr: "203.0.113.5", domain: "a.example", domain_source: "dns-query" })).toMatchObject({ text: "a.example", address: null, likely: false });
    expect(hostLabel({ remote_addr: "203.0.113.5", domain: "a.example", domain_source: "reverse-dns" }).likely).toBe(true);
  });
  it("shows the owner of an address without a name", () => {
    expect(ownerName("Example Telecom (Pvt) Ltd.")).toBe("Example Telecom");
    expect(hostGroupLabel("203.0.113.5", "AMAZON-02")).toMatchObject({ text: "Amazon server", address: "203.0.113.5" });
    expect(text("203.0.113.5")).toBe("Unknown server");
  });
  it.each([
    ["127.0.0.1", "This computer"], ["::1", "This computer"], ["224.0.0.251", "Local device discovery"], ["ff02::1", "All devices on your network"],
    ["10.1.2.3", "Device on your network"], ["172.32.0.1", "Unknown server"], ["100.100.1.1", "Device on a private network"],
  ])("explains %s", (address, expected) => expect(text(address)).toBe(expected));
  it("uses the names of the Devices page", () => {
    const lan = lanOf({ network: { id: "n", interface: "eth0", range: "192.168.0.0/23" }, devices: [{ name: "Living room TV", address: "192.168.0.5" }, { name: null, address: "192.168.0.6" }] } as Devices);
    expect(text("192.168.0.5", null, lan)).toBe("Living room TV");
    expect(text("192.168.0.6", null, lan)).toBe("Device on your network");
    expect(text("192.168.1.255", null, lan)).toBe("All devices on your network");
    expect(addressKey("2001:DB8:0:0:0:0:0:1")).toBe(addressKey("2001:db8::1"));
  });
});
