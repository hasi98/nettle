// SPDX-License-Identifier: GPL-3.0-or-later
import { expect, it } from "vitest";
import { portLabel } from "./portLabel";

it("says what a port is used for and keeps the number", () => {
  expect(portLabel(443, "tcp", "https")).toEqual({ text: "Web (encrypted)", port: "443", note: "Port 443 (TCP) is normally used for this." });
  expect(portLabel(5353, "UDP", "mdns").text).toBe("Device discovery");
  expect(portLabel(5229, "tcp").text).toBe("Google notifications");
});

it("does not use the meaning of another protocol", () => {
  expect(portLabel(51820, "tcp").text).toBe("Port 51820");
  expect(portLabel(51820).text).toBe("VPN (WireGuard)");
});

it("falls back to the name from the service, then to the number", () => {
  expect(portLabel(9999, "tcp", "example")).toMatchObject({ text: "example", port: "9999" });
  expect(portLabel(12345, "tcp")).toEqual({ text: "Port 12345", port: null, note: "No common use is known for port 12345 (TCP)." });
});
