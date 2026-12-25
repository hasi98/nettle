// SPDX-License-Identifier: GPL-3.0-or-later
import { expect, it } from "vitest";
import type { RemoteDevice, RemoteState } from "../../remoteTypes";
import { knownOs, rememberSystems } from "./systems";

const pc = (id: string, status: RemoteState): RemoteDevice => ({ id, kind: "pc", name: id, address: id, added_at: 0, server: null, status });
const on = (os: "linux" | "windows"): RemoteState => ({ state: "connected", hello: { version: "1.2.0", os, name: "x", can_control: true } });

it("remembers what a PC runs while it is off, until it is removed", () => {
  rememberSystems([pc("a", on("linux")), pc("b", on("windows")), pc("c", { state: "connecting" })]);
  rememberSystems([pc("a", { state: "disconnected" }), pc("b", { state: "disconnected" })]);
  expect(["a", "b", "c"].map(knownOs)).toEqual(["linux", "windows", null]);
  rememberSystems([pc("a", { state: "disconnected" })]);
  expect(["a", "b"].map(knownOs)).toEqual(["linux", null]);
});
