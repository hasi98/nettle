// SPDX-License-Identifier: GPL-3.0-or-later
import { beforeEach, expect, it, vi } from "vitest";

const icon = vi.hoisted(() => vi.fn());
vi.mock("../../remoteApi", () => ({ remote: { icon } }));
import { loadIcon, savedIcon } from "./icons";

const yes = () => true;
beforeEach(() => { icon.mockReset(); });

it("asks for one icon at a time and only once", async () => {
  let open = 0;
  let most = 0;
  icon.mockImplementation(async (_id: string, path: string) => {
    most = Math.max(most, ++open);
    await new Promise(r => setTimeout(r, 1));
    open -= 1;
    return path === "none" ? null : `icon ${path}`;
  });
  const paths = ["a", "b", "none", "a", "none"];
  expect(await Promise.all(paths.map(p => loadIcon("pc", p, yes)))).toEqual(["icon a", "icon b", null, "icon a", null]);
  expect([most, icon.mock.calls.length, savedIcon("pc", "a"), savedIcon("other", "a")]).toEqual([1, 3, "icon a", null]);
});

it("skips rows that are gone and tries again after a failure", async () => {
  await loadIcon("pc2", "a", () => false);
  expect(icon).not.toHaveBeenCalled();
  icon.mockRejectedValueOnce(new Error("lost")).mockResolvedValueOnce("icon");
  expect(await loadIcon("pc2", "a", yes)).toBeNull();
  expect(await loadIcon("pc2", "a", yes)).toBe("icon");
});

it("keeps a limited number of icons", async () => {
  icon.mockImplementation(async (_id: string, path: string) => path);
  for (let i = 0; i < 301; i++) await loadIcon("pc3", `${i}`, yes);
  expect([savedIcon("pc3", "0"), savedIcon("pc3", "300")]).toEqual([null, "300"]);
});
