// SPDX-License-Identifier: GPL-3.0-or-later
import { describe, expect, it } from "vitest";
import type { LockStatus } from "../remoteTypes";
import { clockTime, lockState, mustWait, newPasscodeProblem, nextChange } from "./logic";

const lock: LockStatus = { available: true, locked: true, open_until: null, owner: null, has_passcode: true, wait_until: null, admin_account: false };

describe("lock", () => {
  it("checks a new passcode", () => {
    expect(newPasscodeProblem("12345", "12345")).toContain("at least 6");
    // Three characters, although JavaScript counts six.
    expect(newPasscodeProblem("🔒🔒🔒", "🔒🔒🔒")).toContain("at least 6");
    expect(newPasscodeProblem("a".repeat(129), "a".repeat(129))).toContain("at most 128");
    expect(newPasscodeProblem("secret1", "secret2")).toContain("not the same");
    expect(newPasscodeProblem("secret1", "secret1")).toBeNull();
  });

  it("shows hours and minutes", () => {
    expect(clockTime(new Date(2026, 11, 25, 9, 5, 59).getTime() / 1000)).toBe("09:05");
  });

  it("follows the clock", () => {
    expect(lockState({ ...lock, locked: false }, 100)).toBe("off");
    expect(lockState(lock, 100)).toBe("closed");
    expect(lockState({ ...lock, open_until: 101 }, 100)).toBe("open");
    expect(lockState({ ...lock, open_until: 100 }, 100)).toBe("closed");
    expect(mustWait({ ...lock, wait_until: 101 }, 100)).toBe(true);
    expect(mustWait({ ...lock, wait_until: 100 }, 100)).toBe(false);
    expect(nextChange(lock, 100)).toBeNull();
    expect(nextChange({ ...lock, open_until: 90, wait_until: 160 }, 100)).toBe(160);
    expect(nextChange({ ...lock, open_until: 150, wait_until: 160 }, 100)).toBe(150);
  });
});
