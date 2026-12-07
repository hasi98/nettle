// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { secondsUntilTomorrow } from "../utils/firewall";

export type BlockDirectionChoice = "out" | "in" | "both";
export type BlockDurationChoice = "forever" | "1h" | "tomorrow";

export function BlockConfirmModal({
  appName,
  exePath,
  initialDirection = "out",
  onCancel,
  onConfirm,
}: {
  appName: string;
  exePath: string;
  initialDirection?: BlockDirectionChoice;
  onCancel: () => void;
  onConfirm: (direction: BlockDirectionChoice, duration: "forever" | number) => Promise<void>;
}) {
  const [direction, setDirection] = useState<BlockDirectionChoice>(initialDirection);
  const [duration, setDuration] = useState<BlockDurationChoice>("forever");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async () => {
    setSubmitting(true);
    setError(null);
    const durVal: "forever" | number =
      duration === "forever" ? "forever" : duration === "1h" ? 3600 : secondsUntilTomorrow();
    try {
      await onConfirm(direction, durVal);
    } catch (err) {
      setError(String(err));
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-sm p-4"
    >
      <div className="glass-card rounded-2xl max-w-md w-full p-6 flex flex-col gap-4">
        <div>
          <h3 className="text-[16px] font-semibold">Block {appName}?</h3>
          <p className="text-[12px] mt-1" style={{ color: "var(--text-secondary)" }}>
            This creates a Windows Firewall block rule for{" "}
            <span className="font-mono break-all">{exePath}</span>. All processes sharing this
            executable path will be blocked together.
          </p>
        </div>

        <div className="flex flex-col gap-1.5 text-[12px]">
          <span style={{ color: "var(--text-secondary)" }}>Direction</span>
          <div className="grid grid-cols-3 gap-1.5">
            {(
              [
                { id: "out", label: "Outbound" },
                { id: "in", label: "Inbound" },
                { id: "both", label: "Both" },
              ] as const
            ).map((d) => (
              <button
                key={d.id}
                type="button"
                onClick={() => setDirection(d.id)}
                className="px-3 py-1.5 rounded-lg font-medium cursor-pointer"
                style={
                  direction === d.id
                    ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                    : {
                        backgroundColor: "var(--glass-subtle-bg)",
                        border: "1px solid var(--glass-border)",
                      }
                }
              >
                {d.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-col gap-1.5 text-[12px]">
          <span style={{ color: "var(--text-secondary)" }}>Duration</span>
          <div className="grid grid-cols-3 gap-1.5">
            {(
              [
                { id: "forever", label: "Until I unblock" },
                { id: "1h", label: "1 hour" },
                { id: "tomorrow", label: "Until tomorrow" },
              ] as const
            ).map((d) => (
              <button
                key={d.id}
                type="button"
                onClick={() => setDuration(d.id)}
                className="px-2.5 py-1.5 rounded-lg font-medium cursor-pointer"
                style={
                  duration === d.id
                    ? { backgroundColor: "var(--accent)", color: "var(--on-accent)" }
                    : {
                        backgroundColor: "var(--glass-subtle-bg)",
                        border: "1px solid var(--glass-border)",
                      }
                }
              >
                {d.label}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <p className="text-[12px]" style={{ color: "var(--status-err)" }}>
            {error}
          </p>
        )}

        <div className="flex items-center justify-end gap-2 pt-2">
          <button
            type="button"
            disabled={submitting}
            onClick={onCancel}
            className="px-3.5 py-1.5 rounded-lg text-[12px] font-medium glass-subtle cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={handleSubmit}
            className="px-3.5 py-1.5 rounded-lg text-[12px] font-medium cursor-pointer"
            style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
          >
            {submitting ? "Applying..." : "Block"}
          </button>
        </div>
      </div>
    </div>
  );
}
