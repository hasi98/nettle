// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { secondsUntilTomorrow } from "../utils/firewall";

export interface RelatedAppExe {
  app_id: number | null;
  name: string;
  exe_path: string;
  reason: string;
}

export type BlockDirectionChoice = "out" | "in" | "both";
export type BlockDurationChoice = "forever" | "1h" | "tomorrow";

export function BlockConfirmModal({
  appId,
  appName,
  exePath,
  initialDirection = "both",
  onCancel,
  onConfirm,
}: {
  appId?: number;
  appName: string;
  exePath: string;
  initialDirection?: BlockDirectionChoice;
  onCancel: () => void;
  onConfirm: (
    direction: BlockDirectionChoice,
    duration: "forever" | number,
    selectedHelpers: RelatedAppExe[],
  ) => Promise<void>;
}) {
  const [direction, setDirection] = useState<BlockDirectionChoice>(initialDirection);
  const [showAdvanced, setShowAdvanced] = useState(initialDirection !== "both");
  const [duration, setDuration] = useState<BlockDurationChoice>("forever");
  const [related, setRelated] = useState<RelatedAppExe[]>([]);
  const [checkedExes, setCheckedExes] = useState<Record<string, boolean>>({});
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!appId || appId <= 0) return;
    let cancelled = false;
    invoke<RelatedAppExe[]>("get_related_apps", { appId })
      .then((list) => {
        if (cancelled) return;
        const helpers = list ?? [];
        setRelated(helpers);
        const init: Record<string, boolean> = {};
        for (const h of helpers) {
          init[h.exe_path] = true;
        }
        setCheckedExes(init);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [appId]);

  const handleSubmit = async () => {
    setSubmitting(true);
    setError(null);
    const durVal: "forever" | number =
      duration === "forever" ? "forever" : duration === "1h" ? 3600 : secondsUntilTomorrow();
    const selectedHelpers = related.filter((h) => checkedExes[h.exe_path]);
    try {
      await onConfirm(direction, durVal, selectedHelpers);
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
      <div className="glass-card rounded-2xl max-w-md w-full max-h-full overflow-y-auto p-5 flex flex-col gap-4 [&>*]:shrink-0">
        <div>
          <h3 className="text-[16px] font-semibold">Block {appName}?</h3>
          <p className="text-[12px] mt-1" style={{ color: "var(--text-secondary)" }}>
            Blocking <span className="font-mono break-all">{exePath}</span>. Other copies of this
            app (such as separate installs or updaters) are separate.
          </p>
        </div>

        <div className="flex flex-col gap-1.5 text-[12px]">
          <div className="flex items-center justify-between">
            <span style={{ color: "var(--text-secondary)" }}>
              Direction:{" "}
              <strong style={{ color: "var(--text-primary)" }}>
                {direction === "both"
                  ? "Inbound & Outbound"
                  : direction === "out"
                    ? "Outbound only"
                    : "Inbound only"}
              </strong>
            </span>
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="text-[11px] underline cursor-pointer"
              style={{ color: "var(--text-secondary)" }}
            >
              {showAdvanced ? "Hide advanced" : "Advanced"}
            </button>
          </div>
          {showAdvanced && (
            <div className="grid grid-cols-3 gap-1.5">
              {(
                [
                  { id: "both", label: "Both" },
                  { id: "out", label: "Outbound" },
                  { id: "in", label: "Inbound" },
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
          )}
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

        {related.length > 0 && (
          <div className="flex flex-col gap-1.5 text-[11px]">
            <span style={{ color: "var(--text-secondary)" }}>
              Related helper executables found ({related.length})
            </span>
            <div className="glass-subtle rounded-lg p-2 max-h-28 overflow-y-auto flex flex-col gap-1">
              {related.map((h) => (
                <label
                  key={h.exe_path}
                  title={h.exe_path}
                  className="flex items-center justify-between gap-2 cursor-pointer py-0.5"
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <input
                      type="checkbox"
                      checked={Boolean(checkedExes[h.exe_path])}
                      onChange={() =>
                        setCheckedExes((prev) => ({
                          ...prev,
                          [h.exe_path]: !prev[h.exe_path],
                        }))
                      }
                      className="accent-[var(--accent)] shrink-0"
                    />
                    <span className="truncate font-medium">{h.name}</span>
                  </span>
                  <span
                    className="text-[9px] px-1.5 py-0.5 rounded shrink-0"
                    style={{
                      backgroundColor: "var(--glass-bg)",
                      color: "var(--text-secondary)",
                    }}
                  >
                    {h.reason === "child_process" ? "child process" : "same folder"}
                  </span>
                </label>
              ))}
            </div>
          </div>
        )}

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
