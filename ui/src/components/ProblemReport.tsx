// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke } from "@tauri-apps/api/core";
import { useState } from "react";

export function ProblemReport() {
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<{ text: string; service: boolean; copied: boolean } | null>(null);
  const [error, setError] = useState("");

  const copy = async () => {
    setBusy(true);
    setError("");
    try {
      const made = await invoke<{ text: string; service: boolean }>("problem_report");
      const copied = await navigator.clipboard.writeText(made.text).then(() => true, () => false);
      setReport({ ...made, copied });
    } catch (e) {
      setError(String(e));
    }
    setBusy(false);
  };

  return (
    <div className="glass-subtle rounded-md p-3 flex flex-col gap-2">
      <div className="font-semibold">Something not working?</div>
      <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
        The problem report describes your setup. It contains no app names, addresses or history.
      </div>
      <div className="flex items-center gap-3">
        <button
          type="button"
          disabled={busy}
          onClick={() => void copy()}
          className="px-3 py-1 rounded text-[11px] font-medium cursor-pointer disabled:opacity-50"
          style={{ backgroundColor: "var(--accent)", color: "var(--on-accent)" }}
        >
          {busy ? "Collecting..." : "Copy problem report"}
        </button>
        <a
          href="https://github.com/hasi98/nettle/issues/new"
          target="_blank"
          rel="noreferrer"
          className="text-[11px] underline"
          style={{ color: "var(--accent-text)" }}
        >
          Report a problem
        </a>
      </div>
      {error && <div role="alert" className="text-[11px]" style={{ color: "var(--status-err)" }}>{error}</div>}
      {report && (
        <>
          <div role="status" className="text-[11px]">
            {report.copied ? "Copied. This is exactly what you will paste:" : "Could not copy. Select the text below and press Ctrl+C."}
            {!report.service && " The Nettle service is not running, so the report has less detail."}
          </div>
          <textarea
            readOnly
            aria-label="Problem report"
            value={report.text}
            rows={10}
            className="w-full shrink-0 resize-none rounded p-2 bg-black/10 font-mono text-[10px] select-text"
            style={{ color: "var(--text-secondary)" }}
          />
        </>
      )}
    </div>
  );
}
