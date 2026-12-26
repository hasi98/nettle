// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import type { ExportTable } from "../utils/exportTables";

export function ExportButton({ kind, table, disabled }: {
  kind: "usage" | "connections";
  table: () => ExportTable;
  disabled: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ error?: string } | null>(null);
  useEffect(() => {
    if (!result || result.error) return;
    const timer = setTimeout(() => setResult(null), 10000);
    return () => clearTimeout(timer);
  }, [result]);

  const save = async () => {
    setBusy(true);
    setResult(null);
    try {
      if (await invoke<boolean>("export_csv", { kind, ...table() })) setResult({});
    } catch (e) {
      setResult({ error: String(e) });
    }
    setBusy(false);
  };

  return (
    <div className="relative">
      <button
        type="button"
        disabled={disabled || busy}
        onClick={() => void save()}
        title={disabled ? "Nothing to export" : "Save as a CSV file for Excel and other spreadsheets"}
        className="px-2.5 py-1 rounded text-[11px] font-medium glass-subtle cursor-pointer disabled:opacity-40 disabled:cursor-default"
      >
        Export
      </button>
      {result && (
        <div
          role={result.error ? "alert" : "status"}
          className="absolute right-0 top-8 z-30 glass-card rounded-md px-3 py-2 shadow-xl flex items-center gap-3 text-[11px] w-max max-w-[320px]"
          style={{ backgroundColor: "var(--chart-surface)" }}
        >
          <span style={{ color: result.error ? "var(--status-err)" : "var(--text-primary)" }}>{result.error ?? "Saved"}</span>
          {!result.error && (
            <button
              type="button"
              onClick={() => void invoke("show_export").then(() => setResult(null), e => setResult({ error: String(e) }))}
              className="font-medium underline cursor-pointer whitespace-nowrap"
              style={{ color: "var(--accent-text)" }}
            >
              Show in folder
            </button>
          )}
          <button type="button" aria-label="Dismiss" onClick={() => setResult(null)} className="cursor-pointer" style={{ color: "var(--text-secondary)" }}>✕</button>
        </div>
      )}
    </div>
  );
}
