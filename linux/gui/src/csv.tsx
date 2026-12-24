// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke, isTauri } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";

export type Cell = string | number | null | undefined;

/** Quotes what needs it, and keeps a spreadsheet from running a name from outside as a formula. */
function field(value: Cell): string {
  if (typeof value === "number") return String(value);
  const text = /^[\s]*[=+\-@\t\r]/.test(value ?? "") ? `'${value}` : value ?? "";
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export const toCsv = (rows: ReadonlyArray<readonly Cell[]>): string => rows.map((row) => row.map(field).join(",")).join("\r\n") + "\r\n";

/** 2026-12-24T14:03:09Z, which every tool can read. */
export const csvTime = (ts: number): string => new Date(ts * 1000).toISOString().replace(".000Z", "Z");

async function save(name: string, text: string): Promise<boolean> {
  if (isTauri()) return invoke<boolean>("save_csv", { name, text });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  link.download = name;
  link.click();
  URL.revokeObjectURL(link.href);
  return true;
}

/** Copy and save buttons for the rows that are on screen. */
export function CsvButtons({ name, rows, disabled }: { name: string; rows: () => Cell[][]; disabled: boolean }) {
  const [said, setSaid] = useState("");
  useEffect(() => {
    if (!said) return;
    const timer = setTimeout(() => setSaid(""), 4000);
    return () => clearTimeout(timer);
  }, [said]);
  const failed = (error: unknown) => setSaid(typeof error === "string" ? error : "That did not work.");
  const copy = () => navigator.clipboard.writeText(toCsv(rows())).then(() => setSaid("Copied"), failed);
  const file = () => save(`nettle-${name}.csv`, toCsv(rows())).then((saved) => setSaid(saved ? "Saved" : ""), failed);
  return (
    <span className="nt-csv">
      <span role="status">{said}</span>
      <button type="button" className="nt-btn" disabled={disabled} onClick={() => void copy()}>Copy CSV</button>
      <button type="button" className="nt-btn" disabled={disabled} onClick={() => void file()}>Save CSV</button>
    </span>
  );
}
