// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react";
import { request } from "../api";
import type { Limit } from "../types";
import { Modal } from "../ui";
import { parseSpeed, speedField, type SpeedUnit } from "./logic";
import { Failure, useAction } from "./parts";

interface Field { text: string; unit: SpeedUnit }

function SpeedInput({ label, value, onChange, focus }: {
  label: string; value: Field; onChange: (value: Field) => void; focus?: boolean;
}) {
  return <div className="mg-field"><span>{label}</span>
    <div className="mg-row">
      <input className="mg-input" inputMode="decimal" data-focus={focus || undefined} aria-label={`${label} speed`} placeholder="No limit" value={value.text}
        onChange={(e) => onChange({ ...value, text: e.target.value })} />
      <select className="mg-input" aria-label={`${label} unit`} value={value.unit}
        onChange={(e) => onChange({ ...value, unit: e.target.value as SpeedUnit })}>
        <option value="KB">KB/s</option><option value="MB">MB/s</option>
      </select>
    </div>
  </div>;
}

export function LimitDialog({ app, limit, onClose, onDone }: {
  app: { name: string; exe_path: string }; limit: Limit | null; onClose: () => void; onDone: (text: string) => void;
}) {
  const [down, setDown] = useState<Field>(() => speedField(limit?.download_bps));
  const [up, setUp] = useState<Field>(() => speedField(limit?.upload_bps));
  const { busy, error, setError, run } = useAction();
  const set = (values: { down: number | null; up: number | null; off: boolean; replace?: boolean }) => request("limit", { app: app.exe_path, ...values });

  const save = async () => {
    const speeds = { down: parseSpeed(down.text, down.unit), up: parseSpeed(up.text, up.unit) };
    if (typeof speeds.down === "string") return setError(`Download: ${speeds.down}`);
    if (typeof speeds.up === "string") return setError(`Upload: ${speeds.up}`);
    const wanted = { down: speeds.down, up: speeds.up, off: false };
    if (wanted.down === null && wanted.up === null) {
      if (!limit) return setError("Enter a download or an upload speed.");
      return remove();
    }
    const done = await run("save", () => set({ ...wanted, replace: true }));
    if (done) onDone(`Limited ${app.name}.`);
  };
  const remove = async () => {
    if (await run("off", () => set({ down: null, up: null, off: true }))) onDone(`Removed the limit of ${app.name}.`);
  };

  return <Modal title={`Limit ${app.name}`} onClose={onClose}>
    <form className="mg-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <code className="mg-path">{app.exe_path}</code>
      <SpeedInput label="Download" value={down} onChange={setDown} focus />
      <SpeedInput label="Upload" value={up} onChange={setUp} />
      <p className="mg-hint">
        Leave a field empty for no limit. A limit applies to the program file: everything that runs from it shares the speed.
        Traffic inside this computer is never limited.
      </p>
      <Failure error={error} />
      <div className="mg-actions">
        {limit && <button type="button" className="mg-button mg-first" disabled={busy !== null} onClick={() => void remove()}>
          {busy === "off" ? "Removing..." : "Remove limit"}</button>}
        <button type="button" className="mg-button" onClick={onClose}>Cancel</button>
        <button type="submit" className="mg-button mg-primary" disabled={busy !== null}>{busy === "save" ? "Saving..." : "Save"}</button>
      </div>
    </form>
  </Modal>;
}
