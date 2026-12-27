// SPDX-License-Identifier: GPL-3.0-or-later

import { clockText, hourText, minutes, unitLabel, type SpeedFields, type SpeedUnit } from "./logic";

/** Download and upload, each a number and a unit. */
export function SpeedInputs({ id, value, binary, disabled, invalid, onChange }: {
  id: string; value: SpeedFields; binary: boolean; disabled?: boolean; invalid?: boolean; onChange: (value: SpeedFields) => void;
}) {
  const field = (way: "down" | "up", label: string) => (
    <div className="rm-field">
      <label htmlFor={`${id}-${way}`}>{label}</label>
      <div className="rm-speed">
        <input id={`${id}-${way}`} inputMode="decimal" autoComplete="off" placeholder="No limit" maxLength={12} disabled={disabled}
          aria-invalid={invalid || undefined} value={value[way].text} onChange={e => onChange({ ...value, [way]: { ...value[way], text: e.target.value } })} />
        <select aria-label={`${label} unit`} disabled={disabled} value={value[way].unit}
          onChange={e => onChange({ ...value, [way]: { ...value[way], unit: e.target.value as SpeedUnit } })}>
          <option value="K">{unitLabel("K", binary)}</option>
          <option value="M">{unitLabel("M", binary)}</option>
        </select>
      </div>
    </div>
  );
  return <>{field("down", "Download")}{field("up", "Upload")}</>;
}

const two = (n: number) => String(n).padStart(2, "0");

/** A time of day as "HH:MM", chosen from two lists, in the 12 or 24 hour style of this PC. */
export function TimeField({ label, value, onChange }: { label: string; value: string; onChange: (time: string) => void }) {
  const at = minutes(value) ?? 0;
  const [hour, minute] = [Math.floor(at / 60), at % 60];
  // A rule made elsewhere can start at any minute.
  const choices = [...new Set([...Array.from({ length: 12 }, (_, i) => i * 5), minute])].sort((a, b) => a - b);
  return (
    <div className="rm-field" role="group" aria-label={`${label} ${clockText(at)}`}>
      <span aria-hidden="true">{label}</span>
      <div className="ar-time">
        <select aria-label={`${label}, hour`} value={hour} onChange={e => onChange(`${two(Number(e.target.value))}:${two(minute)}`)}>
          {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{hourText(h)}</option>)}
        </select>
        <select aria-label={`${label}, minutes`} value={minute} onChange={e => onChange(`${two(hour)}:${two(Number(e.target.value))}`)}>
          {choices.map(m => <option key={m} value={m}>{two(m)}</option>)}
        </select>
      </div>
    </div>
  );
}
