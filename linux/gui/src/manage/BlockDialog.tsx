// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react";
import { request } from "../api";
import { Modal, Segments } from "../ui";
import { secondsUntilTomorrow, type Direction } from "./logic";
import { Failure, useAction } from "./parts";

type Choice = "both" | Direction;
type Time = "always" | "30m" | "1h" | "tomorrow";

const WAYS: Record<Choice, string> = { both: "Inbound & Outbound", out: "Outbound only", in: "Inbound only" };

export function BlockDialog({ app, blocked, way, onClose, onDone }: {
  app: { name: string; exe_path: string }; blocked: Direction[]; /** The direction that was clicked. */ way?: Direction;
  onClose: () => void; onDone: (text: string) => void;
}) {
  const [choice, setChoice] = useState<Choice>(way ? (blocked.length ? "both" : way) : blocked.length === 1 ? blocked[0] : "both");
  const [advanced, setAdvanced] = useState(false);
  const [time, setTime] = useState<Time>("always");
  const { busy, error, run } = useAction();

  const block = async () => {
    const directions: Direction[] = choice === "both" ? ["in", "out"] : [choice];
    const seconds = time === "always" ? null : time === "30m" ? 1800 : time === "1h" ? 3600 : secondsUntilTomorrow();
    const done = await run("block", () => request("block", { app: app.exe_path, directions, seconds, replace: true }));
    if (done) onDone(`${blocked.length ? "Changed the block of" : "Blocked"} ${app.name}.`);
  };

  return <Modal title={blocked.length ? `Change the block of ${app.name}` : `Block ${app.name}?`} onClose={onClose}>
    <form className="mg-form" onSubmit={(e) => { e.preventDefault(); void block(); }}>
      <p className="mg-hint">Blocking <code>{app.exe_path}</code>. Other copies of this app (such as separate installs) are separate, and
        everything that this file runs is blocked too: blocking python3 blocks every Python script.</p>
      <div className="mg-field">
        <div className="mg-between"><span>Direction: <strong>{WAYS[choice]}</strong></span>
          <button type="button" className="mg-link" aria-expanded={advanced} onClick={() => setAdvanced(!advanced)}>{advanced ? "Hide advanced" : "Advanced"}</button></div>
        {advanced && <div className="mg-wide"><Segments value={choice} onChange={setChoice} label="Direction"
          options={[{ value: "both", label: "Both" }, { value: "out", label: "Outbound" }, { value: "in", label: "Inbound" }]} /></div>}
        {blocked.length > 0 && <small>This replaces the block it has now, also its duration.</small>}
      </div>
      <div className="mg-field"><span>Duration</span>
        <div className="mg-wide"><Segments value={time} onChange={setTime} label="Duration"
          options={[{ value: "always", label: "Until I unblock" }, { value: "30m", label: "30 min" }, { value: "1h", label: "1 hour" }, { value: "tomorrow", label: "Until tomorrow" }]} /></div>
      </div>
      <Failure error={error} />
      <div className="mg-actions">
        <button type="button" className="mg-button" onClick={onClose}>Cancel</button>
        <button type="submit" className="mg-button mg-danger" disabled={busy !== null}>{busy ? "Applying..." : blocked.length ? "Save" : "Block"}</button>
      </div>
    </form>
  </Modal>;
}
