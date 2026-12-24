// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react";
import { request } from "../api";
import { Modal, Segments } from "../ui";
import { secondsUntilTomorrow, type Direction } from "./logic";
import { Failure, useAction } from "./parts";

type Choice = "both" | Direction;
type Time = "always" | "30m" | "1h" | "tomorrow";

const MEANING: Record<Choice, string> = {
  both: "The program cannot reach other computers, and they cannot reach it.",
  in: "Other computers cannot reach the program. It can still open connections itself.",
  out: "The program cannot open connections. Other computers can still reach it.",
};

export function BlockDialog({ app, blocked, onClose, onDone }: {
  app: { name: string; exe_path: string }; blocked: Direction[]; onClose: () => void; onDone: (text: string) => void;
}) {
  const [choice, setChoice] = useState<Choice>(blocked.length === 1 ? blocked[0] : "both");
  const [time, setTime] = useState<Time>("always");
  const { busy, error, run } = useAction();

  const block = async () => {
    const directions: Direction[] = choice === "both" ? ["in", "out"] : [choice];
    const seconds = time === "always" ? null : time === "30m" ? 1800 : time === "1h" ? 3600 : secondsUntilTomorrow();
    const done = await run("block", () => request("block", { app: app.exe_path, directions, seconds, replace: true }));
    if (done) onDone(`${blocked.length ? "Changed the block of" : "Blocked"} ${app.name}.`);
  };

  return <Modal title={`${blocked.length ? "Change the block of" : "Block"} ${app.name}`} onClose={onClose}>
    <form className="mg-form" onSubmit={(e) => { e.preventDefault(); void block(); }}>
      <code className="mg-path">{app.exe_path}</code>
      <div className="mg-field"><span>What to block</span>
        <Segments value={choice} onChange={setChoice} label="What to block"
          options={[{ value: "both", label: "Both" }, { value: "in", label: "Incoming" }, { value: "out", label: "Outgoing" }]} />
        <small>{MEANING[choice]}</small>
      </div>
      <div className="mg-field"><span>For how long</span>
        <Segments value={time} onChange={setTime} label="For how long"
          options={[{ value: "always", label: "Until unblocked" }, { value: "30m", label: "30 minutes" }, { value: "1h", label: "1 hour" }, { value: "tomorrow", label: "Until tomorrow" }]} />
      </div>
      <p className="mg-hint">
        A rule applies to the program file: blocking python3 blocks every Python script.
        Traffic inside this computer is never blocked.
      </p>
      <Failure error={error} />
      <div className="mg-actions">
        <button type="button" className="mg-button" onClick={onClose}>Cancel</button>
        <button type="submit" className="mg-button mg-danger" disabled={busy !== null}>{busy ? "Blocking..." : blocked.length ? "Save" : "Block"}</button>
      </div>
    </form>
  </Modal>;
}
