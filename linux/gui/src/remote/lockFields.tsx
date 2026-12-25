// SPDX-License-Identifier: GPL-3.0-or-later

import { useId } from "react";
import { MAX_PASSCODE, MIN_PASSCODE } from "./logic";
import { Choice } from "./ui";

function PasscodeField({ label, value, onChange }: { label: string; value: string; onChange: (text: string) => void }) {
  const id = useId();
  return (
    <div className="rm-field">
      <label htmlFor={id}>{label}</label>
      <input id={id} type="password" autoComplete="new-password" spellCheck={false} maxLength={MAX_PASSCODE * 2} value={value} onChange={e => onChange(e.target.value)} />
    </div>
  );
}

export interface NewPasscode { passcode: string; again: string }
export const NO_PASSCODE: NewPasscode = { passcode: "", again: "" };

export function NewPasscodeFields({ value, onChange }: { value: NewPasscode; onChange: (value: NewPasscode) => void }) {
  return (
    <div className="rm-columns">
      <PasscodeField label={`New passcode (${MIN_PASSCODE} or more)`} value={value.passcode} onChange={passcode => onChange({ ...value, passcode })} />
      <PasscodeField label="Type it again" value={value.again} onChange={again => onChange({ ...value, again })} />
    </div>
  );
}

export type Opens = "admin" | "passcode";

/** How the lock opens on the PC that is locked. */
export function OpensWith({ value, onChange }: { value: Opens; onChange: (value: Opens) => void }) {
  return (
    <Choice<Opens> look="cards" label="How it opens" value={value} onChange={onChange} options={[
      { id: "admin", label: <span className="rm-names"><strong>Windows administrator</strong><small>Someone enters the password of an administrator account.</small></span> },
      { id: "passcode", label: <span className="rm-names"><strong>Custom passcode</strong><small>You choose one for Nettle. An administrator still works too.</small></span> },
    ]} />
  );
}
