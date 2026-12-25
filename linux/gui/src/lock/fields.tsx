// SPDX-License-Identifier: GPL-3.0-or-later

import { useId } from "react";
import type { RemoteHello } from "../remoteTypes";
import { plain, splitCommand } from "../remote/logic";
import { Choice, Command } from "../remote/ui";
import { MAX_PASSCODE, MIN_PASSCODE } from "./logic";

export function PasscodeField({ label, value, onChange, isNew = false, focus = false, bad = false, disabled = false }: {
  label: string; value: string; onChange: (text: string) => void; isNew?: boolean; focus?: boolean; bad?: boolean; disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="rm-field">
      <label htmlFor={id}>{label}</label>
      <input id={id} type="password" data-focus={focus ? "" : undefined} autoComplete={isNew ? "new-password" : "off"} spellCheck={false}
        maxLength={MAX_PASSCODE * 2} aria-invalid={bad || undefined} disabled={disabled} value={value} onChange={e => onChange(e.target.value)} />
    </div>
  );
}

export interface NewPasscode { passcode: string; again: string }
export const NO_PASSCODE: NewPasscode = { passcode: "", again: "" };

export function NewPasscodeFields({ value, onChange, focus }: { value: NewPasscode; onChange: (value: NewPasscode) => void; focus?: boolean }) {
  return (
    <div className="rm-columns">
      <PasscodeField isNew focus={focus} label={`New passcode (${MIN_PASSCODE} or more)`} value={value.passcode} onChange={passcode => onChange({ ...value, passcode })} />
      <PasscodeField isNew label="Type it again" value={value.again} onChange={again => onChange({ ...value, again })} />
    </div>
  );
}

/** What went wrong. Without a password window of the desktop, the message ends with a command. */
export function Problem({ text }: { text: string }) {
  const { message, command } = splitCommand(text);
  if (!command) return <p role="alert" className="rm-error">{plain(text)}</p>;
  return <div role="alert" className="lock-problem"><p className="rm-error">{message}</p><Command text={command} /></div>;
}

export type Opens = "admin" | "passcode";

/** How the lock opens on the PC that is locked. */
export function OpensWith({ value, onChange, os }: { value: Opens; onChange: (value: Opens) => void; os: RemoteHello["os"] }) {
  const [admin, how] = os === "windows"
    ? ["Windows administrator", "Someone enters the password of an administrator account."]
    : ["Administrator", "Someone enters the password of an account that can use sudo."];
  return (
    <Choice<Opens> look="cards" label="How it opens" value={value} onChange={onChange} options={[
      { id: "admin", label: <span className="rm-names"><strong>{admin}</strong><small>{how}</small></span> },
      { id: "passcode", label: <span className="rm-names"><strong>Custom passcode</strong><small>You choose one for Nettle. An administrator still works too.</small></span> },
    ]} />
  );
}
