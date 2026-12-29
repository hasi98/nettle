// SPDX-License-Identifier: GPL-3.0-or-later

import { useState, type ReactNode } from "react";
import type { ProtectionApi } from "../remoteApi";
import type { PickableApp } from "../rules/RuleDialog";
import { Toggle } from "../rules/RulesView";
import type { Os, Status } from "./logic";
import { messageOf, type Part } from "./useProtection";

export interface ProtectionPlace {
  api: ProtectionApi;
  /** The name of the other computer, or null for this PC. */
  computer: string | null;
  os: Os;
  canChange: boolean;
  apps: PickableApp[];
  icon: (name: string, path: string) => ReactNode;
  /** New questions show no notification, because the user turned these off. */
  quiet?: boolean;
  /** Reached over SSH. Often nobody is at its screen. */
  server?: boolean;
  /** Only programs that Nettle there knows can be chosen, not a typed path. */
  knownOnly?: boolean;
}

/** Changes one feature, and says when that did not work. */
export function useChange(reload: () => void) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const change = async (action: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setFailed("");
    try {
      await action();
      return true;
    } catch (e) {
      setFailed(messageOf(e));
      return false;
    } finally {
      setBusy(false);
      reload();
    }
  };
  return { busy, failed, setFailed, change };
}

interface Feature { available: boolean; error: string | null }

/** The frame of a feature: what it does, its switch and its state. */
export function Card<T extends Feature>({ title, about, part, on, status, busy, failed, canChange, onToggle, children }: {
  title: string; about: string; part: Part<T>; on: boolean; status: Status | null; busy: boolean; failed: string; canChange: boolean;
  onToggle: () => void; children?: ReactNode;
}) {
  const { data, problem, reload } = part;
  return (
    <section className="ar-card" aria-label={title}>
      <header className="ar-head">
        <div><h2>{title}</h2><p>{about}</p></div>
        {data && (canChange ? <Toggle label={title} on={on} busy={busy || (!data.available && !on)} onChange={onToggle} />
          : <span className="ar-fixed">{on ? "On" : "Off"}</span>)}
      </header>
      {!data && (problem
        ? <div className="pt-row"><p role="alert" className="rm-error">Could not load this. {problem}</p><button type="button" className="rm-btn" onClick={reload}>Try again</button></div>
        : <p role="status">Loading…</p>)}
      {data && problem && <p className="rm-error" role="status">Could not refresh. {problem}</p>}
      {failed && <p role="alert" className="rm-error">{failed}</p>}
      {status && <p className="ar-now" role="status" data-on={status.tone === "on" || undefined} data-bad={status.tone === "bad" || undefined}>{status.text}</p>}
      {data?.error && <p className="rm-error">{data.error}</p>}
      {data && children}
    </section>
  );
}
