// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { Dialog, useAction } from "../remote/ui";
import { AppPicker } from "../rules/RuleDialog";
import { fileName, isFullPath, MAX_APPS, plain } from "./logic";
import type { ProtectionPlace } from "./Card";

const NOT_RELATED = { related: async () => [] };

export function AppsDialog({ title, about, chosen, place, onSave, onClose, allowed, action = "Save" }: {
  allowed?: (path: string) => boolean; action?: string;
  title: string; about: string; chosen: string[]; place: ProtectionPlace; onSave: (paths: string[]) => Promise<unknown>; onClose: () => void;
}) {
  const [apps, setApps] = useState(chosen);
  const { busy, error, setError, run } = useAction();
  const save = () => (apps.length > MAX_APPS ? setError(`Choose at most ${MAX_APPS} programs.`) : void run(() => onSave(apps), onClose));
  const example = place.os === "windows" ? "C:\\Folder\\program.exe" : "/usr/bin/program";
  return (
    <Dialog title={title} onClose={onClose}>
      <form className="ar-form" onSubmit={e => { e.preventDefault(); save(); }}>
        <p>{about}</p>
        <fieldset className="ar-what pt-picker">
          <AppPicker place={{ ...place, apps: allowed ? place.apps.filter(a => allowed(a.path)) : place.apps, api: NOT_RELATED }} chosen={apps} nameOf={fileName} onNames={() => {}} onChange={change => { setApps(change); setError(""); }}
            isTyped={typed => isFullPath(typed, place.os) && (!allowed || allowed(typed))} hint={` For another program, type its full path, like ${example}`} />
        </fieldset>
        {error && <p role="alert" className="rm-error">{plain(error)}</p>}
        <div className="rm-actions">
          <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
          <button className="rm-btn rm-primary" disabled={busy}>{busy ? "Saving…" : action}</button>
        </div>
      </form>
    </Dialog>
  );
}

/** Chosen programs in one line each, with their names if Nettle knows them. */
export function AppNames({ paths, place, none }: { paths: string[]; place: ProtectionPlace; none: string }) {
  if (!paths.length) return <span className="rm-muted">{none}</span>;
  const names = paths.map(path => place.apps.find(a => a.path.toLowerCase() === path.toLowerCase())?.name ?? fileName(path));
  return <span className="pt-names" title={paths.map(plain).join("\n")}>{names.length > 4 ? `${names.slice(0, 3).join(", ")} and ${names.length - 3} more` : names.join(", ")}</span>;
}
