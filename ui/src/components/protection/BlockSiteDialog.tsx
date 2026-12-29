// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useState } from "react";
import "../remote/remote.css";
import { Dialog, useAction } from "../remote/ui";
import type { ProtectionPlace } from "./Card";
import { alsoTurnsOn, blockSite, checkText, isOutdated, shownHost, siteChoices, sitesChange, sitesStatus, undoBlock, type SiteDecision, type Sites, type SitesChange } from "./logic";
import "./protection.css";
import { sitesOutdated } from "./SitesCard";
import { messageOf } from "./useProtection";

/** Blocks the website of a connection, and takes that back. */
export function BlockSiteDialog({ host, place: { api, computer, os }, onClose }: { host: string; place: Pick<ProtectionPlace, "api" | "computer" | "os">; onClose: () => void }) {
  const [names] = useState(() => siteChoices(host));
  const [name, setName] = useState(names[0]);
  const [sites, setSites] = useState<Sites | null>(null);
  const [found, setFound] = useState<SiteDecision | null>(null);
  const [problem, setProblem] = useState("");
  const [turn, setTurn] = useState(0);
  /** What was saved before the website was blocked. Set while that can be undone. */
  const [before, setBefore] = useState<SitesChange | null>(null);
  const [undone, setUndone] = useState(false);
  const { busy, error, run, reset } = useAction();

  useEffect(() => {
    let gone = false;
    setProblem("");
    setFound(null);
    void Promise.all([api.sites(), api.checkSite(name)]).then(([now, check]) => { if (!gone) { setSites(now); setFound(check); } }, e => { if (!gone) setProblem(messageOf(e)); });
    return () => { gone = true; };
  }, [name, turn]);

  const block = () => {
    let now: SitesChange;
    void run(async () => { now = sitesChange(await api.sites()); await api.setSites(blockSite(now, name)); }, () => { reset(); setUndone(false); setBefore(now); });
  };
  const undo = () => void run(async () => api.setSites(undoBlock(sitesChange(await api.sites()), before!, name)), () => { reset(); setBefore(null); setUndone(true); setTurn(n => n + 1); });

  const where = computer === null ? "" : ` on ${computer}`;
  if (before) return (
    <Dialog key="done" title={`Blocked${where}`} onClose={onClose}>
      <p role="status"><b>{shownHost(name)}</b> is blocked. Restart the browser if a page still opens. You find it in Protection, under Websites &amp; ads.</p>
      {error && <p role="alert" className="rm-error">{error}</p>}
      <div className="rm-actions">
        <button type="button" className="rm-btn" disabled={busy} onClick={undo}>Undo</button>
        <button type="button" className="rm-btn rm-primary" data-focus onClick={onClose}>Close</button>
      </div>
    </Dialog>
  );
  if (isOutdated(problem)) {
    const help = sitesOutdated(computer, os);
    return <Dialog key="old" title={help.title} onClose={onClose}><p>{help.text}</p><div className="rm-actions"><button type="button" className="rm-btn" data-focus onClick={onClose}>Close</button></div></Dialog>;
  }
  const others = sites && alsoTurnsOn(sites);
  return (
    <Dialog key="ask" title={`Block this website${where}?`} onClose={onClose}>
      {undone && <p role="status" className="pt-undone">Undone. Nettle works as before.</p>}
      {names.length > 1 ? (
        <fieldset className="pt-which"><legend>Blocked for all programs:</legend>
          {names.map((n, i) => (
            <label key={n}><input type="radio" name="site" checked={n === name} data-focus={n === name || undefined} disabled={busy} onChange={() => { setName(n); setUndone(false); }} />
              <span><strong>{shownHost(n)}</strong><small>{i ? "The whole website, with everything that belongs to it" : "Only this name, and names below it"}</small></span></label>
          ))}
        </fieldset>
      ) : <p><b>{shownHost(name)}</b> is blocked for all programs, with everything that belongs to it.</p>}
      <p>Pages and apps that use it can stop working or look broken.</p>
      {sites && !sites.enabled && <p className="pt-warning">Blocking websites is off now. This turns it on{others && `, also for what you chose before: ${others}`}.</p>}
      {sites && !sites.available && <p className="rm-error">{sites.error ?? sitesStatus(sites).text}</p>}
      {found?.blocked && sites && <p role="status">{checkText(found, sites).text}</p>}
      {problem && <p role="alert" className="rm-error">Could not load this. {problem} <button type="button" className="rm-link" onClick={() => setTurn(n => n + 1)}>Try again</button></p>}
      {error && <p role="alert" className="rm-error">{error}</p>}
      <div className="rm-actions">
        <button type="button" className="rm-btn" data-focus={names.length < 2 || undefined} onClick={onClose}>Cancel</button>
        <button type="button" className="rm-btn rm-primary" disabled={busy || !sites?.available || !found || found.blocked} onClick={block}>{busy ? "Please wait…" : "Block"}</button>
      </div>
    </Dialog>
  );
}
