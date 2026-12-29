// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useId, useRef, useState } from "react";
import "../remote/remote.css";
import { Icon } from "../remote/ui";
import { setPriorities, type Modes, type Priorities } from "../../modesApi";
import { hasSpeeds, modesStatus, priorityStatus, settingsOf } from "./modeLogic";
import { ModesCard } from "./ModesCard";
import { PrioritiesCard } from "./PrioritiesCard";
import "../rules/rules.css";
import { Toggle } from "../rules/RulesView";
import { AskCard } from "./AskCard";
import { useChange, type Feature, type ProtectionPlace } from "./Card";
import { CountriesCard } from "./CountriesCard";
import { GuardCard } from "./GuardCard";
import { askStatus, countriesReady, countriesStatus, guardStatus, outdatedHelp, sitesChange, sitesReady, sitesStatus, type PartId, type Status } from "./logic";
import { SitesCard } from "./SitesCard";
import "./protection.css";
import type { Part, Protection } from "./useProtection";

/** Escape belongs to an open dialog or menu first, and to a field with text in it. */
function staysHere(e: KeyboardEvent): boolean {
  const at = e.target;
  return e.defaultPrevented || document.querySelector("dialog[open],[aria-modal=true]") !== null
    || (at instanceof HTMLElement && at.closest("[role=menu]") !== null)
    || ((at instanceof HTMLTextAreaElement || at instanceof HTMLSelectElement || (at instanceof HTMLInputElement && at.type !== "checkbox")) && at.value !== "");
}

/** Tiles first, then one part at a time. A new `show` opens that part, or the tiles. */
export function ProtectionView({ protection, place, show, local }: {
  protection: Protection; place: ProtectionPlace; show?: { part: PartId | null };
  local?: { modes: Part<Modes>; priorities: Part<Priorities> };
}) {
  const { ask, sites, countries, guard } = protection;
  const { api, os } = place;
  const [open, setOpen] = useState<PartId | null>(show?.part ?? null);
  useEffect(() => setOpen(show?.part ?? null), [show]);

  const root = useRef<HTMLDivElement>(null);
  /** The element that gets the focus after a click here. */
  const next = useRef("");
  useEffect(() => {
    if (next.current) root.current?.querySelector<HTMLElement>(next.current)?.focus();
    next.current = "";
  }, [open]);
  const enter = (part: PartId) => { next.current = ".pt-back"; setOpen(part); };
  const back = () => { next.current = `[data-part=${open}]`; setOpen(null); };
  const leave = useRef(back);
  leave.current = back;
  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => {
      if ((e.key === "Escape" || e.key === "BrowserBack" || (e.key === "ArrowLeft" && e.altKey)) && !staysHere(e)) { e.preventDefault(); leave.current(); }
    };
    // The back button of a mouse.
    const mouse = (e: MouseEvent) => { if (e.button === 3 && !document.querySelector("dialog[open]")) { e.preventDefault(); leave.current(); } };
    document.addEventListener("keydown", key);
    document.addEventListener("mouseup", mouse);
    return () => { document.removeEventListener("keydown", key); document.removeEventListener("mouseup", mouse); };
  }, [open]);

  if (ask.outdated || countries.outdated || guard.outdated) {
    const help = outdatedHelp(place.computer, os);
    return <div className="ar"><div className="ar-empty"><strong>{help.title}</strong><p>{help.text}</p></div></div>;
  }
  if (open) return (
    <div className="ar pt" ref={root}>
      <button type="button" className="rm-btn pt-back" title="Back (Esc)" onClick={back}><Icon path="M15 5l-7 7 7 7" size={13} />All of Protection</button>
      {open === "modes" && local ? <ModesCard part={local.modes} place={place} priorities={local.priorities} onSpeeds={() => enter("priorities")} />
        : open === "priorities" && local ? <PrioritiesCard part={local.priorities} place={place} reloadModes={local.modes.reload} />
        : open === "sites" ? <SitesCard part={sites} place={place} /> : open === "countries" ? <CountriesCard part={countries} place={place} />
        : open === "ask" ? <AskCard part={ask} place={place} /> : <GuardCard part={guard} place={place} />}
    </div>
  );
  return (
    <div className="ar pt" ref={root}>
      <ul className="pt-tiles" data-local={!!local || undefined} aria-label="Parts of Protection">
        <Tile id="sites" title="Websites & ads" about="Blocks ads and trackers, and the websites you choose." icon="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM5.6 5.6l12.8 12.8" part={sites} place={place} onOpen={enter}
          status={sitesStatus} on={s => s.enabled} ready={s => sitesReady(sitesChange(s))} set={async on => api.setSites({ ...sitesChange(await api.sites()), enabled: on })} />
        <Tile id="countries" title="Countries" about="Blocks connections to and from the countries you choose." icon="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM3 12h18M12 3c2.5 2.6 3.6 5.6 3.6 9s-1.1 6.4-3.6 9c-2.5-2.6-3.6-5.6-3.6-9S9.5 5.6 12 3Z" part={countries} place={place} onOpen={enter}
          status={countriesStatus} on={c => c.enabled} ready={countriesReady} set={(on, c) => api.setCountries(on, c.codes, c.except_apps)} />
        <Tile id="ask" title="Ask before connecting" about="A new program cannot use the internet until you allow it." icon="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18ZM9.4 9.300a2.7 2.7 0 1 1 3.9 2.500c-.9.5-1.3 1-1.3 1.900M12 17v.01" part={ask} place={place} onOpen={enter}
          status={askStatus} on={a => a.on} ready={() => true} set={on => api.setAsk(on)} />
        <Tile id="guard" title="VPN guard" about="Uses the internet only through your VPN." icon="M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5zM12 15v2" part={guard} place={place} onOpen={enter}
          status={guardStatus} on={g => g.enabled} ready={() => false} set={async () => {}} />
        {local && <>
          <Tile id="modes" title="Modes" about="Switch to Gaming, Work or Hotspot by hand or automatically." icon="M4 6h5m4 0h7M4 12h10m4 0h2M4 18h2m4 0h10M9 4h4v4H9zM14 10h4v4h-4zM6 16h4v4H6z"
            part={local.modes} place={place} onOpen={enter} status={modesStatus} on={m => !!m.active} ready={() => false} set={async () => {}} />
          <Tile id="priorities" title="Speed priorities" about="Let background programs give way to games and calls." icon="M3 18a10 10 0 1 1 18 0M12 15l5-6M6 14h1M8 9l1 1M12 7v1M17 14h1"
            part={local.priorities} place={place} onOpen={enter} status={priorityStatus} on={p => p.enabled}
            ready={p => !local.priorities.problem && (p.enabled || hasSpeeds(p))} set={(enabled, p) => setPriorities({ ...settingsOf(p), enabled })} />
        </>}
      </ul>
    </div>
  );
}

/** A click anywhere opens the part. `ready` tells whether the switch works without a choice first. */
function Tile<T extends Feature>({ id, title, about, icon, part, place, onOpen, status, on, ready, set }: {
  id: PartId; title: string; about: string; icon: string; part: Part<T>; place: ProtectionPlace; onOpen: (id: PartId) => void;
  status: (data: T) => Status; on: (data: T) => boolean; ready: (data: T) => boolean; set: (on: boolean, data: T) => Promise<unknown>;
}) {
  const { data, problem, outdated, reload } = part;
  const { busy, failed, change } = useChange(reload);
  const text = useId();
  const state: Status = data ? status(data) : { text: outdated ? "Needs a newer Nettle." : problem ? "Could not load this." : "Loading…", tone: problem && !outdated ? "bad" : "off" };
  return (
    <li className="ar-card pt-tile" data-tone={state.tone}>
      <i aria-hidden="true"><Icon path={icon} size={20} /></i>
      <div id={text}>
        <button type="button" data-part={id} aria-describedby={text} onClick={() => onOpen(id)}>{title}<Icon path="M9 5l7 7-7 7" size={12} /></button>
        <p>{about}</p>
        <p className="ar-now" data-on={state.tone === "on" || undefined} data-bad={state.tone === "bad" || undefined}>{state.text}</p>
        {failed && <p role="alert" className="rm-error">{failed}</p>}
      </div>
      {data && place.canChange && ready(data) && <Toggle label={title} on={on(data)} busy={busy || (!data.available && !on(data))} onChange={() => void change(() => set(!on(data), data))} />}
    </li>
  );
}
