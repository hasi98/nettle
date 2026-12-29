// SPDX-License-Identifier: GPL-3.0-or-later

import { useState } from "react";
import { formatTime } from "../../utils/format";
import { Toggle } from "../rules/RulesView";
import { Card, useChange, type ProtectionPlace } from "./Card";
import {
  adLists, ADS, addSites, alsoTurnsOn, canAllow, checkText, listStatus, NO_SITE, outdatedHelp, ownChoice, readTyped, reasonText, refusedText, setAds, shownHost, sitesChange, sitesReady, sitesStatus,
  type BlockedSite, type BlockList, type Os, type SiteDecision, type Sites, type SitesChange, type SiteSide, type TypedSites,
} from "./logic";
import { messageOf, type Part } from "./useProtection";

const MAX_REFUSED = 5;
const RESTART = "Restart the browser if a page still opens.";
const dayText = (at: number) => new Date(at * 1000).toLocaleDateString(undefined, { dateStyle: "medium" });

export const sitesOutdated = (computer: string | null, os: Os) => outdatedHelp(computer, os, "Blocking websites");

export function SitesCard({ part, place }: { part: Part<Sites>; place: ProtectionPlace }) {
  const { api, canChange, computer, os } = place;
  const { data } = part;
  const { busy, failed, setFailed, change } = useChange(part.reload);
  const [typed, setTyped] = useState("");
  const [refused, setRefused] = useState<TypedSites["refused"]>([]);
  const [notice, setNotice] = useState("");
  const [checked, setChecked] = useState<SiteDecision | null>(null);
  const [more, setMore] = useState<boolean | null>(null);

  if (part.outdated) {
    const help = sitesOutdated(computer, os);
    return <section className="ar-card" aria-label="Websites & ads"><h2>Websites &amp; ads</h2><p><b>{help.title}.</b> {help.text}</p></section>;
  }

  const clear = () => { setNotice(""); setFailed(""); setRefused([]); setChecked(null); };
  /** Starts from what is saved now, because another window or computer can have changed it. */
  const edit = (next: (now: SitesChange) => SitesChange) => { clear(); return change(async () => api.setSites(next(sitesChange(await api.sites())))); };
  const put = async (side: SiteSide, names: string[]) => {
    let on = false;
    const ok = await edit(now => {
      const next = addSites(now, side, names);
      // The first website that someone blocks works at once. Later, off means off.
      on = now.enabled || (side === "blocked" && !sitesReady(now));
      return { ...next, enabled: on };
    });
    const what = names.length > 3 ? `${names.length} websites` : names.map(n => shownHost(n)).join(", ");
    if (ok) setNotice(`${side === "blocked" ? "Blocked" : "Allowed"}: ${what}. ${!on ? "Blocking websites is off, so this has no effect yet." : side === "blocked" ? RESTART : "Load the page again."}`);
    return ok;
  };
  const blockAds = async (on: boolean) => {
    const others = data && alsoTurnsOn({ ...data, lists: data.lists.filter(l => l.id !== ADS) });
    if (await edit(now => setAds(now, on)) && on && others) setNotice(`Blocking websites is on again, also for what you chose before: ${others}.`);
  };
  const add = async (side: SiteSide) => {
    const { names, refused } = readTyped(typed);
    clear();
    if (names.length && !(await put(side, names))) return;
    // What was not understood stays in the field.
    if (names.length) setTyped(refused.map(r => r.text).join("\n"));
    setRefused(refused);
    if (!names.length && !refused.length) setFailed(NO_SITE);
  };
  const check = async () => {
    const { names, refused } = readTyped(typed);
    clear();
    if (names.length + refused.length !== 1) return setFailed(names.length ? "Check one website at a time." : NO_SITE);
    if (refused.length) return setRefused(refused);
    try { setChecked(await api.checkSite(names[0])); } catch (e) { setFailed(messageOf(e)); }
  };

  const adsList = data?.lists.find(l => l.id === ADS);
  const adsOn = data ? adLists(data) : [];
  const others = data?.lists.filter(l => l.id !== ADS) ?? [];
  const othersOn = others.filter(l => l.on).length;
  const by = (l: BlockList) => <>By {l.url ? <a className="rm-link" href={l.url} target="_blank" rel="noreferrer" title={l.url}>{l.author || new URL(l.url).hostname}</a> : l.author || "an unknown author"}{l.licence && `, licence ${l.licence}`}</>;
  const state = (l: BlockList) => { const { text, tone } = listStatus(l, dayText); return l.on && <small className={tone === "bad" ? "rm-error" : undefined}>{text}</small>; };

  return (
    <Card title="Websites & ads" about={`Blocks websites, ads and trackers for all programs on ${computer === null ? "this" : "that"} computer.`} part={part} on={data?.enabled ?? false}
      status={data && sitesStatus(data)} busy={busy} failed={failed} canChange={canChange} hasSwitch={!!data && (data.enabled || sitesReady(sitesChange(data)))} onToggle={() => void edit(now => ({ ...now, enabled: !data!.enabled }))}>
      {data && <>
        {adsList && <div className="pt-ads">
          {canChange ? <label className="rm-switch">
            <input type="checkbox" role="switch" checked={data.enabled && adsOn.length > 0} disabled={busy || (!data.available && !data.enabled)} onChange={e => void blockAds(e.target.checked)} />
            <span><strong>Block ads and trackers</strong><small>In all programs, with a list that is downloaded and kept up to date.</small></span>
          </label> : <strong>Ads and trackers: {data.enabled && adsOn.length ? "blocked" : "not blocked"}</strong>}
          {adsOn.length > 0 && !adsList.on && <small>With the list {adsOn.map(l => `“${l.name}”`).join(" and ")}.</small>}
          {state(adsList)}
          <small>{by(adsList)}</small>
        </div>}
        {data.note && <p>{data.note}</p>}
        <form className="pt-site" onSubmit={e => { e.preventDefault(); void (canChange ? add("blocked") : check()); }}>
          <textarea aria-label={canChange ? "Websites to block, allow or check" : "Website to check"} placeholder={canChange ? "youtube.com, or paste one or more links" : "Is a website blocked?"} rows={Math.min(5, typed.split("\n").length)}
            autoComplete="off" spellCheck={false} aria-invalid={refused.length > 0 || undefined} value={typed} onChange={e => { setTyped(e.target.value); clear(); }}
            onKeyDown={e => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); e.currentTarget.form?.requestSubmit(); } }} />
          <div className="ar-actions">
            {canChange && <button className="rm-btn rm-primary" disabled={busy}>Block</button>}
            {canChange && <button type="button" className="rm-btn" disabled={busy} onClick={() => void add("allowed")}>Allow</button>}
            <button type={canChange ? "button" : "submit"} className="rm-btn" disabled={busy} title="Tells whether a website is blocked, and by what" onClick={canChange ? () => void check() : undefined}>Check</button>
          </div>
        </form>
        <div role="status" className="pt-told">
          {notice && <p className="pt-good">{notice}</p>}
          {checked && <p className="pt-row"><span className={checked.blocked ? "rm-error" : "pt-good"}>{checkText(checked, data).text}</span>
            {canChange && canAllow(checked) && <button type="button" className="rm-btn" disabled={busy} onClick={() => void put("allowed", readTyped(checked.name).names)}>Allow</button>}</p>}
          {refused.length > 0 && <ul className="rm-error" aria-label="Not added">
            {refused.slice(0, MAX_REFUSED).map(r => <li key={r.text}>{refusedText(r)}</li>)}
            {refused.length > MAX_REFUSED && <li>And {refused.length - MAX_REFUSED} more that are not websites.</li>}
          </ul>}
        </div>
        <Names label="Blocked" names={data.blocked} busy={busy} onRemove={canChange ? name => void edit(now => ({ ...now, blocked: now.blocked.filter(n => n !== name) })) : null} />
        <Names label="Allowed" names={data.allowed} busy={busy} onRemove={canChange ? name => void edit(now => ({ ...now, allowed: now.allowed.filter(n => n !== name) })) : null} />
        <Names label="On a schedule now" names={data.scheduled} busy={busy} onRemove={null} />

        <div className="pt-halves">
          <div className="pt-part">
            <details className="pt-answers" open={more ?? othersOn > 0} onToggle={e => setMore(e.currentTarget.open)}>
              <summary>More lists ({othersOn ? `${othersOn} on` : others.length})</summary>
              <ul className="pt-lists">
                {others.map(l => (
                  <li key={l.id}>
                    {canChange ? <Toggle label={l.name} on={l.on} busy={busy}
                      onChange={() => void edit(now => ({ ...now, lists: l.on ? now.lists.filter(id => id !== l.id) : [...now.lists, l.id] }))} /> : <span className="rm-muted">{l.on ? "On" : "Off"}</span>}
                    <div><strong>{l.name}</strong><small>{by(l)}</small>{state(l)}</div>
                  </li>
                ))}
              </ul>
            </details>
            <small>Turning a list on downloads it, and then once a day when it changed. The server it comes from sees the internet address of {computer === null ? "this" : "that"} computer, as with any website.</small>
            {canChange ? <label className="rm-switch">
              <input type="checkbox" role="switch" checked={data.block_encrypted_dns} disabled={busy} onChange={e => { const on = e.target.checked; void edit(now => ({ ...now, block_encrypted_dns: on })); }} />
              <span><strong>Block encrypted DNS in browsers</strong><small>With their own encrypted DNS, browsers can look up websites past Nettle.</small></span>
            </label> : <p>Encrypted DNS in browsers: {data.block_encrypted_dns ? "blocked" : "not blocked"}</p>}
          </div>
          <Recent sites={data} canChange={canChange} busy={busy} onAllow={name => void put("allowed", readTyped(name).names)} />
        </div>
        <small>Most ads and trackers are blocked, but not those that come from the same address as the content, such as on YouTube, on Facebook or in search results. An empty space can stay where an ad was. A browser extension can remove more.</small>
      </>}
    </Card>
  );
}

function Names({ label, names, busy, onRemove }: { label: string; names: string[]; busy: boolean; onRemove: ((name: string) => void) | null }) {
  if (!names.length) return null;
  return (
    <ul className="pt-chips pt-names-list" aria-label={`${label} websites`}>
      <li className="pt-label">{label}:</li>
      {[...names].sort().map(name => (
        <li key={name} className="pt-chip" title={name}><span>{shownHost(name)}</span>
          {onRemove && <button type="button" disabled={busy} aria-label={`Remove ${name} from the list: ${label}`} onClick={() => onRemove(name)}>✕</button>}</li>
      ))}
    </ul>
  );
}

function Recent({ sites, canChange, busy, onAllow }: { sites: Sites; canChange: boolean; busy: boolean; onAllow: (name: string) => void }) {
  /** The rows as they were when the pointer or the focus came. A row that moves would get a click meant for another one. */
  const [held, setHeld] = useState<BlockedSite[] | null>(null);
  const rows = held ?? sites.recent;
  const hold = () => setHeld(old => old ?? sites.recent);
  return (
    <div className="pt-part">
      <h3>Blocked just now</h3>
      {rows.length ? (
        <ul className="pt-scroll pt-recent" tabIndex={0} aria-label="Names that were blocked" onPointerEnter={hold} onPointerLeave={e => { if (!e.currentTarget.contains(document.activeElement)) setHeld(null); }}
          onFocus={hold} onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) setHeld(null); }}>
          {rows.map(r => (
            <li key={r.name}>
              <div><span title={r.name}>{shownHost(r.name)}</span>
                <small>{[reasonText(r, sites.lists), `${r.count.toLocaleString()} ${r.count === 1 ? "try" : "tries"}`, r.last && formatTime(r.last)].filter(Boolean).join(", ")}</small></div>
              {ownChoice(r.name, sites) === "allowed" ? <small>Allowed now</small>
                : canChange && canAllow(r) && <button type="button" className="rm-btn" disabled={busy} aria-label={`Allow ${r.name}`} onClick={() => onAllow(r.name)}>Allow</button>}
            </li>
          ))}
        </ul>
      ) : <p>{sites.enabled || sites.scheduled.length ? "Nothing yet." : "Nothing. Blocking websites is off."}</p>}
      <small>Only kept in memory, until Nettle or the computer restarts.</small>
    </div>
  );
}
