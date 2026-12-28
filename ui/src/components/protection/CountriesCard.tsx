// SPDX-License-Identifier: GPL-3.0-or-later

import { useMemo, useState } from "react";
import { formatTime } from "../../utils/format";
import { CountryFlag } from "../CountryFlag";
import { Choice, Confirm, Dialog, Icon, useAction } from "../remote/ui";
import { AppNames, AppsDialog } from "./AppsDialog";
import {
  byName, countriesProblem, countriesStatus, countriesWarning, COUNTRY_CODES, countryName, plain, toCodes, toSelection, type Countries, type Selection,
} from "./logic";
import { Card, useChange, type ProtectionPlace } from "./Card";
import type { Part } from "./useProtection";

const MAX_CHIPS = 40;

export function CountriesCard({ part, place }: { part: Part<Countries>; place: ProtectionPlace }) {
  const { api, canChange, computer } = place;
  const data = part.data;
  const { busy, failed, setFailed, change } = useChange(part.reload);
  /** `turnOn`: opened by the switch. */
  const [open, setOpen] = useState<{ kind: "countries"; turnOn: boolean } | { kind: "apps" | "warn" } | null>(null);
  const selection = useMemo(() => toSelection(data?.codes ?? []), [data?.codes]);
  const warning = countriesWarning(selection);
  const close = () => setOpen(null);

  const toggle = () => {
    if (!data) return;
    setFailed("");
    if (data.enabled) return void change(() => api.setCountries(false, data.codes, data.except_apps));
    if (!data.codes.length) return setOpen({ kind: "countries", turnOn: true });
    if (warning) return setOpen({ kind: "warn" });
    void change(() => api.setCountries(true, data.codes, data.except_apps));
  };
  const remove = (code: string) => {
    if (!data) return;
    const codes = data.codes.filter(c => c !== code);
    void change(() => api.setCountries(data.enabled && codes.length > 0, codes, data.except_apps));
  };

  return (
    <Card title="Blocked countries" about="Blocks all connections to and from the countries you choose." part={part} on={data?.enabled ?? false}
      status={data && countriesStatus(data)} busy={busy} failed={failed} canChange={canChange} onToggle={toggle}>
      {data && <>
        {data.codes.length > 0 && (
          <ul className="pt-chips" aria-label={selection.only ? "Allowed countries" : "Blocked countries"}>
            {selection.only && <li className="pt-label">Allowed:</li>}
            {selection.codes.slice(0, MAX_CHIPS).map(code => (
              <li key={code} className="pt-chip"><CountryFlag code={code} showCode={false} />{countryName(code)}
                {canChange && !selection.only && <button type="button" disabled={busy} aria-label={`Do not block ${countryName(code)}`} onClick={() => remove(code)}>✕</button>}</li>
            ))}
            {selection.codes.length > MAX_CHIPS && <li className="pt-label">and {selection.codes.length - MAX_CHIPS} more</li>}
          </ul>
        )}
        {canChange && <div><button type="button" className="rm-btn" disabled={busy} onClick={() => setOpen({ kind: "countries", turnOn: false })}>Choose countries</button></div>}
        <div className="pt-row">
          <p><b>Not blocked for:</b> <AppNames paths={data.except_apps} place={place} none="no exceptions" /></p>
          {canChange && <button type="button" className="rm-btn" disabled={busy} aria-label="Choose programs that are not blocked" onClick={() => setOpen({ kind: "apps" })}>Choose programs</button>}
        </div>
        {data.enabled && <div className="pt-today">
          <h3>Blocked today</h3>
          {data.blocked_today.length ? (
            <ul className="pt-scroll">
              {data.blocked_today.map(b => (
                <li key={b.code}><CountryFlag code={b.code} showCode={false} /><span>{countryName(b.code)}</span>
                  <small>{b.count.toLocaleString()} {b.count === 1 ? "try" : "tries"}{b.last_app && <>, last by {b.last_app}</>}{b.last_time && ` at ${formatTime(b.last_time)}`}</small></li>
              ))}
            </ul>
          ) : <p>Nothing yet.</p>}
        </div>}
        {data.data_date && <small>Country data from {new Date(data.data_date * 1000).toLocaleDateString(undefined, { dateStyle: "medium" })}. An address without a known country is not blocked.</small>}
      </>}
      {data && open?.kind === "countries" && <CountryDialog before={selection} works={data.enabled} turnOn={open.turnOn} computer={computer} onClose={close}
        onSave={async codes => { await api.setCountries(data.enabled || open.turnOn, codes, data.except_apps); part.reload(); }} />}
      {data && open?.kind === "apps" && <AppsDialog title="Programs that are not blocked" about="These programs may connect to all countries. Everything else about them stays as it is."
        chosen={data.except_apps} place={place} onClose={close} onSave={async apps => { await api.setCountries(data.enabled, data.codes, apps); part.reload(); }} />}
      {data && open?.kind === "warn" && (
        <Confirm title={`Block countries${computer === null ? "" : ` on ${computer}`}?`} action="Turn on" onClose={close}
          onConfirm={() => api.setCountries(true, data.codes, data.except_apps)} onDone={() => { close(); part.reload(); }}>
          <span className="pt-lines"><span>{countriesStatus({ ...data, enabled: true }).text}</span><span>{warning}</span><span>You can turn this off again with the same switch.</span></span>
        </Confirm>
      )}
    </Card>
  );
}

function CountryDialog({ before, works, turnOn, computer, onSave, onClose }: {
  before: Selection; works: boolean; turnOn: boolean; computer: string | null; onSave: (codes: string[]) => Promise<unknown>; onClose: () => void;
}) {
  // The list behind the dialog refreshes. The form stays as it was opened.
  const [first] = useState(before.codes);
  const [selection, setSelection] = useState(before);
  const [search, setSearch] = useState("");
  const { busy, error, setError, run } = useAction();
  const { only, codes } = selection;
  const set = (next: Partial<Selection>) => { setSelection({ ...selection, ...next }); setError(""); };
  const all = useMemo(() => [...first, ...byName(COUNTRY_CODES.filter(c => !first.includes(c)))], [first]);
  const query = search.trim().toLowerCase();
  const found = all.filter(c => `${countryName(c)}\n${c}`.toLowerCase().includes(query));
  const warning = codes.length || only ? countriesWarning(selection) : null;
  const save = () => {
    const problem = countriesProblem(selection);
    // Without any country this is only off.
    if (problem && !(!only && !codes.length && !turnOn && !works)) return setError(problem);
    void run(() => onSave(toCodes(selection)), onClose);
  };
  return (
    <Dialog wide title={`Choose countries${computer === null ? "" : ` on ${computer}`}`} onClose={onClose}>
      <form className="ar-form pt-countries" onSubmit={e => { e.preventDefault(); save(); }}>
        <div className="pt-row">
          <Choice label="What to do with the chosen countries" value={only ? "only" : "block"} onChange={id => set({ only: id === "only" })}
            options={[{ id: "block", label: "Block these countries" }, { id: "only", label: "Allow only these countries" }]} />
          <label className="rm-search"><Icon path="M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6" size={13} />
            <input type="search" data-focus aria-label="Search countries" placeholder="Search countries…" autoComplete="off" spellCheck={false}
              value={search} onChange={e => setSearch(e.target.value)} onKeyDown={e => { if (e.key === "Enter") e.preventDefault(); }} /></label>
        </div>
        <ul className="pt-list" aria-label="Countries">
          {found.map(code => (
            <li key={code}><label>
              <input type="checkbox" checked={codes.includes(code)} onChange={e => set({ codes: e.target.checked ? [...codes, code] : codes.filter(c => c !== code) })} />
              <CountryFlag code={code} showCode={false} /><span>{countryName(code)}</span>
            </label></li>
          ))}
          {!found.length && <li className="ar-nothing">No country matches your search.</li>}
        </ul>
        <div className="pt-below">
          {warning && <p className="pt-warning">{warning}</p>}
          {error && <p role="alert" className="rm-error">{plain(error)}</p>}
        </div>
        <div className="rm-actions">
          <span className="rm-first" aria-live="polite">{codes.length ? `${codes.length} chosen` : "No country chosen"}{!works && !turnOn && ". Blocking is off and stays off."}</span>
          <button type="button" className="rm-btn" onClick={onClose}>Cancel</button>
          <button className="rm-btn rm-primary" disabled={busy}>{busy ? "Saving…" : turnOn ? "Save and turn on" : "Save"}</button>
        </div>
      </form>
    </Dialog>
  );
}
