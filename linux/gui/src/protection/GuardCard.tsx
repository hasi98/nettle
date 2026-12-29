// SPDX-License-Identifier: GPL-3.0-or-later

import { useRef, useState } from "react";
import { Confirm } from "../remote/ui";
import { AppNames, AppsDialog } from "./AppsDialog";
import { adapterChoices, guardDraft, guardEffects, guardStatus, pickAdapter, sameDraft, type GuardDraft, type VpnGuard } from "./logic";
import { Card, useChange, type ProtectionPlace } from "./Card";
import type { Part } from "./useProtection";

export function GuardCard({ part, place }: { part: Part<VpnGuard>; place: ProtectionPlace }) {
  const { api, canChange, computer } = place;
  const guard = part.data;
  const { busy, failed, setFailed, change } = useChange(part.reload);
  /** What was changed and not saved. Null shows the saved values, also when they change elsewhere. */
  const [form, setForm] = useState<GuardDraft | null>(null);
  const [open, setOpen] = useState<"programs" | "confirm" | null>(null);
  const select = useRef<HTMLSelectElement>(null);
  const draft = form ?? (guard && guardDraft(guard));
  const set = (next: GuardDraft) => { setFailed(""); setForm(guard && sameDraft(next, guard) ? null : next); };

  const askToUse = () => {
    if (!draft?.adapter) {
      setFailed("Choose the network adapter of your VPN first.");
      return select.current?.focus();
    }
    setFailed("");
    setOpen("confirm");
  };
  const toggle = () => {
    if (guard?.enabled) void change(() => api.setGuard(false, guardDraft(guard)));
    else askToUse();
  };
  const save = () => {
    if (guard?.enabled) askToUse();
    else if (draft) void change(() => api.setGuard(false, draft)).then(ok => { if (ok) setForm(null); });
  };
  const choices = guard ? adapterChoices(guard) : [];

  return (
    <Card title="VPN guard" about="Uses the internet only through your VPN. When the VPN drops, nothing gets out." part={part} on={guard?.enabled ?? false}
      status={guard && guardStatus(guard)} busy={busy} failed={failed} canChange={canChange} onToggle={toggle}>
      {guard && draft && (canChange ? <>
        <div className="rm-field pt-adapter">
          <label htmlFor="pt-adapter">Network adapter of the VPN</label>
          <select id="pt-adapter" ref={select} value={draft.adapter} disabled={busy} onChange={e => set(pickAdapter(draft, e.target.value, guard.adapters))}>
            {!draft.adapter && <option value="">Choose an adapter</option>}
            {choices.map(a => <option key={a.id} value={a.id}>{a.label}</option>)}
          </select>
          <small>Not in the list? Connect the VPN once, then look again.</small>
        </div>
        <div className="pt-row">
          <p><b>VPN program:</b> <AppNames paths={draft.programs} place={place} none="none chosen" /></p>
          <button type="button" className="rm-btn" disabled={busy} aria-label="Choose the programs of the VPN" onClick={() => setOpen("programs")}>Choose programs</button>
        </div>
        <label className="rm-switch pt-lan">
          <input type="checkbox" role="switch" checked={draft.allow_lan} disabled={busy} onChange={e => set({ ...draft, allow_lan: e.target.checked })} />
          <span><strong>Allow the local network</strong><small>Printers, shared folders and other devices nearby stay reachable.</small></span>
        </label>
        {form && <div className="ar-actions">
          <button type="button" className="rm-btn" disabled={busy} onClick={() => { setForm(null); setFailed(""); }}>Undo changes</button>
          <button type="button" className="rm-btn rm-primary" disabled={busy} onClick={save}>Save</button>
        </div>}
      </> : (
        <dl className="pt-facts">
          <div><dt>Network adapter</dt><dd>{guard.adapter_name || "None chosen"}</dd></div>
          <div><dt>VPN program</dt><dd><AppNames paths={guard.programs} place={place} none="None chosen" /></dd></div>
          <div><dt>Local network</dt><dd>{guard.allow_lan ? "Allowed" : "Blocked"}</dd></div>
        </dl>
      ))}
      {draft && open === "programs" && <AppsDialog title="Programs of the VPN" about="These programs may use any network, so that the VPN can connect. Choose only the VPN itself."
        chosen={draft.programs} place={place} onClose={() => setOpen(null)} onSave={async programs => set({ ...draft, programs })} />}
      {guard && draft && open === "confirm" && (
        <Confirm title={guard.enabled ? "Change the VPN guard?" : `Turn on the VPN guard${computer === null ? "" : ` on ${computer}`}?`} action={guard.enabled ? "Save" : "Turn on"} onClose={() => setOpen(null)}
          onConfirm={() => api.setGuard(true, draft)} onDone={() => { setOpen(null); setForm(null); part.reload(); }}>
          <span className="pt-lines">{guardEffects(draft, guard).map(line => <span key={line}>{line}</span>)}
            {place.server && <span>SSH connections to that computer keep working.</span>}<span>You can turn this off again with the same switch.</span></span>
        </Confirm>
      )}
    </Card>
  );
}
