// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke, isTauri } from "@tauri-apps/api/core";
import { useCallback, useEffect, useState } from "react";
import type { FirewallPreset, FwRuleRow, PolicyCheck, PolicyCheckItem, PresetProgram } from "../types";

const preview = import.meta.env.DEV && !isTauri() && new URLSearchParams(location.search).has("preview");

const PRESET_TEXT: Record<string, { name: string; about: string; breaks: string }> = {
  "windows-tools": {
    name: "Windows tools often misused by malware",
    about: "These tools come with Windows and can download files or connect to the internet. Malware uses them because they look trusted.",
    breaks: "Some installers, help files and administrator scripts use these tools to download things.",
  },
  "script-hosts": {
    name: "Windows script hosts",
    about: "Windows Script Host runs script files (.vbs, .js). Blocking it stops those scripts from using the network.",
    breaks: "Some company login scripts and older installers need it.",
  },
};
const SOURCE_URL = "https://lolbas-project.github.io";
const STATE_LABEL = { off: "Off", on: "On", partial: "Partly on" };
const PROGRAM_LABEL: Record<PresetProgram["status"], string> = {
  open: "Not blocked",
  blocked: "Blocked by this preset",
  own_rule: "Blocked by your own rule",
  conflict: "Your own rule allows it",
};
const PROFILES = [["domain", "Domain network"], ["private", "Private network"], ["public", "Public network"]] as const;
const STATUS: Record<PolicyCheckItem["status"], [string, string]> = {
  pass: ["Pass", "var(--status-ok)"],
  fail: ["Fail", "var(--status-err)"],
  unknown: ["Unknown", "var(--status-warn)"],
  manual: ["Check yourself", "var(--status-warn)"],
  not_applicable: ["Not applicable", "var(--text-secondary)"],
};
const muted = { color: "var(--text-secondary)" };
const button = "px-3 py-1 rounded-lg text-[12px] font-medium cursor-pointer whitespace-nowrap disabled:opacity-50";
const primary = { backgroundColor: "var(--accent)", color: "var(--on-accent)" };

/** An older service does not know these addresses. */
const explain = (error: unknown) => String(error).includes("404 Not Found")
  ? "The monitoring service needs updating before this page works. Install the newest version of Nettle."
  : String(error);

export function FirewallPresetsView({ rules, onChanged }: { rules: FwRuleRow[]; onChanged: () => void }) {
  const [presets, setPresets] = useState<FirewallPreset[] | null>(null);
  const [check, setCheck] = useState<PolicyCheck | null>(null);
  const [presetError, setPresetError] = useState<string | null>(null);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<{ id: string; text: string } | null>(null);
  const [confirm, setConfirm] = useState<FirewallPreset | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState("");

  const loadPresets = useCallback(async () => {
    if (import.meta.env.DEV && preview) {
      setPresets((await import("../samplePresets")).samplePresets);
      return;
    }
    try {
      setPresets(await invoke<FirewallPreset[]>("get_firewall_presets"));
      setPresetError(null);
    } catch (e) {
      setPresetError(explain(e));
    }
  }, []);

  const loadCheck = useCallback(async () => {
    if (import.meta.env.DEV && preview) {
      setCheck((await import("../samplePresets")).samplePolicyCheck);
      return;
    }
    setCheck(null);
    setCheckError(null);
    try {
      setCheck(await invoke<PolicyCheck>("get_firewall_policy_check"));
    } catch (e) {
      setCheckError(explain(e));
    }
  }, []);

  // `rules` changes when a rule is added or removed anywhere, so the states stay correct.
  useEffect(() => { void loadPresets(); }, [loadPresets, rules]);
  useEffect(() => { void loadCheck(); }, [loadCheck]);

  const setEnabled = async (id: string, enabled: boolean) => {
    setBusy(true);
    setActionError(null);
    try {
      await invoke("set_firewall_preset", { id, enabled });
    } catch (e) {
      setActionError({ id, text: explain(e) });
    }
    setConfirm(null);
    await loadPresets();
    onChanged();
    setBusy(false);
  };

  const copy = async (item: PolicyCheckItem) => {
    try {
      await navigator.clipboard.writeText(item.fix!.command);
      setCopied(item.id);
    } catch {
      setCopied("");
    }
  };

  const counted = check?.items.filter((i) => i.status === "pass" || i.status === "fail" || i.status === "unknown") ?? [];
  const count = (status: PolicyCheckItem["status"]) => check?.items.filter((i) => i.status === status).length ?? 0;
  const adding = confirm?.programs.filter((p) => p.status === "open") ?? [];
  const kept = confirm?.programs.filter((p) => p.status === "own_rule" || p.status === "conflict") ?? [];

  return (
    <div className="p-3.5 flex flex-col gap-3 text-[12px]">
      <section className="flex flex-col gap-2">
        <div>
          <h2 className="text-[14px] font-semibold">Block presets</h2>
          <p style={muted}>
            Ready-made block rules for outgoing connections. They are normal Nettle rules and also show under Rules &amp; Log.
            The programs were picked from the public{" "}
            <a href={SOURCE_URL} target="_blank" rel="noreferrer" className="underline">LOLBAS project</a> list.
          </p>
        </div>
        {presetError && <p role="alert" style={{ color: "var(--status-err)" }}>{presetError}</p>}
        {!presets && !presetError && <p style={muted}>Loading presets…</p>}
        <div className="grid gap-2 lg:grid-cols-2 items-start">
          {presets?.map((preset) => {
            const text = PRESET_TEXT[preset.id] ?? { name: preset.id, about: "", breaks: "" };
            const open = preset.programs.some((p) => p.status === "open");
            const conflicts = preset.programs.filter((p) => p.status === "conflict").length;
            return (
              <article key={preset.id} className="glass-subtle rounded-lg p-3 flex flex-col gap-2 min-w-0">
                <div className="flex items-start justify-between gap-3">
                  <h3 className="text-[13px] font-semibold">
                    {text.name}
                    <span className="ml-2 text-[11px] font-medium" style={{ color: preset.state === "on" ? "var(--status-ok)" : preset.state === "partial" ? "var(--status-warn)" : "var(--text-secondary)" }}>
                      {STATE_LABEL[preset.state]}
                    </span>
                  </h3>
                  <div className="flex gap-1.5 shrink-0">
                    {(preset.state === "off" || (preset.state === "partial" && open)) && (
                      <button type="button" className={button} style={primary} disabled={busy || preset.programs.length === 0}
                        onClick={() => setConfirm(preset)}>
                        {preset.state === "off" ? "Turn on" : "Add missing"}
                      </button>
                    )}
                    {preset.state !== "off" && (
                      <button type="button" className={`${button} glass-subtle`} disabled={busy}
                        onClick={() => void setEnabled(preset.id, false)}>Turn off</button>
                    )}
                  </div>
                </div>
                <p>{text.about}</p>
                <p style={muted}><strong>What may stop working:</strong> {text.breaks}</p>
                {conflicts > 0 && (
                  <p style={{ color: "var(--status-warn)" }}>
                    Your own rules keep {conflicts} of these programs unblocked. Nettle does not change your rules.
                  </p>
                )}
                {actionError?.id === preset.id && <p role="alert" style={{ color: "var(--status-err)" }}>{actionError.text}</p>}
                <details>
                  <summary className="cursor-pointer">
                    Programs ({preset.programs.length}) ·{" "}
                    <a href={SOURCE_URL} target="_blank" rel="noreferrer" className="underline">Source: LOLBAS</a>
                  </summary>
                  <ul className="mt-1.5 flex flex-col gap-1">
                    {preset.programs.map((p) => (
                      <li key={p.path} className="flex justify-between gap-3">
                        <span className="font-mono break-all">{p.path}</span>
                        <span className="shrink-0" style={muted}>{PROGRAM_LABEL[p.status]}</span>
                      </li>
                    ))}
                    {preset.programs.length === 0 && <li style={muted}>None of these programs is on this PC.</li>}
                  </ul>
                </details>
              </article>
            );
          })}
        </div>
      </section>

      <section className="flex flex-col gap-2 border-t pt-3" style={{ borderColor: "var(--glass-border)" }}>
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-[14px] font-semibold">Windows Firewall check</h2>
            <p style={muted}>
              Compares your Windows Firewall settings with the public DISA STIG “Microsoft Windows Defender Firewall with
              Advanced Security”, Version 2 Release 2. Nettle only reads them and changes nothing.
              This checks firewall settings only. It is not a STIG certification.
            </p>
          </div>
          <button type="button" className={`${button} glass-subtle shrink-0`} onClick={() => void loadCheck()}>Check again</button>
        </div>
        {checkError && <p role="alert" style={{ color: "var(--status-err)" }}>{checkError}</p>}
        {!check && !checkError && <p style={muted}>Checking…</p>}
        {check && (
          <p>
            <strong className="text-[14px]">{count("pass")} of {counted.length} checks pass</strong>
            <span style={muted}> · {count("manual")} to check yourself · {count("not_applicable")} not applicable</span>
          </p>
        )}
        {check && PROFILES.map(([profile, label]) => (
          <div key={profile} className="glass-subtle rounded-lg px-3 py-2">
            <h3 className="text-[13px] font-semibold mb-1">{label}</h3>
            {check.items.filter((i) => i.profile === profile).map((item) => (
              <div key={item.id} className="flex gap-3 py-1.5 border-t" style={{ borderColor: "var(--glass-border)" }}>
                <span className="w-24 shrink-0 font-semibold" style={{ color: STATUS[item.status][1] }}>{STATUS[item.status][0]}</span>
                <div className="min-w-0 flex-1 flex flex-col gap-0.5">
                  <span>{item.title} <span className="text-[10px]" style={muted}>{item.id}</span></span>
                  <span style={muted}>
                    {item.current != null && `Now: ${item.current} · `}Expected: {item.expected}
                  </span>
                  {item.note && <span style={muted}>{item.note}</span>}
                  {item.fix && (
                    <>
                      <span>{item.fix.effect}</span>
                      <code className="font-mono break-all select-all">{item.fix.command}</code>
                    </>
                  )}
                </div>
                {item.fix && (
                  <button type="button" className={`${button} glass-subtle shrink-0 self-start`}
                    title="Run it yourself in PowerShell as administrator" onClick={() => void copy(item)}>
                    {copied === item.id ? "Copied" : "Copy fix command"}
                  </button>
                )}
              </div>
            ))}
          </div>
        ))}
        {check && count("fail") > 0 && <p style={muted}>Run a fix command yourself in PowerShell as administrator, then press Check again.</p>}
      </section>

      {confirm && (
        <div role="dialog" aria-modal="true" aria-label="Turn on preset"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-sm p-4">
          <div className="glass-card rounded-2xl max-w-lg w-full max-h-full overflow-y-auto p-5 flex flex-col gap-3 [&>*]:shrink-0">
            <h3 className="text-[16px] font-semibold">Turn on “{PRESET_TEXT[confirm.id]?.name ?? confirm.id}”?</h3>
            {adding.length > 0 ? (
              <>
                <p>Nettle adds {adding.length} outgoing block rule{adding.length === 1 ? "" : "s"} to Windows Firewall, one for each program:</p>
                <ul className="glass-subtle rounded-lg p-2 max-h-48 overflow-y-auto font-mono break-all">
                  {adding.map((p) => <li key={p.path}>{p.path}</li>)}
                </ul>
                <p style={muted}>Open connections of these programs are closed. You can turn the preset off at any time.</p>
              </>
            ) : <p>No new rules are needed.</p>}
            {kept.length > 0 && <p style={muted}>{kept.length} program{kept.length === 1 ? " has" : "s have"} a rule you made. It stays as it is.</p>}
            <div className="flex justify-end gap-2">
              <button type="button" className={`${button} glass-subtle`} disabled={busy} onClick={() => setConfirm(null)}>Cancel</button>
              <button type="button" autoFocus className={button} style={primary} disabled={busy}
                onClick={() => void setEnabled(confirm.id, true)}>{busy ? "Applying…" : "Turn on"}</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
