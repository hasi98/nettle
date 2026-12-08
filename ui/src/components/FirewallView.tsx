// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { useState } from "react";
import type { FirewallStatus, FwLogRow, FwRuleRow } from "../types";
import { AppIcon } from "./AppIcon";

export function FirewallView({
  fwStatus,
  rules,
  logs,
  onRefresh,
}: {
  fwStatus: FirewallStatus | null;
  rules: FwRuleRow[];
  logs: FwLogRow[];
  onRefresh: () => void;
}) {
  const [confirmPanic, setConfirmPanic] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleToggle = async (rule: FwRuleRow) => {
    setError(null);
    try {
      await invoke("set_firewall_rule_enabled", { id: rule.id, enabled: !rule.enabled });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleDelete = async (id: number) => {
    setError(null);
    try {
      await invoke("delete_firewall_rule", { id });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleAdopt = async (winRuleName: string) => {
    setError(null);
    try {
      await invoke("adopt_drift_rule", { winRuleName });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleRemoveDrift = async (winRuleName: string) => {
    setError(null);
    try {
      await invoke("remove_drift_rule", { winRuleName });
      onRefresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const handlePanic = async () => {
    setBusy(true);
    setError(null);
    try {
      await invoke("panic_firewall");
      setConfirmPanic(false);
      onRefresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const hasWarning =
    fwStatus &&
    (!fwStatus.backend_ok ||
      !fwStatus.active_profile_enabled ||
      fwStatus.third_party_firewalls.length > 0 ||
      fwStatus.gp_override ||
      fwStatus.drift.length > 0);

  return (
    <div className="flex flex-col gap-3.5">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h1 className="text-[15px] font-semibold">Firewall</h1>
          <p className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
            Rules are enforced in Windows Firewall under the &quot;Nettle&quot; group. Loopback,
            DNS (53), DHCP (67/68), and Nettle itself are never blocked.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setConfirmPanic(true)}
          className="px-3.5 py-1.5 rounded-xl text-[12px] font-semibold cursor-pointer whitespace-nowrap"
          style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
        >
          Remove all Nettle rules
        </button>
      </div>

      {hasWarning && fwStatus && (
        <div
          className="glass-card rounded-2xl p-4 flex flex-col gap-2"
          style={{ borderColor: "var(--status-warn)" }}
        >
          {!fwStatus.active_profile_enabled && (
            <p className="text-[13px] font-medium" style={{ color: "var(--status-warn)" }}>
              Windows Firewall is OFF for the active profile. Nettle rules will have no effect
              until Windows Firewall is enabled.
            </p>
          )}
          {fwStatus.third_party_firewalls.length > 0 && (
            <p className="text-[13px]" style={{ color: "var(--status-warn)" }}>
              Third-party firewall detected ({fwStatus.third_party_firewalls.join(", ")}). Windows
              Firewall rules may be overridden or inactive.
            </p>
          )}
          {fwStatus.gp_override && (
            <p className="text-[13px]" style={{ color: "var(--status-warn)" }}>
              Group Policy overrides local Windows Firewall rules on this machine.
            </p>
          )}
          {fwStatus.last_error && (
            <p className="text-[13px]" style={{ color: "var(--status-err)" }}>
              Firewall backend error: {fwStatus.last_error}
            </p>
          )}
          {fwStatus.drift.length > 0 && (
            <div className="flex flex-col gap-2 pt-1">
              <p className="text-[13px] font-medium" style={{ color: "var(--status-warn)" }}>
                Rule drift detected ({fwStatus.drift.length} rule(s) in Windows Firewall not in
                Nettle&apos;s database):
              </p>
              {fwStatus.drift.map((d) => (
                <div
                  key={d.win_rule_name}
                  className="glass-subtle rounded-xl px-3.5 py-2 flex items-center justify-between gap-3 text-[12px]"
                >
                  <div className="min-w-0">
                    <div className="font-medium truncate">{d.win_rule_name}</div>
                    <div className="font-mono truncate" style={{ color: "var(--text-secondary)" }}>
                      {d.app_path} ({d.direction} {d.action})
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleAdopt(d.win_rule_name)}
                      className="px-2.5 py-1 rounded-lg glass-subtle cursor-pointer"
                    >
                      Adopt
                    </button>
                    <button
                      type="button"
                      onClick={() => handleRemoveDrift(d.win_rule_name)}
                      className="px-2.5 py-1 rounded-lg cursor-pointer"
                      style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
                    >
                      Remove
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {error && (
        <div
          className="glass-card rounded-xl px-4 py-2.5 text-[12px]"
          style={{ borderColor: "var(--status-err)", color: "var(--status-err)" }}
        >
          {error}
        </div>
      )}

      <section className="glass-card rounded-2xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--glass-border)] flex items-center justify-between">
          <h2 className="text-[14px] font-semibold">Rules ({rules.length})</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[13px]">
            <thead>
              <tr
                className="border-b text-[11px] uppercase tracking-wider"
                style={{ borderColor: "var(--glass-border)", color: "var(--text-secondary)" }}
              >
                <th className="py-2.5 px-5 font-medium">App</th>
                <th className="py-2.5 px-3 font-medium">Direction</th>
                <th className="py-2.5 px-3 font-medium">Action</th>
                <th className="py-2.5 px-3 font-medium">Source</th>
                <th className="py-2.5 px-3 font-medium">Expires</th>
                <th className="py-2.5 px-3 font-medium">Enabled</th>
                <th className="py-2.5 px-5 font-medium text-right">Remove</th>
              </tr>
            </thead>
            <tbody>
              {rules.length === 0 ? (
                <tr>
                  <td
                    colSpan={7}
                    className="py-8 text-center text-[13px]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    No firewall rules configured. Block or allow apps from the Apps tab or alert
                    details.
                  </td>
                </tr>
              ) : (
                rules.map((r) => (
                  <tr
                    key={r.id}
                    className="border-b border-[var(--glass-border)] last:border-b-0"
                  >
                    <td className="py-2.5 px-5">
                      <div className="flex items-center gap-2.5">
                        <AppIcon exePath={r.exe_path} name={r.app_name} size={22} />
                        <div className="min-w-0">
                          <div className="font-medium truncate">
                            {r.app_name}
                            {r.exe_missing && (
                              <span
                                className="ml-2 text-[11px] px-1.5 py-0.5 rounded"
                                style={{
                                  backgroundColor:
                                    "color-mix(in srgb, var(--status-warn) 20%, transparent)",
                                  color: "var(--status-warn)",
                                }}
                              >
                                Exe missing
                              </span>
                            )}
                          </div>
                          <div
                            className="text-[11px] font-mono truncate max-w-[280px]"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {r.exe_path}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="py-2.5 px-3 uppercase text-[12px]">{r.direction}</td>
                    <td className="py-2.5 px-3">
                      <span
                        className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                        style={{
                          backgroundColor:
                            r.action === "block"
                              ? "color-mix(in srgb, var(--status-err) 18%, transparent)"
                              : "color-mix(in srgb, var(--accent) 18%, transparent)",
                          color: r.action === "block" ? "var(--status-err)" : "var(--accent-text)",
                        }}
                      >
                        {r.action}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-[12px]" style={{ color: "var(--text-secondary)" }}>
                      {r.source}
                    </td>
                    <td className="py-2.5 px-3 text-[12px]" style={{ color: "var(--text-secondary)" }}>
                      {r.expires_at ? new Date(r.expires_at * 1000).toLocaleString() : "Forever"}
                    </td>
                    <td className="py-2.5 px-3">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={r.enabled}
                        onClick={() => handleToggle(r)}
                        className="relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full p-0.5 transition-colors"
                        style={{
                          backgroundColor: r.enabled ? "var(--accent)" : "var(--glass-subtle-bg)",
                          border: "1px solid var(--glass-border)",
                        }}
                      >
                        <span
                          className={`inline-block h-4 w-4 rounded-full bg-white shadow transition-transform ${
                            r.enabled ? "translate-x-4" : "translate-x-0"
                          }`}
                        />
                      </button>
                    </td>
                    <td className="py-2.5 px-5 text-right">
                      <button
                        type="button"
                        onClick={() => handleDelete(r.id)}
                        className="px-2.5 py-1 rounded-lg text-[12px] glass-subtle cursor-pointer"
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="glass-card rounded-2xl p-5 flex flex-col gap-3">
        <h2 className="text-[14px] font-semibold">Firewall Change Log</h2>
        {logs.length === 0 ? (
          <p className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
            No firewall changes recorded yet.
          </p>
        ) : (
          <div className="flex flex-col gap-1.5 max-h-60 overflow-y-auto text-[12px]">
            {logs.map((l) => (
              <div
                key={l.id}
                className="glass-subtle rounded-lg px-3 py-1.5 flex items-center justify-between gap-3"
              >
                <span className="truncate">
                  <span className="font-semibold uppercase mr-2">{l.action}</span>
                  <span>{l.detail}</span>
                </span>
                <span className="shrink-0 tabular-nums" style={{ color: "var(--text-secondary)" }}>
                  {l.actor} · {new Date(l.ts * 1000).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {confirmPanic && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-sm p-4"
        >
          <div className="glass-card rounded-2xl max-w-md w-full p-6 flex flex-col gap-4">
            <h3 className="text-[16px] font-semibold">Remove all Nettle firewall rules?</h3>
            <p className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
              This immediately deletes every rule in the Windows Firewall &quot;Nettle&quot; group
              and clears Nettle&apos;s rule list. Rules outside Nettle are untouched.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => setConfirmPanic(false)}
                className="px-3.5 py-1.5 rounded-lg text-[12px] glass-subtle cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handlePanic}
                className="px-3.5 py-1.5 rounded-lg text-[12px] font-semibold cursor-pointer"
                style={{ backgroundColor: "var(--status-err)", color: "#fff" }}
              >
                {busy ? "Removing..." : "Remove all rules"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
