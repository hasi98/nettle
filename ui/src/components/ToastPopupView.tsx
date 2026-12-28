// SPDX-License-Identifier: GPL-3.0-or-later

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useEffect, useMemo, useRef, useState } from "react";
import type { UiSettings } from "../types";
import { AppIcon } from "./AppIcon";
import { parseAlertData } from "../utils/alerts";

interface ToastPayload {
  alert_id: number | null;
  kind: string;
  severity: string;
  app_name: string | null;
  exe_path: string | null;
  title: string;
  body: string;
  data_json: string;
}

function resolveIsDark(mode: UiSettings["theme"]): boolean {
  if (mode === "dark") return true;
  if (mode === "light") return false;
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function parsePrimaryHost(dataJson: string): string | null {
  try {
    const parsed = JSON.parse(dataJson) as {
      hosts?: Array<{ host?: string }>;
      domains?: string[];
    };
    return parsed.hosts?.[0]?.host ?? parsed.domains?.[0] ?? null;
  } catch {
    return null;
  }
}

function headlineForKind(kind: string, fallbackTitle: string): string {
  switch (kind) {
    case "first-app":
      return "First network activity";
    case "spike":
      return "Bandwidth spike";
    case "new-hosts":
      return "New destinations";
    case "data-plan":
      return "Data plan limit";
    default:
      return fallbackTitle;
  }
}

function ToastBadge({ kind, severity }: { kind: string; severity: string }) {
  const isNew = kind === "first-app";
  const isSpike = kind === "spike";
  const isPlan = kind === "data-plan";
  const bg = isNew
    ? "#4ea854"
    : isSpike || isPlan
      ? severity === "high"
        ? "var(--status-err)"
        : "var(--status-warn)"
      : "var(--accent)";
  const text = isNew ? "NEW" : isSpike ? "!" : isPlan ? "DATA" : kind === "new-hosts" ? "NET" : "•";

  return (
    <div
      className="w-10 h-10 rounded-full flex items-center justify-center shrink-0 shadow-sm font-bold"
      style={{
        backgroundColor: bg,
        color: "#fff",
        fontSize: isSpike ? "16px" : "10px",
      }}
    >
      {text}
    </div>
  );
}

/** Colours of a popup window, which has no settings of its own. */
export function usePopupTheme(onSettings?: (settings: UiSettings) => void) {
  useEffect(() => {
    document.body.classList.add("nettle-tray-bg");
    const apply = (s: UiSettings) => {
      if (resolveIsDark(s.theme)) document.documentElement.removeAttribute("data-theme");
      else document.documentElement.setAttribute("data-theme", "light");
      document.documentElement.setAttribute("data-accent", s.accent_color ?? "emerald");
      document.documentElement.classList.toggle("reduce-transparency", s.reduce_transparency);
      onSettings?.(s);
    };
    invoke<UiSettings>("get_ui_settings").then(apply).catch(() => {});
    const unlisten = listen<UiSettings>("nettle:ui-settings-changed", ev => apply(ev.payload));
    return () => { unlisten.then(fn => fn(), () => {}); };
  }, []);
}

export function ToastPopupView() {
  const [payload, setPayload] = useState<ToastPayload | null>(null);
  const [hovered, setHovered] = useState(false);
  const [durationSecs, setDurationSecs] = useState(7);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  usePopupTheme(s => setDurationSecs(Math.max(2, Math.min(60, s.notification_duration_secs ?? 7))));

  useEffect(() => {
    const unlistenToast = listen<ToastPayload>("nettle:show-toast", (ev) => {
      setPayload(ev.payload);
    });

    return () => {
      unlistenToast.then((fn) => fn());
    };
  }, []);

  useEffect(() => {
    if (timerRef.current) clearTimeout(timerRef.current);
    if (!payload || hovered) return;
    timerRef.current = setTimeout(() => {
      void invoke("hide_alert_toast");
    }, durationSecs * 1000);
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
    };
  }, [payload, hovered, durationSecs]);

  const primaryHost = useMemo(
    () => (payload ? parsePrimaryHost(payload.data_json) : null),
    [payload],
  );

  if (!payload) return null;

  const allowance = parseAlertData(payload.data_json).auto_rule_id !== undefined;
  const headline = allowance ? "Data allowance used up" : headlineForKind(payload.kind, payload.title);

  return (
    <div
      className="w-screen h-screen"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
    >
      <div
        role="button"
        tabIndex={0}
        onClick={() => void invoke("open_alert_from_toast", { alertId: payload.alert_id })}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            void invoke("open_alert_from_toast", { alertId: payload.alert_id });
          }
        }}
        className="glass-card rounded-lg w-full h-full px-3 py-2 flex items-center gap-3 cursor-pointer relative overflow-hidden"
      >
        <ToastBadge kind={payload.kind} severity={payload.severity} />

        <div className="min-w-0 flex-1 flex flex-col justify-center gap-0.5 pr-11">
          <div className="text-[12px] font-semibold truncate">{headline}</div>

          <div className="flex items-center gap-1.5 min-w-0 text-[11px]">
            {payload.exe_path && (
              <AppIcon
                exePath={payload.exe_path}
                name={payload.app_name ?? "App"}
                size={14}
              />
            )}
            <span className="truncate font-medium">
              {payload.app_name ?? (allowance ? payload.title.replace("Data allowance used up: ", "") : payload.title)}
            </span>
            <span
              className="px-1.5 py-0.2 rounded text-[9px] uppercase shrink-0"
              style={{
                backgroundColor: "var(--glass-subtle-bg)",
                border: "1px solid var(--glass-border)",
                color: "var(--text-secondary)",
              }}
            >
              {payload.severity}
            </span>
          </div>

          <div className="text-[10px] truncate" style={{ color: "var(--text-secondary)" }}>
            {primaryHost ?? payload.body}
          </div>
        </div>

        {/* Top-right Settings & Close buttons */}
        <div
          className="absolute top-1.5 right-1.5 flex items-center gap-0.5"
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            title="Notification settings"
            aria-label="Notification settings"
            onClick={() => void invoke("open_notification_settings")}
            className="w-5 h-5 rounded flex items-center justify-center hover:bg-white/15 cursor-pointer"
            style={{ color: "var(--text-secondary)" }}
          >
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <line x1="4" y1="8" x2="20" y2="8" />
              <circle cx="9" cy="8" r="2" fill="currentColor" />
              <line x1="4" y1="16" x2="20" y2="16" />
              <circle cx="15" cy="16" r="2" fill="currentColor" />
            </svg>
          </button>
          <button
            type="button"
            title="Dismiss"
            aria-label="Dismiss notification"
            onClick={() => void invoke("hide_alert_toast")}
            className="w-5 h-5 rounded flex items-center justify-center hover:bg-red-500/20 hover:text-red-400 cursor-pointer text-[11px]"
            style={{ color: "var(--text-secondary)" }}
          >
            ✕
          </button>
        </div>
      </div>
    </div>
  );
}
