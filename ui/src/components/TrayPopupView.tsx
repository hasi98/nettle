// SPDX-License-Identifier: GPL-3.0-or-later

import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import * as echarts from "echarts";
import type { ConnectionStateEvent, LiveTick, UiSettings } from "../types";
import { formatRate, setUseBinaryUnits } from "../utils/format";
import { NettleLogo } from "./NettleLogo";

export function TrayPopupView() {
  const [tick, setTick] = useState<LiveTick | null>(null);
  const [connected, setConnected] = useState<boolean>(true);
  const [history, setHistory] = useState<number[]>([]);
  const [, setBinaryUnits] = useState<boolean>(false);
  const sparkEl = useRef<HTMLDivElement | null>(null);
  const sparkRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    document.body.classList.remove("nettle-app-bg");
    document.body.classList.add("nettle-tray-bg");

    invoke<UiSettings>("get_ui_settings")
      .then((s) => {
        const bin = Boolean(s.binary_units);
        setUseBinaryUnits(bin);
        setBinaryUnits(bin);
      })
      .catch(() => {});
    const unlistenSettings = listen<UiSettings>("nettle:ui-settings-changed", (ev) => {
      const bin = Boolean(ev.payload.binary_units);
      setUseBinaryUnits(bin);
      setBinaryUnits(bin);
    });

    const unlistenTick = listen<LiveTick>("nettle:live-tick", (ev) => {
      setTick(ev.payload);
      setConnected(true);
      setHistory((prev) => {
        const next = [...prev, ev.payload.total_down_bps + ev.payload.total_up_bps];
        return next.length > 30 ? next.slice(next.length - 30) : next;
      });
    });

    const unlistenConn = listen<ConnectionStateEvent>("nettle:connection-state", (ev) => {
      setConnected(ev.payload.kind === "connected");
    });

    return () => {
      unlistenTick.then((fn) => fn());
      unlistenConn.then((fn) => fn());
      unlistenSettings.then((fn) => fn());
    };
  }, []);

  useEffect(() => {
    if (!sparkEl.current) return;
    sparkRef.current = echarts.init(sparkEl.current);
    return () => {
      sparkRef.current?.dispose();
      sparkRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!sparkRef.current) return;
    sparkRef.current.setOption({
      animation: false,
      grid: { left: 0, right: 0, top: 4, bottom: 2 },
      xAxis: { type: "category", show: false, data: history.map((_, i) => i) },
      yAxis: { type: "value", show: false },
      series: [
        {
          type: "line",
          smooth: true,
          showSymbol: false,
          lineStyle: { width: 1.5, color: "#5FA37A" },
          areaStyle: { color: "rgba(95, 163, 122, 0.28)" },
          data: history,
        },
      ],
    });
  }, [history]);

  const top3 = (tick?.apps ?? []).slice(0, 3);

  return (
    <div className="p-1.5 h-screen box-border">
      <article
        className="glass-card rounded-2xl p-3.5 h-full flex flex-col justify-between"
        style={{ backgroundColor: "rgba(18, 26, 22, 0.92)" }}
      >
        <header className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-3">
            <span className="text-[14px] font-semibold tabular-nums">
              ↓ {formatRate(tick?.total_down_bps ?? 0)}
            </span>
            <span className="text-[12px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
              ↑ {formatRate(tick?.total_up_bps ?? 0)}
            </span>
          </div>
          <button
            type="button"
            onClick={() => invoke("open_main_window")}
            className="flex items-center gap-1.5 text-[12px] font-medium cursor-pointer"
            title="Open Nettle"
          >
            <span style={{ color: "var(--accent-text)" }}>
              <NettleLogo size={16} />
            </span>
            <span>Nettle</span>
            <span
              className="w-2 h-2 rounded-full"
              style={{
                backgroundColor: connected ? "var(--status-ok)" : "var(--status-err)",
              }}
            />
          </button>
        </header>

        <div ref={sparkEl} style={{ width: "100%", height: "42px" }} />

        <ul className="flex flex-col gap-1 border-t pt-2" style={{ borderColor: "var(--glass-border)" }}>
          {top3.length === 0 ? (
            <li className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
              No active apps
            </li>
          ) : (
            top3.map((app) => (
              <li key={app.exe_path} className="flex items-center justify-between text-[12px]">
                <span className="truncate max-w-[180px]">{app.name}</span>
                <span className="tabular-nums" style={{ color: "var(--text-secondary)" }}>
                  {formatRate(app.down_bps + app.up_bps)}
                </span>
              </li>
            ))
          )}
        </ul>
      </article>
    </div>
  );
}
