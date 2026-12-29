// SPDX-License-Identifier: GPL-3.0-or-later

import type { NavTab } from "./TopBar";
import { Component, type ReactNode } from "react";

export class WorkspaceBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (this.state.failed) {
      return <WorkspaceError label="this view" hint="Reload Nettle to try loading it again." onRetry={() => window.location.reload()} />;
    }
    return this.props.children;
  }
}

export function WorkspaceLoading({ tab }: { tab: NavTab }) {
  const traffic = tab === "traffic";
  return (
    <div className="workspace-loading" role="status" aria-busy="true" aria-live="polite">
      <span className="workspace-loading-label">
        Loading {({ traffic: "Traffic", protect: "Firewall", protection: "Protection", connections: "Connections", devices: "Devices", remote: "Remote", alerts: "Alerts" })[tab]}…
      </span>
      {traffic ? (
        <>
          <div className="workspace-loading-metrics" aria-hidden="true">
            {Array.from({ length: 4 }, (_, i) => <i key={i} />)}
          </div>
          <div className="workspace-loading-chart" aria-hidden="true" />
        </>
      ) : (
        <div className="workspace-loading-table" aria-hidden="true">
          <div className="workspace-loading-toolbar"><i /><i /></div>
          {Array.from({ length: 7 }, (_, i) => (
            <div className="workspace-loading-row" key={i}><i /><i /><i /></div>
          ))}
        </div>
      )}
    </div>
  );
}

export function WorkspaceError({ label, onRetry, hint = "Check the monitoring service and try again." }: { label: string; onRetry: () => void; hint?: string }) {
  return (
    <div className="workspace-error" role="status">
      <strong>Couldn’t load {label}.</strong>
      <span>{hint}</span>
      <button type="button" onClick={onRetry} className="glass-subtle">Retry</button>
    </div>
  );
}
