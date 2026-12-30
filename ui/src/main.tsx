// SPDX-License-Identifier: GPL-3.0-or-later

import React from "react";
import ReactDOM from "react-dom/client";
import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "flag-icons/css/flag-icons.min.css";
import "./App.css";
import App from "./App";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

if (isTauri()) {
  // Answer independently of network requests and the user's live-update pause.
  void listen<number>("nettle:wake-probe", ({ payload }) => {
    void invoke("wake_ack", { generation: payload });
  });
}

interface ErrorBoundaryState {
  error: Error | null;
}

class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="h-screen flex flex-col items-center justify-center p-6 text-center gap-3 bg-[#121a16] text-[#e2e6ea]">
          <h1 className="text-[14px] font-semibold">Nettle UI encountered an unexpected error</h1>
          <pre className="text-[11px] max-w-xl overflow-auto p-3 rounded bg-black/40 border border-white/10 text-left">
            {this.state.error.message}
          </pre>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="px-3 py-1.5 rounded text-[11px] font-medium bg-[#5fa37a] text-[#091c12] cursor-pointer"
          >
            Reload UI
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>,
);
import "./disableContextMenu";
