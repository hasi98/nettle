// SPDX-License-Identifier: GPL-3.0-or-later

import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "flag-icons/css/flag-icons.min.css";
import "./App.css";
import { isTauri } from "@tauri-apps/api/core";
import { Component, StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";

class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="nt-crash" role="alert">
        <h1>Something went wrong in the Nettle window</h1>
        <p>The service keeps counting and your firewall rules stay active.</p>
        <pre>{this.state.error.message}</pre>
        <button type="button" className="nt-btn nt-primary" onClick={() => location.reload()}>Reload</button>
      </div>
    );
  }
}

if (isTauri()) document.addEventListener("contextmenu", (e) => {
  if (!(e.target instanceof HTMLInputElement)) e.preventDefault();
});

// Charts measure their texts once and keep the result, so the font must be there before the first one.
// The page does not wait long for it.
const fonts = Promise.allSettled([400, 500, 600, 700].map((weight) => document.fonts.load(`${weight} 12px "Inter"`)));
void Promise.race([fonts, new Promise((done) => setTimeout(done, 1500))]).then(() => {
  createRoot(document.getElementById("root") as HTMLElement).render(
    <StrictMode><ErrorBoundary><App /></ErrorBoundary></StrictMode>,
  );
});
