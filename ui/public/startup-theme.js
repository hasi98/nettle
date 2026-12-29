// Apply the last selected appearance before the application bundle loads.
const params = new URLSearchParams(location.search);
if (["toast", "ask"].includes(params.get("view"))) {
  document.documentElement.dataset.popup = "";
}
let theme = params.get("openingTheme");
try {
  theme ||= localStorage.getItem("nettle:theme");
} catch { /* Storage unavailable */ }
if (theme !== "dark" && (theme === "light" || !window.matchMedia?.("(prefers-color-scheme: dark)").matches)) {
  document.documentElement.dataset.theme = "light";
}

// The HTML shell can become visible before the application modules load.
if (params.has("openingTheme") && window.__TAURI_INTERNALS__) {
  const observer = new MutationObserver(() => {
    if (!document.getElementById("opening-ready")) return;
    observer.disconnect();
    window.__nettleOpeningTrace = window.__TAURI_INTERNALS__.invoke("opening_shell_ready", {
      webMs: performance.now(),
    }).catch(() => false);
    window.__nettleOpeningTrace.then(enabled => {
      if (!enabled) return;
      requestAnimationFrame(() => requestAnimationFrame(() => {
        void window.__TAURI_INTERNALS__.invoke("opening_milestone", {
          stage: "shell_frame", webMs: performance.now(),
        }).catch(() => {});
      }));
    });
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
}
