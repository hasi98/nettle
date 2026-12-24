// Apply the last selected appearance before the application bundle loads.
try {
  if (new URLSearchParams(location.search).get("view") === "toast") {
    document.documentElement.dataset.popup = "";
  }
  const openingTheme = new URLSearchParams(location.search).get("openingTheme");
  const theme = openingTheme || localStorage.getItem("nettle:theme");
  const light = theme === "light" ||
    (theme === "system" && window.matchMedia("(prefers-color-scheme: light)").matches);
  if (light) document.documentElement.dataset.theme = "light";
} catch {
  // Storage can be unavailable in restricted webviews.
}

// The HTML shell can become visible before the application modules load.
if (new URLSearchParams(location.search).has("openingTheme") && window.__TAURI_INTERNALS__) {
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
