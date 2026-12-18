document.addEventListener("contextmenu", event => {
  if ("__TAURI_INTERNALS__" in window) event.preventDefault();
});

