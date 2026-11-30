document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy-target]");
  if (!button) return;
  const target = document.getElementById(button.dataset.copyTarget);
  const result = button.parentElement.querySelector(".copy-result");
  if (!target) return;
  try {
    await navigator.clipboard.writeText(target.value);
    button.textContent = "Kopiert";
    if (result) result.textContent = "Der vollständige Befehl liegt in der Zwischenablage.";
  } catch (_error) {
    target.focus();
    target.select();
    if (result) result.textContent = "Bitte den markierten Befehl manuell kopieren.";
  }
});

document.addEventListener("submit", (event) => {
  const message = event.target.dataset.confirm;
  if (message && !window.confirm(message)) event.preventDefault();
});

// Keeps a page with a running job current, but never while someone is typing.
document.addEventListener("DOMContentLoaded", () => {
  const marker = document.querySelector("[data-reload-seconds]");
  if (!marker) return;
  window.setInterval(() => {
    if (!document.activeElement.matches("input, select, textarea")) window.location.reload();
  }, Number(marker.dataset.reloadSeconds) * 1000);
});
