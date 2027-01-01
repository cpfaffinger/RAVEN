// Sends the forms of the settings without leaving the page, so an error shows up
// where it was made and everything typed stays. Without this script the forms
// work as well; the server then answers with a page for the error.

async function errorText(response) {
  let detail = "";
  try { detail = (await response.json()).detail; } catch (_error) { detail = ""; }
  if (typeof detail === "string" && detail) return detail;
  if (Array.isArray(detail)) return "Eine Angabe fehlt oder ist keine gültige Zahl.";
  return `Der Server antwortet mit Fehler ${response.status}.`;
}

function showFormError(form, text) {
  let box = form.querySelector(":scope > .form-error, .setting-body > .form-error");
  if (!box) {
    box = document.createElement("div");
    box.className = "alert error form-error";
    box.setAttribute("role", "alert");
    const actions = form.querySelector(":scope > .setting-actions");
    if (actions) actions.before(box);
    else (form.querySelector(".setting-body") || form).append(box);
  }
  box.textContent = text;
  box.hidden = !text;
  if (text) box.scrollIntoView({ block: "center", behavior: "smooth" });
}

document.addEventListener("submit", async (event) => {
  const form = event.target;
  // A question that was answered with no has cancelled the event already.
  if (event.defaultPrevented || !form.matches("form.settings, form.setting") || "plain" in form.dataset) return;
  event.preventDefault();
  const body = new URLSearchParams(new FormData(form));
  const buttons = [...form.querySelectorAll("button:not(:disabled)")];
  buttons.forEach((button) => { button.disabled = true; });
  showFormError(form, "");
  try {
    const response = await fetch(form.action, { method: "POST", body, headers: { Accept: "application/json" } });
    if (response.redirected) {
      window.location.assign(response.url);
      return;
    }
    if (response.ok || (response.headers.get("content-type") || "").includes("text/html")) {
      // The answer is the page itself; sending the form once more would do everything twice.
      const page = await response.text();
      document.open();
      document.write(page);
      document.close();
      return;
    }
    showFormError(form, await errorText(response));
  } catch (_error) {
    showFormError(form, "Keine Verbindung zum Portal. Bitte vor einem neuen Versuch nachsehen, ob die Änderung schon angekommen ist.");
  }
  buttons.forEach((button) => { button.disabled = false; });
});

// Asks the target for a value, such as the home of the user, with what the form holds now.
document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-detect]");
  if (!button) return;
  const form = button.closest("form");
  const key = button.dataset.detect;
  const input = form.elements[`field_${key}`];
  const result = form.querySelector(`[data-detect-result="${key}"]`);
  const show = (text, failed) => {
    result.textContent = text;
    result.className = failed ? "alert error" : "muted";
    result.hidden = false;
  };
  const body = new URLSearchParams(new FormData(form));
  body.set("field", key);
  if (form.dataset.targetId) body.set("target_id", form.dataset.targetId);
  button.disabled = true;
  show("Anmeldung am Server läuft …", false);
  try {
    const response = await fetch(form.dataset.detectUrl, { method: "POST", body, headers: { Accept: "application/json" } });
    if (response.redirected) {
      show("Die Anmeldung am Portal ist abgelaufen. Bitte in einem neuen Tab anmelden und noch einmal versuchen.", true);
    } else if (response.ok) {
      const found = await response.json();
      input.value = found.value;
      show(found.message, false);
    } else {
      show(await errorText(response), true);
    }
  } catch (_error) {
    show("Keine Verbindung zum Portal.", true);
  }
  button.disabled = false;
});

document.addEventListener("click", (event) => {
  if (event.target.closest("[data-history-back]")) window.history.back();
});
