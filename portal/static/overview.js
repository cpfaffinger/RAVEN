// Narrows a list while typing. Without JavaScript the field stays hidden.
document.addEventListener("DOMContentLoaded", () => {
  const box = document.querySelector("[data-list-search]");
  if (!box) return;
  const input = box.querySelector("input");
  const rows = [...document.querySelectorAll("[data-search]")];
  const nothing = document.querySelector("[data-search-empty]");
  const apply = () => {
    const words = input.value.trim().toLowerCase().split(/\s+/);
    let visible = 0;
    rows.forEach((row) => {
      row.hidden = !words.every((word) => row.dataset.search.includes(word));
      if (!row.hidden) visible += 1;
    });
    if (nothing) nothing.hidden = visible > 0;
  };
  box.hidden = rows.length === 0;
  input.addEventListener("input", apply);
  apply();
});

// A click anywhere in a row opens it; links in the row and selected text keep their own meaning.
document.addEventListener("click", (event) => {
  const row = event.target.closest("tr[data-search]");
  const link = row && row.querySelector(".row-link");
  if (!link || event.target.closest("a, button, input") || String(window.getSelection())) return;
  if (event.ctrlKey || event.metaKey) window.open(link.href, "_blank", "noopener");
  else window.location.assign(link.href);
});
