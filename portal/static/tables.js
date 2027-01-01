// On a narrow screen a wide table becomes one card per row (see pages.css). Each
// cell then needs the title of its column, which the head of the table knows.
document.addEventListener("DOMContentLoaded", () => {
  for (const table of document.querySelectorAll(".table-wrap > table, table.doc-table")) {
    // The list of the servers has a layout of its own.
    if (table.classList.contains("server-table")) continue;
    const titles = [...table.querySelectorAll("thead th")].map((cell) => cell.textContent.trim());
    if (!titles.length) continue;
    for (const row of table.querySelectorAll("tbody tr")) {
      [...row.cells].forEach((cell, index) => {
        if (cell.colSpan === 1 && titles[index]) cell.dataset.label = titles[index];
        if (!cell.children.length && !cell.textContent.trim()) cell.classList.add("blank");
      });
    }
    table.classList.add("stacked");
  }
});
