// Submit filter forms as soon as a choice changes; typing in the search box
// submits after a pause. Checklists (details[data-manual]) wait for their
// Apply button, so ticking several boxes doesn't reload the page each time.
// Without JavaScript the Filter button does the same.
document.querySelectorAll("form[data-autosubmit]").forEach((form) => {
  form.classList.add("js");
  let timer;
  form.addEventListener("change", (e) => {
    if (e.target.type === "search" || e.target.closest("[data-manual]")) return;
    form.requestSubmit();
  });
  form.addEventListener("input", (e) => {
    if (e.target.type !== "search") return;
    clearTimeout(timer);
    timer = setTimeout(() => form.requestSubmit(), 600);
  });
});

// Close an open checklist when clicking elsewhere.
document.addEventListener("click", (e) => {
  document.querySelectorAll("details.pick[open]").forEach((d) => {
    if (!d.contains(e.target)) d.removeAttribute("open");
  });
});
