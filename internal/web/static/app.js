// Submit filter forms as soon as a choice changes; typing in the domain box
// submits after a pause. Without JavaScript the Filter button does the same.
document.querySelectorAll("form[data-autosubmit]").forEach((form) => {
  form.classList.add("js");
  let timer;
  form.addEventListener("change", (e) => {
    if (e.target.type === "search") return;
    form.requestSubmit();
  });
  form.addEventListener("input", (e) => {
    if (e.target.type !== "search") return;
    clearTimeout(timer);
    timer = setTimeout(() => form.requestSubmit(), 600);
  });
});
