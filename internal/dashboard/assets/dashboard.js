function wireSelectAll(selectAllId, checkClass) {
  const selectAll = document.getElementById(selectAllId);
  if (!selectAll) return;
  const checks = () => Array.from(document.querySelectorAll("." + checkClass));
  selectAll.addEventListener("change", () => {
    checks().forEach((check) => { check.checked = selectAll.checked; });
  });
  checks().forEach((check) => {
    check.addEventListener("change", () => {
      const items = checks();
      selectAll.checked = items.length > 0 && items.every((item) => item.checked);
    });
  });
}
wireSelectAll("select-rules", "rule-check");
wireSelectAll("select-findings", "finding-check");

(() => {
  const toggle = document.getElementById("theme-toggle");
  if (!toggle) return;
  toggle.addEventListener("click", () => {
    const root = document.documentElement;
    const explicit = root.getAttribute("data-theme");
    const systemDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const currentlyDark = explicit ? explicit === "dark" : systemDark;
    const next = currentlyDark ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("luminate-theme", next); } catch (e) {}
  });
})();
