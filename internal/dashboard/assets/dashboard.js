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

(() => {
  const token = document.getElementById("new-token");
  const copy = document.getElementById("copy-token");
  if (token && copy) {
    copy.hidden = false;
    copy.addEventListener("click", async () => {
      const status = document.getElementById("copy-status");
      try {
        await navigator.clipboard.writeText(token.value);
        status.textContent = "Token copied.";
      } catch {
        token.select();
        status.textContent = "Use your browser’s Copy command.";
      }
    });
    window.addEventListener("pagehide", () => {
      token.value = "";
      token.removeAttribute("value");
    });
  }
  document.querySelectorAll(".revoke-token").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const { owner, name } = form.dataset;
      if (!window.confirm(`Revoke “${name}” for ${owner}? Clients using it will lose access immediately.`)) {
        event.preventDefault();
      }
    });
  });
})();
