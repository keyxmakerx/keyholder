// Theme override for Keyholder pages. Loaded as an external file so the
// strict CSP (no inline script) holds. Without it, pages follow the system.
(() => {
  const root = document.documentElement;
  const KEY = "kh-theme";
  const apply = (t) => {
    if (t === "light" || t === "dark") root.dataset.theme = t;
    else delete root.dataset.theme;
    document.querySelectorAll("[data-theme-set]").forEach((b) => {
      b.setAttribute("aria-pressed", String((b.dataset.themeSet || "system") === (t || "system")));
    });
  };
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (_) { /* storage off */ }
  const fromUrl = new URLSearchParams(location.search).get("theme");
  apply(fromUrl || saved);
  document.addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-theme-set]");
    if (!b) return;
    const t = b.dataset.themeSet === "system" ? null : b.dataset.themeSet;
    try { t ? localStorage.setItem(KEY, t) : localStorage.removeItem(KEY); } catch (_) { /* storage off */ }
    apply(t);
  });
})();
