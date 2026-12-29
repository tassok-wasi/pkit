export function initTheme(): void {
  const stored = localStorage.getItem("pkit-theme");
  const prefersDark = window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? true;
  const dark = stored ? stored === "dark" : prefersDark;
  document.documentElement.classList.toggle("dark", dark);
}

export function isDark(): boolean {
  return document.documentElement.classList.contains("dark");
}

export function toggleTheme(): boolean {
  const next = !isDark();
  document.documentElement.classList.toggle("dark", next);
  localStorage.setItem("pkit-theme", next ? "dark" : "light");
  window.dispatchEvent(new Event("pkit-theme-change"));
  return next;
}
