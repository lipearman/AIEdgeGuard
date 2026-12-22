// Runs before the page paints. Dark unless this browser chose light.
try {
  const chosen = localStorage.getItem("af-theme");
  document.documentElement.dataset.theme = chosen === "light" ? "light" : "dark";
} catch {
  document.documentElement.dataset.theme = "dark";
}
