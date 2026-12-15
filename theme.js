// Theme toggle, the old site's logic (plan 14, 3.). Loaded synchronously in <head>, so
// a saved theme applies before first paint. An external file, not inline, so the CSP
// can stay at script-src 'self'. Without JavaScript the page follows
// prefers-color-scheme and the toggle stays hidden.
(function () {
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem("theme");
    if (saved === "light" || saved === "dark") root.setAttribute("data-theme", saved);
  } catch (e) {}

  function current() {
    var t = root.getAttribute("data-theme");
    if (t) return t;
    return window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  document.addEventListener("DOMContentLoaded", function () {
    var btn = document.getElementById("theme-toggle");
    if (!btn) return;
    var label = function () { btn.textContent = current() === "dark" ? "light" : "dark"; };
    label();
    btn.hidden = false;
    btn.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("theme", next); } catch (e) {}
      label();
    });
  });
})();
