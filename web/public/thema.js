// SPDX-License-Identifier: AGPL-3.0-only

// Darstellung vor dem ersten Zeichnen setzen, damit die Seite im dunklen
// Modus nicht erst hell aufblitzt. Eigene Datei statt Inline-Skript, weil die
// CSP nur 'self' erlaubt. Die Wahl steht im Cookie openexclusa-thema (kein
// Geheimnis).
(function () {
  var wahl = "system";
  var m = document.cookie.match(/(?:^|; )openexclusa-thema=(hell|dunkel)/);
  if (m) wahl = m[1];
  var dunkel = wahl === "dunkel" || (wahl === "system" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.setAttribute("data-thema", dunkel ? "dunkel" : "hell");
})();
