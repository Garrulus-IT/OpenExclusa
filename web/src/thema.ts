// SPDX-License-Identifier: AGPL-3.0-only

import { keksPfad } from "./basis";

// Darstellung hell oder dunkel. Ohne eigene Wahl folgt die Seite dem System;
// die Wahl steht im Cookie openexclusa-thema (kein Geheimnis), damit
// thema.js sie vor dem ersten Zeichnen setzen kann.

export type Thema = "hell" | "dunkel";

const NAME = "openexclusa-thema";

export function aktuellesThema(): Thema {
  return document.documentElement.getAttribute("data-thema") === "dunkel" ? "dunkel" : "hell";
}

export function setzeThema(t: Thema) {
  document.documentElement.setAttribute("data-thema", t);
  document.cookie = `${NAME}=${t}; Path=${keksPfad()}; Max-Age=31536000; SameSite=Strict; Secure`;
}

export function wechsleThema(): Thema {
  const neu: Thema = aktuellesThema() === "dunkel" ? "hell" : "dunkel";
  setzeThema(neu);
  return neu;
}
